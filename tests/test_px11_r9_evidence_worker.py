"""FC-PX11-R9-EVIDENCE-WORKER: tests only.  External-review finding S2 (PX11-R9) reproduced against the worker project cache.

S2: the only gate in front of a new store is the seeding-refusal marker, and that marker is set only by a cap pass.  A cache filled to just under its cap has no marker, so two ingests for two
DISTINCT projects (two different project locks) can both make and grow a new store before either one's cap pass runs; the aggregate then exceeds the cap plus one in-flight store, which contract
C7(a) forbids.  Both ingests are held at the ``validated`` boundary (the cache's own test seam: after the fetch and proof, while the project lock is held) with ``threading.Event`` pairs, measured,
then released.  Every wait and join has a timeout; no sleeps, no network, no controller port.  Real git, real files, real locks (the ``Eviction`` fixture of test 25).

A defect that reproduces is an ``expectedFailure`` that asserts the CORRECT behaviour, so a later repair flips it (an unexpected success).  Measured numbers go on a line starting ``EVIDENCE``.

P12-S2 (ECO-D-158) repaired it with a cache-wide growth reservation (``ProjectCache._reserve``): the S2 test is no longer an expected failure.  An ingest whose growth cannot be reserved takes
the path without the cache (``begin`` returns None for a full bundle), so of two (or N) racing ingests near the cap only the ones whose growth fits, or the ONE allowed past the cap, make a
store.  The tests below add N-way races, the release of a reservation on every exit, and forget() racing two begin() calls (no deadlock).
"""

from __future__ import annotations

import os
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from forgecommand.worker import project_cache as cache_module
from forgecommand.worker.project_cache import tree_bytes
from tests.test_px11_worker_cache import EPOCH, Project
from tests.test_px11_worker_eviction import Eviction

WAIT = 60.0  # (seconds; a bound, never a pause: every wait returns as soon as its event is set)


def evidence(**numbers: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in numbers.items()))


class S2TwoDistinctIngestsNearTheCap(Eviction):
    def prepare(self, repo: str) -> SimpleNamespace:
        """A full bundle of a new project and its job directory (the ingest itself runs later, in a thread)."""
        self.count += 1
        origin = Project(self.base / f"origin-{self.count}", "sha1")
        commit = origin.commit({f"payload-{self.count}.bin": os.urandom(30000)})
        bundle = origin.bundle(commit, self.base / f"bundle-{self.count}.bundle")
        job_dir = self.config.jobs_dir / f"job-{self.count}"
        job_dir.mkdir()
        return SimpleNamespace(
            repo=repo,
            key=self.context(repo).key,
            sha=commit,
            bundle=bundle,
            job_dir=job_dir,
            hold=None,
            error=None,
        )

    def near_the_cap(self, room: int = 0) -> SimpleNamespace:
        """Fill the cache with four finished projects and set the cap half a store above them (plus ``room``), so no refusal marker is set."""
        probe = self.seed("probe")
        one = tree_bytes(self.cache.key_directory(probe.key))
        self.end(probe)
        self.cache.enforce(0, epoch=EPOCH)
        fillers = [self.seed(f"filler-{index}") for index in range(4)]
        self.end(*fillers)  # (the filler jobs are over: nothing pins them, a cap pass could evict them)
        filled = self.total()
        cap = filled + one // 2 + room  # (near the cap: under it by half a store, so no refusal marker)
        self.cache.cap_bytes = cap
        self.assertFalse(self.cache.enforce(cap, epoch=EPOCH)["over_cap_after"])
        self.assertFalse(self.cache.seeding_refused(), "the cache is under its cap: seeding is not refused")
        return SimpleNamespace(one=one, filled=filled, cap=cap)

    def race(self, jobs: list[SimpleNamespace]) -> SimpleNamespace:
        """Run every ingest at once.  An ingest that makes a store is held at ``validated`` (its growth is on disk, its project lock held); one refused a reservation ends at once.  The cache is
        measured once every ingest is held or over, then all are released."""
        settled = {job.key: threading.Event() for job in jobs}
        go = threading.Event()
        timed_out: list[str] = []

        def hook(name: str) -> None:
            if name != "validated":
                return
            key = next((job.key for job in jobs if threading.current_thread().name == job.key), None)
            if key is None:
                return
            settled[key].set()
            if not go.wait(WAIT):
                timed_out.append(key)

        self.cache.boundary_hook = hook

        def ingest(job: SimpleNamespace) -> None:
            try:
                job.hold = self.cache.begin(self.context(job.repo), job.job_dir, job.bundle, job.sha, [])
                if job.hold is not None:
                    job.hold.clone_into(job.job_dir / "repo.git", job.sha)
                    job.hold.release()
            except BaseException as exc:  # noqa: BLE001 - reported by the main thread
                job.error = exc
            finally:
                settled[job.key].set()

        threads = [threading.Thread(target=ingest, args=(job,), name=job.key, daemon=True) for job in jobs]
        for thread in threads:
            thread.start()
        every = all(settled[job.key].wait(WAIT) for job in jobs)
        paused_total = self.total()
        stores = [tree_bytes(self.cache.key_directory(job.key)) for job in jobs]
        go.set()
        for thread in threads:
            thread.join(WAIT)
        self.cache.boundary_hook = None
        self.assertTrue(every, "every ingest was held at validated or ended")
        self.assertFalse(any(thread.is_alive() for thread in threads), "every ingest finished")
        self.assertEqual([], timed_out)
        self.assertEqual([None] * len(jobs), [job.error for job in jobs], "a refused reservation is the path without the cache, never an error")
        self.assertEqual(0, self.cache.growth_reserved(), "every reservation was released")
        return SimpleNamespace(paused_total=paused_total, stores=stores, made=sum(job.hold is not None for job in jobs), in_flight=max(stores))

    def test_s2_two_distinct_ingests_never_take_the_cache_past_the_cap_plus_one_store(self) -> None:
        near = self.near_the_cap()
        jobs = [self.prepare("new-a"), self.prepare("new-b")]
        seen = self.race(jobs)
        evidence(test="S2", one_store=near.one, filled=near.filled, cap=near.cap, store_a=seen.stores[0], store_b=seen.stores[1], paused_total=seen.paused_total,
                 over_cap=seen.paused_total - near.cap, over_cap_plus_one_store=seen.paused_total - (near.cap + seen.in_flight), made=seen.made,
                 growth_refusals=self.cache.growth_refusals, refused=self.cache.seeding_refused())
        self.assertEqual(1, seen.made, "one ingest made its store (the one allowed past the cap); the other was refused a reservation and took the path without the cache")
        self.assertLessEqual(seen.paused_total, near.cap + seen.in_flight,
                             f"C7(a): two in-flight stores took the cache {seen.paused_total - (near.cap + seen.in_flight)} bytes past the cap plus one in-flight store")
        self.assertEqual(0, self.cache.growth_underestimates)

    def test_s2_n_way_distinct_ingests_near_the_cap_stay_within_the_cap_plus_one_store(self) -> None:
        near = self.near_the_cap()
        jobs = [self.prepare(f"new-{index}") for index in range(5)]
        seen = self.race(jobs)
        evidence(test="S2-N", n=len(jobs), one_store=near.one, filled=near.filled, cap=near.cap, paused_total=seen.paused_total, made=seen.made,
                 over_cap_plus_one_store=seen.paused_total - (near.cap + seen.in_flight), growth_refusals=self.cache.growth_refusals)
        self.assertEqual(1, seen.made, "only the one store allowed past the cap was made")
        self.assertEqual(len(jobs) - 1, self.cache.growth_refusals)
        self.assertLessEqual(seen.paused_total, near.cap + seen.in_flight, "C7(a): within the cap plus one in-flight store")

    def test_s2_n_way_ingests_that_fit_grow_together_and_stay_within_the_cap(self) -> None:
        near = self.near_the_cap()
        jobs = [self.prepare(f"fit-{index}") for index in range(5)]
        jobs_estimate = max(self.cache.growth_estimate(job.bundle) for job in jobs)
        near.cap += 2 * jobs_estimate  # (room for two reservations; the cap pass would never have run yet)
        self.cache.cap_bytes = near.cap
        seen = self.race(jobs)
        evidence(test="S2-N-fit", n=len(jobs), estimate=jobs_estimate, cap=near.cap, paused_total=seen.paused_total, made=seen.made, growth_refusals=self.cache.growth_refusals)
        self.assertGreaterEqual(seen.made, 2, "two reservations fit the cap: both ingests made their stores")
        self.assertLessEqual(seen.paused_total, near.cap, "while every reservation fits, the cache stays within the cap itself")

    # ---- every exit releases the reservation (and the growth mutex)
    def assert_released(self) -> None:
        self.assertEqual(0, self.cache.growth_reserved())
        self.assertFalse(self.cache._ledger.grow.locked(), "the growth mutex is held after the ingest ended")  # noqa: SLF001

    def ingest_alone(self, job: SimpleNamespace) -> object:
        return self.cache.begin(self.context(job.repo), job.job_dir, job.bundle, job.sha, [])

    def test_s2_a_failed_refused_or_forgotten_ingest_releases_its_reservation(self) -> None:
        near = self.near_the_cap()
        original = self.cache._fetch_and_prove

        # refused: the cache is over its cap, so nothing is reserved and the job goes without the cache
        self.cache.cap_bytes = near.filled - 1
        self.assertIsNone(self.ingest_alone(self.prepare("refused")))
        self.assert_released()
        self.cache.cap_bytes = near.cap

        # failed: git refuses the bundle twice (a WorkCopyError, the job is not run)
        def refuse(*args: Any, **kwargs: Any) -> None:
            raise cache_module._BundleRefused("refused by the test")

        self.cache._fetch_and_prove = refuse  # type: ignore[method-assign]
        with self.assertRaises(cache_module.WorkCopyError):
            self.ingest_alone(self.prepare("failed"))
        self.assert_released()

        # an exception that is not the cache's own
        def explode(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("an unexpected failure")

        self.cache._fetch_and_prove = explode  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            self.ingest_alone(self.prepare("exploded"))
        self.assert_released()

        # forgotten (the S1 marker): a forget's marker lands after the fetch; the next write step sees it and the job goes without the cache
        def then_forget(context: Any, *args: Any, **kwargs: Any) -> None:
            original(context, *args, **kwargs)
            self.cache._write_tombstone(context.key)

        self.cache._fetch_and_prove = then_forget  # type: ignore[method-assign]
        forgotten = self.prepare("forgotten")
        self.assertIsNone(self.ingest_alone(forgotten))
        self.assert_released()
        self.assertFalse(self.cache.tombstoned(forgotten.key))
        self.cache._fetch_and_prove = original  # type: ignore[method-assign]

        # and the cap is not held by any of them: the next ingest gets its reservation and a store
        self.cache.enforce(near.cap, epoch=EPOCH)
        last = self.prepare("after")
        hold = self.ingest_alone(last)
        self.assertIsNotNone(hold)
        hold.release()  # type: ignore[union-attr]
        self.assert_released()

    # ---- lock order: forget() against two begin() calls; one holds its project lock and the growth mutex (in its fetch), the other its project lock while it waits for the mutex
    def test_s2_forget_and_two_concurrent_begins_do_not_deadlock(self) -> None:
        self.near_the_cap(room=10 << 20)  # (room for both reservations)
        self.cache.lock_seconds = WAIT / 3  # (the second begin really waits for the growth mutex while the forget runs)
        jobs = [self.prepare("busy-a"), self.prepare("busy-b")]
        original = self.cache._fetch_and_prove
        inside = {job.key: threading.Event() for job in jobs}
        waiting = {job.key: threading.Event() for job in jobs}
        fetching = threading.Event()
        names = {job.key for job in jobs}

        def hook(name: str) -> None:
            if name == "growth" and threading.current_thread().name in names:
                waiting[threading.current_thread().name].set()  # (holding its project lock, about to wait for the growth mutex)

        self.cache.boundary_hook = hook
        go = threading.Event()
        marked = threading.Event()
        marks: list[str] = []
        write_tombstone = self.cache._write_tombstone

        def held_fetch(context: Any, *args: Any, **kwargs: Any) -> None:
            inside[context.key].set()  # (holding the project lock, the growth mutex and a reservation, not the gate)
            fetching.set()
            go.wait(WAIT)
            original(context, *args, **kwargs)

        def noted_tombstone(key: str) -> None:
            write_tombstone(key)
            marks.append(key)
            if all(job.key in marks for job in jobs):
                marked.set()

        self.cache._fetch_and_prove = held_fetch  # type: ignore[method-assign]
        self.cache._write_tombstone = noted_tombstone  # type: ignore[method-assign]
        answer: dict = {}

        def ingest(job: SimpleNamespace) -> None:
            try:
                job.hold = self.ingest_alone(job)
            except BaseException as exc:  # noqa: BLE001 - reported by the main thread
                job.error = exc

        def forget() -> None:
            answer.update(self.cache.forget(None, timeout=2.0))

        begins = [threading.Thread(target=ingest, args=(job,), name=job.key, daemon=True) for job in jobs]
        for thread in begins:
            thread.start()
        self.assertTrue(all(waiting[job.key].wait(WAIT) for job in jobs), "both begins hold a project lock and reached the growth mutex")
        self.assertTrue(fetching.wait(WAIT), "one begin holds the growth mutex inside its fetch")
        other = next(job for job in jobs if not inside[job.key].is_set())
        self.assertFalse(inside[other.key].is_set(), "growth is serialised: the other begin is not fetching")
        self.assertTrue(self.cache._ledger.grow.locked())  # noqa: SLF001
        self.assertGreater(self.cache.growth_reserved(), 0)
        forgetter = threading.Thread(target=forget, daemon=True)
        forgetter.start()
        self.assertTrue(marked.wait(WAIT), f"forget wrote both markers while both begins held their locks (marks={marks}, answer={answer})")
        go.set()
        for thread in (*begins, forgetter):
            thread.join(WAIT)
        self.cache._fetch_and_prove = original  # type: ignore[method-assign]
        self.cache._write_tombstone = write_tombstone  # type: ignore[method-assign]
        self.cache.boundary_hook = None
        self.assertFalse(any(thread.is_alive() for thread in (*begins, forgetter)), "no deadlock: every thread finished within its bound")
        self.assertFalse(self.cache._ledger.grow.locked(), "the growth mutex was released on every exit")  # noqa: SLF001
        self.assertEqual([None, None], [job.error for job in jobs])
        self.assertEqual([None, None], [job.hold for job in jobs], "a marked store is never used: both jobs took the path without the cache")
        self.assert_released()
        self.assertTrue(answer, "forget answered")
        self.assertFalse(any(self.cache.tombstoned(job.key) for job in jobs), "whoever held the lock last deleted the marked stores")
        self.assertFalse(any(Path(self.cache.store_path(job.key)).is_dir() for job in jobs))


if __name__ == "__main__":
    unittest.main()
