"""W3P12-EVIDENCE-D (worker), P12 S2: tests only.  The growth reservation trusts ``growth_estimate`` (2 x bundle + slack), and the estimate can be wrong.

Rule (contract C7(a)): the cache's own growth stays within the cap plus one in-flight store.  ``ProjectCache._reserve`` admits an ingest on ``growth_estimate(bundle)`` and only
counts an underestimate afterwards (``growth_underestimates``); it does not refuse or re-reserve.  So concurrent ingests of DISTINCT projects whose real growth exceeds their
estimates are all admitted under the cap and together take the cache past the cap plus one in-flight store.

How the estimate is made wrong (real git, nothing faked): an INCREMENTAL bundle.  Each project's store already holds a commit with a large incompressible file; the new commit appends
one byte to it.  ``git bundle create`` writes a thin pack (the new blob is a delta of a few bytes against the prerequisite's blob), so the bundle is a few hundred bytes; the
store's fetch runs ``index-pack --fix-thin``, which appends the full delta base to the new pack.  The store grows by about the file's size while the estimate is about 0.5 MiB.
(Tried first and recorded for the record: a full bundle of 50000 tiny blobs measured bundle=1823950 growth=3425324 estimate=4172188, so the estimate held.  ``fetch.unpackLimit``
does not apply here: a bundle fetch always keeps the pack via ``index-pack``, so no loose objects appear.)

The ingests run in threads, one per project lock.  Each is held just after its reservation (a ``threading.Barrier``, so every admission is measured against the same cache, before
any fetch) and again at the cache's ``validated`` boundary (after the fetch, before the hold's release); the cache is measured while all are held.  Every wait is bounded; no sleep
decides the order; no network, no controller port.  A setup that does not reach the race is a skip, never a counted failure.  Measured numbers go on one line starting
``EVIDENCE P12-S2:``.  A defect that reproduces is an ``expectedFailure`` asserting the CORRECT bound, so a repair flips it.

W3P12-R4 (ECO-D-164) repaired it by SERIALISED growth (the cache-wide growth mutex, see LOCK ORDER in project_cache.py), so the test is no longer an expected failure.  It now samples
the PEAK of the cache (a sampler thread, plus a sample after every git command of every thread) while the four ingests start together (a barrier before ``begin``), holds every
admitted one at ``validated``, and checks the peak, the paused total and the final total against the cap plus one in-flight store (the largest store's peak) and against the cap
plus the real growth of ONE ingest.  A refused ingest is a ``seeding_refused`` miss (the full project, uncharged), never an error.  A roomy cap shows several thin ingests
admitted one after another, each measured after the one before.
"""

from __future__ import annotations

import threading
import unittest
from types import SimpleNamespace
from typing import Any

from forgecommand.worker.project_cache import CacheMiss, tree_bytes
from tests.test_px11_worker_cache import EPOCH, NEEDS_GIT
from tests.test_px11_worker_eviction import Eviction

WAIT = 60.0  # (seconds; a bound, never a pause)
# (bytes of incompressible data per project: the delta base --fix-thin appends)
PAYLOAD = 4 << 20
PROJECTS = 4


@unittest.skipUnless(NEEDS_GIT, "git is needed")
class P12S2EstimateBelowRealGrowth(Eviction):
    def incremental(self, repo: str) -> SimpleNamespace:
        """Seed ``repo`` (a full bundle, then the job ends), then make an incremental bundle whose new commit appends one byte to the seeded file."""
        seeded = self.seed(repo, payload=PAYLOAD)
        self.end(seeded)
        origin = seeded.source
        payload = next(origin.path.glob("payload-*.bin"))
        commit = origin.commit({payload.name: payload.read_bytes() + b"x"})
        self.count += 1
        bundle = origin.bundle(
            commit, self.base / f"inc-{self.count}.bundle", (seeded.sha,)
        )
        job_dir = self.config.jobs_dir / f"inc-job-{self.count}"
        job_dir.mkdir()
        return SimpleNamespace(
            repo=repo,
            key=seeded.key,
            sha=commit,
            prerequisite=seeded.sha,
            bundle=bundle,
            job_dir=job_dir,
            hold=None,
            error=None,
            miss=None,
            before=0,
        )

    def race(self, slack: int) -> SimpleNamespace:
        """Start PROJECTS thin incremental ingests (into stores that already hold their prerequisite) at once, sample the cache's PEAK while their fetches overlap, hold every admitted
        one at ``validated``, measure, release them, and measure the final total.  ``slack`` is room above every estimate."""
        jobs = [self.incremental(f"thin-{index}") for index in range(PROJECTS)]
        for job in jobs:
            job.before = tree_bytes(self.cache.key_directory(job.key))
        estimates = [self.cache.growth_estimate(job.bundle) for job in jobs]
        filled = self.total()
        cap = filled + sum(estimates) + slack
        self.cache.cap_bytes = cap
        if (
            self.cache.enforce(cap, epoch=EPOCH)["over_cap_after"]
            or self.cache.seeding_refused()
        ):
            self.skipTest("setup: the cache is not under its cap before the race")
        self.cache.lock_seconds = (
            WAIT / 2
        )  # (a later ingest waits for the growth mutex, it is not refused for the wait)

        names = {job.key for job in jobs}
        start = threading.Barrier(len(jobs), timeout=WAIT)
        settled = {job.key: threading.Event() for job in jobs}
        go = threading.Event()
        stop = threading.Event()
        peak = {"total": 0, "stores": dict.fromkeys(names, 0), "samples": 0}
        peak_lock = threading.Lock()

        def sample() -> None:
            total = self.total()
            stores = {key: tree_bytes(self.cache.key_directory(key)) for key in names}
            with peak_lock:
                peak["samples"] += 1
                peak["total"] = max(peak["total"], total)
                for key, size in stores.items():
                    peak["stores"][key] = max(peak["stores"][key], size)

        def sampler() -> None:
            while not stop.is_set():
                sample()
                stop.wait(0.002)

        git = self.cache.git
        original_run = git.run_hardened

        def run_hardened(*args: Any, **kwargs: Any) -> Any:
            try:
                return original_run(*args, **kwargs)
            finally:
                sample()  # (also right after every git command of every thread: growth happens inside git)

        def hook(name: str) -> None:
            key = threading.current_thread().name
            if name == "validated" and key in settled:
                settled[key].set()
                go.wait(WAIT)

        git.run_hardened = run_hardened  # type: ignore[method-assign]
        self.addCleanup(setattr, git, "run_hardened", original_run)
        self.cache.boundary_hook = hook
        self.addCleanup(go.set)
        self.addCleanup(stop.set)

        def ingest(job: SimpleNamespace) -> None:
            try:
                start.wait()
                job.hold = self.cache.begin(
                    self.context(job.repo),
                    job.job_dir,
                    job.bundle,
                    job.sha,
                    [job.prerequisite],
                )
                if job.hold is not None:
                    job.hold.clone_into(job.job_dir / "repo.git", job.sha)
                    job.hold.release()
            except CacheMiss as miss:
                job.miss = miss.reason  # (a refusal is the path without the cache: the full project, uncharged)
            except BaseException as exc:  # noqa: BLE001 - reported by the main thread
                job.error = exc
            finally:
                settled[job.key].set()

        watcher = threading.Thread(target=sampler, daemon=True)
        watcher.start()
        threads = [
            threading.Thread(target=ingest, args=(job,), name=job.key, daemon=True)
            for job in jobs
        ]
        for thread in threads:
            thread.start()
        every = all(settled[job.key].wait(WAIT) for job in jobs)
        sample()
        paused_total = self.total()
        go.set()
        for thread in threads:
            thread.join(WAIT)
        stop.set()
        watcher.join(WAIT)
        sample()
        final_total = self.total()
        self.cache.boundary_hook = None
        git.run_hardened = original_run  # type: ignore[method-assign]
        errors = [job.error for job in jobs if job.error is not None]
        self.assertTrue(every, "every ingest was held at validated or ended")
        self.assertFalse(
            any(thread.is_alive() for thread in threads),
            "no ingest is stuck (no deadlock)",
        )
        self.assertEqual(
            [], errors, "a refused ingest is the path without the cache, never an error"
        )
        self.assertTrue(
            all(job.miss in (None, "seeding_refused") for job in jobs),
            "a refusal is a seeding_refused miss",
        )
        self.assertEqual(0, self.cache.growth_reserved())
        self.assertFalse(
            self.cache._ledger.grow.locked(),
            "the growth mutex was released on every exit",
        )  # noqa: SLF001
        store_peaks = list(peak["stores"].values())
        growths = [peak["stores"][job.key] - job.before for job in jobs]
        return SimpleNamespace(
            jobs=jobs,
            cap=cap,
            filled=filled,
            estimates=estimates,
            peak=peak["total"],
            samples=peak["samples"],
            paused=paused_total,
            final=final_total,
            in_flight=max(store_peaks),
            growth=max(growths),
            admitted=sum(job.hold is not None for job in jobs),
            refused=sum(job.miss is not None for job in jobs),
        )

    def report(self, label: str, seen: SimpleNamespace) -> None:
        bound = seen.cap + seen.in_flight
        print(
            f"EVIDENCE P12-S2{label}: peak={seen.peak} paused={seen.paused} final={seen.final} bound={bound} cap={seen.cap} filled={seen.filled}"
            f" estimate={max(seen.estimates)} growth_max={seen.growth} in_flight_store={seen.in_flight} projects={len(seen.jobs)} admitted={seen.admitted}"
            f" refused={seen.refused} refusals={self.cache.growth_refusals} underestimates={self.cache.growth_underestimates} samples={seen.samples}"
            f" over_bound={seen.peak - bound} over_cap_plus_growth={seen.peak - (seen.cap + seen.growth)}",
            flush=True,
        )

    def test_p12_s2_concurrent_underestimated_ingests_stay_within_cap_plus_one_store(
        self,
    ) -> None:
        seen = self.race(
            64 << 10
        )  # (room for every estimate: before W3P12-R4 all four were admitted)
        self.report("", seen)
        if self.cache.growth_underestimates == 0:
            self.skipTest(
                "setup: the estimate was not wrong, so this is not the S2 case"
            )
        for measured in (seen.peak, seen.paused, seen.final):
            self.assertLessEqual(
                measured,
                seen.cap + seen.in_flight,
                f"C7(a): the cache went {measured - (seen.cap + seen.in_flight)} bytes past the cap plus one in-flight store",
            )
        self.assertLessEqual(
            seen.peak,
            seen.cap + seen.growth + (64 << 10),
            "the peak is within the cap plus the real growth of ONE ingest (plus metadata)",
        )
        self.assertGreaterEqual(
            seen.admitted, 1, "the one ingest allowed past the cap was admitted"
        )

    def test_p12_s2_roomy_cap_several_thin_ingests_admitted_one_at_a_time_stay_within_the_bound(
        self,
    ) -> None:
        seen = self.race(
            3 * PAYLOAD
        )  # (room for about three real growths: several are admitted, each measured after the one before)
        self.report("-ROOMY", seen)
        self.assertGreaterEqual(
            seen.admitted, 2, "with room, more than one thin ingest is admitted"
        )
        for measured in (seen.peak, seen.paused, seen.final):
            self.assertLessEqual(
                measured,
                seen.cap + seen.in_flight,
                "C7(a): within the cap plus one in-flight store",
            )
        self.assertLessEqual(seen.peak, seen.cap + seen.growth + (64 << 10))


if __name__ == "__main__":
    unittest.main()
