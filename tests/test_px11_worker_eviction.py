"""FC-PX-11 worker side, third slice (W1-C): the cap, least-recently-used eviction, seeding refusal, the weekly check and ``git gc`` (real git, real files, real locks; nothing is mocked).

The numbers are the contract's tests: 7 (a flipped byte in a pack is found by the weekly check; a failed fetch deletes the store), 9 (the sandbox argv has no cache path and a sandboxed
command cannot write the job store's objects), 10 (cap, least-recently-used whole projects, locked and pinned projects skipped, a project over half the cap not kept and not advertised, the
free-space floor, ``jobs/`` untouched, a stale-epoch store deleted) and 25 (evict and reseed repeatedly while long jobs hold pins: the CACHE's own growth stays within the cap plus one
in-flight store, the refused seeding is recorded and cleared).  Test 25 makes no claim on ``df`` growth (ECO-D-138): what a running agent writes is the space guard's, and its part of test 25
asserts what the guard does (admission blocked, overage stopped in bounded steps), not that the floor holds: ``tests/test_px11_worker_space_guard.py`` CriterionTests.  Also: ``git gc --prune=now`` after the base refs drop leaves a job store working, and the runner's own pass (cap 0, the idle rule, the loop).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from forgecommand.runtime.acp import BubblewrapCommand, CommandSpec
from forgecommand.worker.project_cache import FLOOR_BYTES, CacheMiss, ProjectCache, ProjectLock, tree_bytes
from tests.test_acp_supervisor_process import SANDBOX_PROBLEM
from tests.test_px11_worker_cache import ENV, EPOCH, EPOCH_TWO, CacheWorld, Project, git

GIB = 1 << 30


class Clock:
    """A clock that moves one second at every reading, so least-recently-used order is exact."""

    def __init__(self) -> None:
        self.now = datetime(2026, 11, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now


class Disk:
    """A filesystem for ``statvfs``: a huge one with room to spare, unless a test makes the free space depend on what the cache holds."""

    def __init__(self, total: int = 1000 * GIB, free: int = 500 * GIB, free_of: "object | None" = None) -> None:
        self.total, self.free, self.free_of = total, free, free_of

    def __call__(self, path: str) -> SimpleNamespace:  # noqa: ARG002
        free = self.free_of() if callable(self.free_of) else self.free
        return SimpleNamespace(f_bavail=max(0, free) // 4096, f_frsize=4096, f_blocks=self.total // 4096)


def digest_tree(path: Path) -> str:
    """Every path, mode and byte under ``path`` (a link by its target): the same digest before and after means nothing there was touched."""
    whole = hashlib.sha256()
    for item in sorted(path.rglob("*")):
        details = item.lstat()
        whole.update(f"{item.relative_to(path)}|{stat.S_IMODE(details.st_mode)}|{details.st_size}|".encode())
        if item.is_symlink():
            whole.update(os.readlink(item).encode())
        elif item.is_file():
            whole.update(item.read_bytes())
    return whole.hexdigest()


class Eviction(CacheWorld):
    """A cache with a clock of its own and a big disk; seeds projects the way a job does (begin, clone, release) with incompressible files, so every store has about the same size."""

    def setUp(self) -> None:
        super().setUp()
        self.clock = Clock()
        self.disk = Disk()
        self.cache = ProjectCache(self.root, self.config.jobs_dir, lock_seconds=1.0, clock=self.clock, statvfs=self.disk)
        self.runner.project_cache = self.cache
        self.sources: dict[str, Project] = {}
        self.count = 0

    def seed(self, repo: str, *, payload: int = 30000, sha: str | None = None, source: Project | None = None) -> SimpleNamespace:
        """One job of ``repo``: a full bundle, the begin, the hard-linked clone, the release.  The job directory is left in place (the job is 'running': its record pins the generation)."""
        self.count += 1
        origin = source or self.sources.get(repo)
        if origin is None:
            origin = self.sources[repo] = Project(self.base / f"origin-{self.count}", "sha1")
        commit = sha or origin.commit({f"payload-{self.count}.bin": os.urandom(payload)})
        bundle = origin.bundle(commit, self.base / f"bundle-{self.count}.bundle")
        job_dir = self.config.jobs_dir / f"job-{self.count}"
        job_dir.mkdir()
        if getattr(self.runner, "job_groups", None) is not None:
            self.runner.job_groups.note_folder(job_dir.name)      # (PX-R7 C2: a folder this worker process made, as the executor notes it; never counted by a timestamp)
        context = self.context(repo)
        hold = self.cache.begin(context, job_dir, bundle, commit, [])
        if hold is not None:
            hold.clone_into(job_dir / "repo.git", commit)
            hold.release()
        return SimpleNamespace(repo=repo, key=context.key, sha=commit, job_dir=job_dir, hold=hold, source=origin)

    def end(self, *jobs: SimpleNamespace) -> None:
        """The job is over and its directory is gone (today's cleanup): its pin ends."""
        for job in jobs:
            shutil.rmtree(job.job_dir, ignore_errors=True)

    def total(self) -> int:
        return sum(tree_bytes(self.cache.key_directory(key)) for key in self.cache.keys())

    def present(self, *jobs: SimpleNamespace) -> list[bool]:
        return [(self.cache.key_directory(job.key) / "store.git").is_dir() for job in jobs]


class CapAndLeastRecentlyUsed(Eviction):
    def test_10_over_the_cap_whole_projects_go_least_recently_used_first(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(a, b, c)
        sizes = [tree_bytes(self.cache.key_directory(job.key)) for job in (a, b, c)]
        summary = self.cache.enforce(sum(sizes) - 1, epoch=EPOCH)
        self.assertEqual([a.key], summary["evicted"], "a was used first and longest ago")
        self.assertEqual([False, True, True], self.present(a, b, c))
        self.assertFalse(summary["over_cap_after"])
        self.assertEqual([], summary["skipped_locked"] + summary["skipped_pinned"])
        self.assertFalse(self.cache.key_directory(a.key).exists(), "the whole project folder is gone, lock file included")
        self.assertEqual(sizes[1] + sizes[2], summary["total_bytes"])

    def test_10_a_use_refreshes_last_used_so_the_order_follows_use_not_creation(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        before = self.cache.read_meta(a.key)["last_used"]
        again = self.seed("a", sha=a.sha, source=a.source)      # (the same commit again: nothing grows, but a is used now)
        self.assertGreater(self.cache.read_meta(a.key)["last_used"], before)
        self.end(a, b, c, again)
        total = self.total()
        summary = self.cache.enforce(total - 1, epoch=EPOCH)
        self.assertEqual([b.key], summary["evicted"])
        self.assertEqual([True, False, True], self.present(a, b, c))

    def test_10_last_used_falls_back_to_the_meta_file_time(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(a, b, c)
        for job, age in ((a, 100), (b, 300), (c, 200)):      # (meta without last_used: the order is the file's modification time, b the oldest)
            meta = self.cache.read_meta(job.key)
            del meta["last_used"]
            path = self.cache.meta_path(job.key)
            path.write_text(json.dumps(meta))
            os.utime(path, (1_800_000_000 - age, 1_800_000_000 - age))
        summary = self.cache.enforce(self.total() - 1, epoch=EPOCH)
        self.assertEqual([b.key], summary["evicted"])

    def test_10_a_locked_project_is_skipped_and_the_next_one_goes(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(a, b, c)
        held = ProjectLock(self.cache.key_directory(a.key))
        held.acquire(1.0)
        self.addCleanup(held.release)
        before = digest_tree(self.cache.key_directory(a.key))
        summary = self.cache.enforce(self.total() - 1, epoch=EPOCH)
        self.assertEqual([a.key], summary["skipped_locked"])
        self.assertEqual([b.key], summary["evicted"], "the least recently used project that is not locked")
        self.assertEqual([True, False, True], self.present(a, b, c))
        self.assertEqual(before, digest_tree(self.cache.key_directory(a.key)), "a locked project is not touched at all")

    def test_10_a_pinned_project_is_skipped_and_the_next_one_goes(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(b, c)      # (a's job is still running: its record pins a's generation)
        summary = self.cache.enforce(self.total() - 1, epoch=EPOCH)
        self.assertEqual([a.key], summary["skipped_pinned"])
        self.assertEqual([b.key], summary["evicted"])
        self.assertEqual([True, False, True], self.present(a, b, c))

    def test_10_a_job_store_with_no_record_pins_every_project(self) -> None:
        a, b = self.seed("a"), self.seed("b")
        c = self.seed("c")
        self.end(a, b, c)
        (self.config.jobs_dir / "old-job" / "repo.git").mkdir(parents=True)      # (a job store from before the cache existed: nothing says what it references)
        summary = self.cache.enforce(0, epoch=EPOCH)
        self.assertEqual([], summary["evicted"])
        self.assertEqual(sorted([a.key, b.key, c.key]), sorted(summary["skipped_pinned"]))
        self.assertTrue(summary["over_cap_after"])

    def test_10_cap_zero_evicts_everything_that_is_not_pinned(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(a, c)
        summary = self.cache.enforce(0, epoch=EPOCH)
        self.assertEqual(sorted([a.key, c.key]), sorted(summary["evicted"] + summary["stale_deleted"]))
        self.assertEqual([False, True, False], self.present(a, b, c))
        self.assertEqual([b.key], summary["skipped_pinned"])

    def test_10_the_free_space_floor_is_honoured_through_an_injected_statvfs(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(a, b, c)
        used = self.total()
        floor = 10 * GIB      # (10 % of a 100 GiB filesystem; the cap itself is far away)
        self.disk.total = 100 * GIB
        self.disk.free_of = lambda: floor + (used - 1) - self.total()      # free space shrinks as the cache grows: just short of the floor now
        free, found_floor = self.cache.floor()
        self.assertEqual(floor, found_floor)
        self.assertLess(free, floor)
        summary = self.cache.enforce(10 * used, epoch=EPOCH)
        self.assertEqual([a.key], summary["evicted"], "one project is enough to bring the free space back to the floor")
        self.assertFalse(summary["over_cap_after"])
        self.assertFalse(self.cache.seeding_refused())

    def test_10_the_floor_is_two_gib_or_ten_percent_whichever_is_more(self) -> None:
        self.disk.total, self.disk.free = 5 * GIB, 3 * GIB
        self.assertEqual((3 * GIB, FLOOR_BYTES), self.cache.floor())
        self.disk.total = 100 * GIB
        self.assertEqual(10 * GIB, self.cache.floor()[1])

    def test_10_jobs_are_untouched_byte_for_byte(self) -> None:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(a, b)      # (c's job keeps running)
        survivors = digest_tree(self.config.jobs_dir)
        self.cache.enforce(0, epoch=EPOCH)
        self.assertEqual([False, False, True], self.present(a, b, c))
        self.assertEqual(survivors, digest_tree(self.config.jobs_dir))
        git(c.job_dir / "repo.git", "fsck", "--no-dangling")
        self.cache.enforce(0, epoch=EPOCH_TWO)      # a stale-epoch pass over a pinned store changes no job either
        self.assertEqual(survivors, digest_tree(self.config.jobs_dir))

    def test_10_a_store_of_another_epoch_or_with_unreadable_meta_is_deleted(self) -> None:
        old, junk, current = self.seed("old"), self.seed("junk"), self.seed("current")
        self.end(old, junk, current)
        self.cache.cap_bytes = None
        newer = CacheWorld.context(self, "new", epoch=EPOCH_TWO)
        self.assertNotEqual(old.key, newer.key)
        self.cache.meta_path(junk.key).write_text("{ not json")
        summary = self.cache.enforce(None, epoch=EPOCH)
        self.assertEqual([junk.key], summary["stale_deleted"], "only the unreadable one: the others are of the current epoch")
        # the enrollment is reset: the epoch changes, so everything made under the old one is stale
        summary = self.cache.enforce(None, epoch=EPOCH_TWO)
        self.assertEqual(sorted([old.key, current.key]), sorted(summary["stale_deleted"]))
        self.assertEqual([], self.cache.keys())

    def test_10_a_pinned_store_of_another_epoch_waits_for_its_job(self) -> None:
        old = self.seed("old")
        summary = self.cache.enforce(None, epoch=EPOCH_TWO)
        self.assertEqual([old.key], summary["skipped_pinned"])
        self.assertTrue(self.present(old)[0])
        self.end(old)
        self.assertEqual([old.key], self.cache.enforce(None, epoch=EPOCH_TWO)["stale_deleted"])

    def test_without_epoch_or_cap_only_unreadable_stores_go(self) -> None:
        a, b = self.seed("a"), self.seed("b")
        self.end(a, b)
        self.cache.meta_path(a.key).write_text("[]")
        summary = self.cache.enforce(None)
        self.assertEqual([a.key], summary["stale_deleted"])
        self.assertEqual([False, True], self.present(a, b))


class OverHalfTheCap(Eviction):
    def test_10_a_store_over_half_the_cap_is_deleted_after_the_jobs_clone_and_never_advertised(self) -> None:
        probe = self.seed("probe")
        size = tree_bytes(self.cache.key_directory(probe.key))
        self.end(probe)
        self.cache.enforce(0, epoch=EPOCH)
        self.cache.cap_bytes = size      # (the store is bigger than cap/2)
        big = self.seed("big", payload=30000)
        self.assertIsNotNone(big.hold)
        self.assertFalse(self.cache.key_directory(big.key).exists(), "deleted under the lock after the clone")
        self.assertEqual([], self.cache.inventory(self.runner.cache_identity()))
        # the job's own store is complete and independent
        self.assertEqual(big.sha, git(big.job_dir / "repo.git", "rev-parse", "refs/forgecommand/base"))
        git(big.job_dir / "repo.git", "fsck", "--no-dangling")
        self.assertIn(big.sha, git(big.job_dir / "repo.git", "log", "--format=%H", "refs/forgecommand/base"))
        # the next job of that project ships full and nothing is kept again
        again = self.seed("big", payload=30000)
        self.assertFalse(self.cache.key_directory(again.key).exists())
        self.assertEqual({"state": "pinned", "key": big.key, "generation": 1}, json.loads((big.job_dir / "cache-ref.json").read_text()))
        self.assertEqual(2, json.loads((again.job_dir / "cache-ref.json").read_text())["generation"], "generation numbers are not reused")

    def test_10_over_half_the_cap_and_pinned_by_another_job_is_retired_then_deleted_once_unpinned(self) -> None:
        probe = self.seed("probe")
        size = tree_bytes(self.cache.key_directory(probe.key))
        self.end(probe)
        self.cache.enforce(0, epoch=EPOCH)
        self.cache.cap_bytes = 10 * size      # (roomy: the first job's store is a small share)
        first = self.seed("big")
        self.assertTrue(self.present(first)[0])
        self.cache.cap_bytes = size      # (the cap shrinks, or the project grows: the store is now over half)
        second = self.seed("big", sha=first.sha, source=first.source)
        self.assertTrue(self.present(second)[0], "first's job still references the generation, so the store stays")
        meta = self.cache.read_meta(second.key)
        self.assertIs(True, meta["retire"])
        self.assertEqual([], self.cache.inventory(self.runner.cache_identity()), "a retired store is not advertised")
        self.assertEqual(1, meta["generation"])
        # while retired and pinned, a new job makes no new copy and takes the no-cache path
        third = self.seed("big", sha=first.sha, source=first.source)
        self.assertIsNone(third.hold)
        self.assertEqual({"state": "none"}, json.loads((third.job_dir / "cache-ref.json").read_text()))
        # the pass leaves it while a job store references it, and deletes it when the pins end
        self.assertEqual([first.key], self.cache.enforce(size, epoch=EPOCH)["skipped_pinned"])
        self.end(first, second)
        self.assertEqual([first.key], self.cache.enforce(size, epoch=EPOCH)["stale_deleted"])
        self.assertFalse(self.cache.key_directory(first.key).exists())

    def test_10_a_crash_that_left_a_big_store_is_caught_by_the_next_pass(self) -> None:
        job = self.seed("big")
        self.end(job)
        size = tree_bytes(self.cache.key_directory(job.key))
        summary = self.cache.enforce(size, epoch=EPOCH)      # (nothing ran the over-half rule at release: the pass does)
        self.assertEqual([job.key], summary["stale_deleted"])

    def test_executor_path_a_big_project_is_not_kept_and_the_report_lists_nothing(self) -> None:
        source = self.project()
        base = source.commit({"payload.bin": os.urandom(30000)})
        bundle = source.bundle(base, self.base / "b.bundle")
        self.runner.cache_cap_bytes = 20000
        job = self.job(bundle, base)
        self.drive(job)
        self.assertTrue(job.workcopy.from_cache)
        self.assertEqual([], self.cache.keys() and [key for key in self.cache.keys() if (self.cache.key_directory(key) / "store.git").is_dir()])
        self.assertEqual({"version": 1, "projects": []}, self.runner.cache_inventory())
        self.assertEqual(base, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual(20000, self.cache.cap_bytes)


class SeedingRefusal(Eviction):
    def pinned_over_cap(self) -> tuple[SimpleNamespace, SimpleNamespace, SimpleNamespace, int]:
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        cap = self.total() - 1
        self.cache.cap_bytes = cap
        summary = self.cache.enforce(cap, epoch=EPOCH)      # (every job is still running: nothing can go)
        self.assertEqual([], summary["evicted"])
        self.assertTrue(summary["over_cap_after"])
        return a, b, c, cap

    def test_25_refused_seeding_ships_full_with_no_cache_and_is_recorded_then_cleared(self) -> None:
        a, b, c, cap = self.pinned_over_cap()
        self.assertTrue(self.cache.seeding_refused())
        self.assertEqual(1, self.cache.refusal_events)
        refused = self.seed("new-empty")      # an empty-prerequisite job: today's full path, record none
        self.assertIsNone(refused.hold)
        self.assertEqual({"state": "none"}, json.loads((refused.job_dir / "cache-ref.json").read_text()))
        self.assertFalse((self.cache.key_directory(refused.key) / "store.git").exists(), "no new store was made")
        self.assertEqual(1, self.cache.refused_seedings)
        # an incremental job for a project the cache does not hold: a miss with the reason, which asks for the full bundle
        origin = Project(self.base / "inc", "sha1")
        first = origin.commit()
        second = origin.commit()
        bundle = origin.bundle(second, self.base / "inc.bundle", (first,))
        job_dir = self.config.jobs_dir / "job-inc"
        job_dir.mkdir()
        with self.assertRaises(CacheMiss) as caught:
            self.cache.begin(self.context("new-incremental"), job_dir, bundle, second, [first])
        self.assertEqual("seeding_refused", caught.exception.reason)
        self.assertEqual(2, self.cache.refused_seedings)
        self.assertFalse((self.cache.key_directory(self.context("new-incremental").key) / "store.git").exists())
        # a project the cache already holds, with a valid store, keeps being served (no new copy is made)
        used = self.seed("a", sha=a.sha, source=a.source)
        self.assertIsNotNone(used.hold)
        self.assertEqual(2, self.cache.refused_seedings)
        # the jobs end, a pass evicts, and the refusal is cleared
        self.end(a, b, c, used, refused)
        summary = self.cache.enforce(cap, epoch=EPOCH)
        self.assertFalse(summary["over_cap_after"])
        self.assertFalse(self.cache.seeding_refused())
        fresh = self.seed("new-empty", sha=refused.sha, source=refused.source)
        self.assertIsNotNone(fresh.hold, "seeding works again")
        self.assertEqual(1, self.cache.refusal_events)

    def test_25_a_damaged_store_is_not_reseeded_while_seeding_is_refused(self) -> None:
        a, b, c, cap = self.pinned_over_cap()
        self.cache.meta_path(a.key).write_text("{}")      # (a's meta is unusable: it would be reseeded as a new generation)
        again = self.seed("a", sha=a.sha, source=a.source)
        self.assertIsNone(again.hold, "no new generation while seeding is refused: the full no-cache path")
        self.assertEqual({"state": "none"}, json.loads((again.job_dir / "cache-ref.json").read_text()))

    def test_25_the_refusal_survives_a_restart_and_a_second_cache_object(self) -> None:
        self.pinned_over_cap()
        other = ProjectCache(self.root, self.config.jobs_dir)
        self.assertTrue(other.seeding_refused())

    def test_25_executor_path_refused_seeding_takes_todays_full_path_and_the_job_runs(self) -> None:
        self.pinned_over_cap()
        self.runner.cache_cap_bytes = self.cache.cap_bytes
        source = self.project()
        base = source.commit()
        job = self.job(source.bundle(base, self.base / "full.bundle"), base)
        self.drive(job)
        self.assertFalse(job.workcopy.from_cache)
        self.assertEqual({"state": "none", "workspace_mode": "full"}, json.loads((job.directory / "cache-ref.json").read_text()))
        self.assertEqual(base, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual(["accept"], self.client.posts[-1:])

    def test_25_the_cache_stays_within_the_cap_plus_one_store_while_long_jobs_hold_pins(self) -> None:
        probe = self.seed("probe")
        one = tree_bytes(self.cache.key_directory(probe.key))
        self.end(probe)
        self.cache.enforce(0, epoch=EPOCH)
        cap = int(5.5 * one)      # (a project used twice holds about two payloads: still under half the cap)
        self.cache.cap_bytes = cap
        longest = 0
        running: list[tuple[int, SimpleNamespace]] = []
        seeded_after_clear = False
        refused_seen = cleared_seen = False
        stored: set[str] = set()
        evicted_once: set[str] = set()
        reseeded: set[str] = set()
        for step in range(40):
            for ends, job in [item for item in running if item[0] <= step]:
                self.end(job)
            running = [item for item in running if item[0] > step]
            if step % 5 == 4:
                self.cache.enforce(cap, epoch=EPOCH)      # (the six-hourly pass)
            was_refused = self.cache.seeding_refused()
            job = self.seed(f"repo-{step % 12}")
            running.append((step + 4 + (step % 3), job))      # (each job lasts four to six more rounds: most are still running when the next arrive)
            longest = max([longest, *(tree_bytes(self.cache.key_directory(key)) for key in self.cache.keys())])
            self.assertLessEqual(self.total(), cap + longest, f"step {step}: the cache grew beyond the cap and one in-flight store")
            if job.hold is None:
                self.assertTrue(was_refused or self.cache.seeding_refused(), "only a refusal makes a job skip the cache here")
            refused_seen = refused_seen or self.cache.seeding_refused()
            cleared_seen = cleared_seen or (refused_seen and not self.cache.seeding_refused())
            if refused_seen and cleared_seen and job.hold is not None:
                seeded_after_clear = True
            now_stored = {key for key in self.cache.keys() if (self.cache.key_directory(key) / "store.git").is_dir()}
            evicted_once |= stored - now_stored
            if job.hold is not None and job.key in evicted_once and job.key in now_stored and job.key not in stored:
                reseeded.add(job.key)
            stored = now_stored
        self.assertTrue(refused_seen, "pinned stores kept the cache over its cap, so seeding was refused")
        self.assertGreaterEqual(self.cache.refused_seedings, 1)
        self.assertGreaterEqual(self.cache.refusal_events, 1)
        self.assertTrue(cleared_seen, "a later pass met the cap and cleared the refusal")
        self.assertTrue(seeded_after_clear)
        self.assertTrue(reseeded, "a project was evicted and later seeded again")
        for _ends, job in running:
            self.end(job)
        self.cache.enforce(cap, epoch=EPOCH)
        self.assertLessEqual(self.total(), cap)
        self.assertFalse(self.cache.seeding_refused())


class WeeklyCheck(Eviction):
    def corrupt_commit_in_pack(self, store: Path) -> None:
        """Pack the store and flip a byte inside a commit's compressed bytes (the check reads commits and trees; ``--connectivity-only`` never reads blobs)."""
        git(store, "gc", "-q")
        for pack in (store / "objects" / "pack").glob("*.pack"):
            for line in git(store, "verify-pack", "-v", str(pack.with_suffix(".idx"))).splitlines():
                fields = line.split()
                if len(fields) >= 5 and fields[1] == "commit":
                    at = int(fields[4]) + int(fields[3]) // 2 + 1
                    os.chmod(pack, 0o644)
                    with open(pack, "r+b") as handle:
                        handle.seek(at)
                        byte = handle.read(1)
                        handle.seek(at)
                        handle.write(bytes([byte[0] ^ 0xFF]))
                    return
        self.fail("no commit found to corrupt")

    def test_7_a_flipped_byte_in_a_pack_is_found_by_the_weekly_check_only_when_idle_and_due(self) -> None:
        job = self.seed("a")
        other = self.seed("b")
        self.end(job, other)
        week = datetime(2026, 12, 1, tzinfo=UTC)
        first = self.cache.integrity_pass(idle=True, now=week)
        self.assertEqual(sorted([job.key, other.key]), sorted(first["checked"]), "a sound store passes and its check time is recorded")
        self.assertEqual(week.isoformat(), self.cache.read_meta(job.key)["last_fsck"])
        store = self.cache.store_path(job.key)
        self.corrupt_commit_in_pack(store)
        # one day later: not due, so nothing runs and the damaged store is still there
        early = self.cache.integrity_pass(idle=True, now=week + timedelta(days=1))
        self.assertEqual([], early["checked"] + early["deleted"])
        self.assertEqual(sorted([job.key, other.key]), sorted(early["not_due"]))
        self.assertTrue(store.is_dir())
        # eight days later but a job is running: not idle, so nothing runs
        busy = self.cache.integrity_pass(idle=False, now=week + timedelta(days=8))
        self.assertEqual({"idle": False, "checked": [], "deleted": [], "skipped_locked": [], "not_due": []}, busy)
        self.assertTrue(store.is_dir())
        # a locked project is skipped, never deleted
        held = ProjectLock(self.cache.key_directory(job.key))
        held.acquire(1.0)
        locked = self.cache.integrity_pass(idle=True, now=week + timedelta(days=8))
        held.release()
        self.assertEqual([job.key], locked["skipped_locked"])
        self.assertEqual([other.key], locked["checked"])
        self.assertTrue(store.is_dir())
        # idle and due: the check fails, the damaged store is deleted and the sound one stays
        late = self.cache.integrity_pass(idle=True, now=week + timedelta(days=8))
        self.assertEqual([job.key], late["deleted"])
        self.assertEqual([other.key], late["not_due"], "the sound store was checked a moment ago")
        self.assertFalse(self.cache.key_directory(job.key).exists())
        self.assertEqual([other.key], [item["cache_key"] for item in self.cache.inventory(self.runner.cache_identity())])

    def test_7_the_runners_pass_runs_the_check_only_with_no_active_job(self) -> None:
        job = self.seed("a")
        self.end(job)
        self.corrupt_commit_in_pack(self.cache.store_path(job.key))
        self.runner.active_jobs = lambda: [object()]      # type: ignore[method-assign]
        busy = self.runner.cache_maintenance_once()
        self.assertFalse(busy["integrity"]["idle"])
        self.assertTrue(self.cache.store_path(job.key).is_dir())
        self.runner.active_jobs = lambda: []      # type: ignore[method-assign]
        idle = self.runner.cache_maintenance_once()
        self.assertEqual([job.key], idle["integrity"]["deleted"])

    def test_7_a_failed_fetch_deletes_the_store(self) -> None:
        first = self.seed("a")
        self.end(first)
        origin = first.source
        second = origin.commit({"more.bin": os.urandom(20000)})
        bundle = origin.bundle(second, self.base / "next.bundle", (first.sha,))
        data = bytearray(bundle.read_bytes())
        data[len(data) - 40] ^= 0xFF      # (inside the pack: the header is fine, the fetch is not)
        bundle.write_bytes(bytes(data))
        job_dir = self.config.jobs_dir / "job-next"
        job_dir.mkdir()
        with self.assertRaises(CacheMiss) as caught:
            self.cache.begin(self.context("a"), job_dir, bundle, second, [first.sha])
        self.assertEqual("damaged", caught.exception.reason)
        self.assertFalse(self.cache.store_path(first.key).exists(), "the store is deleted (the next job ships full)")
        self.assertEqual([], self.cache.inventory(self.runner.cache_identity()))


class GarbageCollection(Eviction):
    def test_gc_prune_now_after_the_base_refs_drop_leaves_a_job_store_working(self) -> None:
        origin = Project(self.base / "chain", "sha1")
        commits = [origin.commit({f"payload-{n}.bin": os.urandom(4000)}) for n in range(10)]
        context = self.context("chain")
        jobs = []
        for number, commit in enumerate(commits[:8]):      # (eight bases: all kept)
            prerequisites = (commits[number - 1],) if number else ()
            job_dir = self.config.jobs_dir / f"chain-{number}"
            job_dir.mkdir()
            hold = self.cache.begin(context, job_dir, origin.bundle(commit, self.base / f"chain-{number}.bundle", prerequisites), commit, list(prerequisites))
            assert hold is not None
            hold.clone_into(job_dir / "repo.git", commit)
            hold.release()
            jobs.append(job_dir)
        store = self.cache.store_path(context.key)
        self.assertEqual(8, len(self.cache.read_meta(context.key)["bases"]))
        stray = subprocess.run(["git", "-C", str(store), "hash-object", "-w", "--stdin"], input=b"unreferenced bytes\n", capture_output=True, env=ENV, check=True).stdout.decode().strip()
        git(store, "cat-file", "-e", stray)
        job_store = jobs[0] / "repo.git"
        # the ninth base drops the oldest ref: git gc --prune=now runs on the store, under the lock, so the unreferenced object goes
        job_dir = self.config.jobs_dir / "chain-8"
        job_dir.mkdir()
        hold = self.cache.begin(context, job_dir, origin.bundle(commits[8], self.base / "chain-8.bundle", (commits[7],)), commits[8], [commits[7]])
        assert hold is not None
        self.assertNotIn(f"refs/forgecommand/bases/{commits[0]}", git(store, "for-each-ref", "--format=%(refname)").splitlines())
        self.assertNotEqual(0, subprocess.run(["git", "-C", str(store), "cat-file", "-e", stray], capture_output=True, env=ENV).returncode, "gc --prune=now removed what nothing reaches")
        hold.release()
        git(store, "fsck", "--no-dangling")
        # the job store made from the first base is complete and independent: log, fsck and a bundle still work
        self.assertEqual(commits[0], git(job_store, "rev-parse", "refs/forgecommand/base"))
        self.assertEqual([commits[0]], git(job_store, "log", "--format=%H", "refs/forgecommand/base").splitlines())
        git(job_store, "fsck", "--no-dangling")
        git(job_store, "cat-file", "-p", f"{commits[0]}^{{tree}}")


class RunnerPass(Eviction):
    def test_a_cap_of_zero_from_the_controller_evicts_everything_not_pinned(self) -> None:
        a, b = self.seed("a"), self.seed("b")
        self.end(a)
        self.runner.negotiate_cache({"capabilities": {"project_cache": {"versions": [1], "cache_epoch": EPOCH, "cap_bytes": 0}}})
        self.assertIsNone(self.runner.cache_epoch)
        self.assertTrue(self.runner.cache_evict_all)
        self.assertTrue(self.runner.cache_wake.is_set(), "the cache loop is woken at once")
        found = self.runner.cache_maintenance_once()
        self.assertEqual([a.key], found["enforce"]["evicted"] + found["enforce"]["stale_deleted"])
        self.assertEqual([b.key], found["enforce"]["skipped_pinned"])
        self.runner.negotiate_cache({"capabilities": {"project_cache": {"versions": [1], "cache_epoch": EPOCH, "cap_bytes": 10 ** 9}}})
        self.assertFalse(self.runner.cache_evict_all)

    def test_the_runner_has_a_cache_loop_and_runs_a_pass_with_its_cap(self) -> None:
        self.assertIn("project-cache", [name for name, _target in self.runner.loops()])
        self.assertEqual(6 * 3600, self.runner.cache_pass_seconds)
        a, b, c = (self.seed(name) for name in ("a", "b", "c"))
        self.end(a, b, c)
        self.runner.cache_cap_bytes = self.total() - 1
        found = self.runner.cache_maintenance_once()
        self.assertEqual([a.key], found["enforce"]["evicted"])

    def test_a_pass_after_a_reset_deletes_the_old_epochs_stores(self) -> None:
        a = self.seed("a")
        self.end(a)
        self.runner.cache_epoch, self.runner.cache_cap_bytes = EPOCH_TWO, 10 ** 9
        found = self.runner.cache_maintenance_once()
        self.assertEqual([a.key], found["enforce"]["stale_deleted"])


@unittest.skipUnless(shutil.which("git"), "git is needed")
class SandboxTests(Eviction):
    """Test 9.  The argv builder is ``BubblewrapCommand.for_command`` with the ``git-inspect`` kind (the one that mounts a worktree's Git metadata, which is the job store)."""

    def test_9_the_sandbox_argv_has_no_cache_path_and_the_job_stores_objects_cannot_be_written(self) -> None:
        self.assertIsNone(SANDBOX_PROBLEM, "this test needs a working bubblewrap and is never skipped: " + str(SANDBOX_PROBLEM))
        source = self.project()
        base = source.commit({"payload.bin": os.urandom(20000)})
        job = self.job(source.bundle(base, self.base / "b.bundle"), base)
        self.drive(job)
        self.assertTrue(job.workcopy.from_cache)
        cache_paths = [str(self.cache.root), self.cache.key_directory(self.key()).name, "/cache/v1"]
        probe = job.workcopy.store / "objects" / "probe-write"
        command = BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/touch", (str(probe),), "git-inspect", False), worktree=job.workcopy.work)
        for argument in command.arguments:
            for path in cache_paths:
                self.assertNotIn(path, argument, "the project cache is never mounted into the agent sandbox")
        self.assertIn(str(job.workcopy.store.resolve()), command.arguments, "the job's own store is mounted (read-only)")
        written = subprocess.run(command.arguments, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(0, written.returncode)
        self.assertIn("Read-only file system", written.stdout + written.stderr)
        self.assertFalse(probe.exists())
        # the cache is not even visible inside the sandbox
        listing = BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/ls", (str(self.cache.root),), "git-inspect", False), worktree=job.workcopy.work)
        seen = subprocess.run(listing.arguments, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(0, seen.returncode)
        self.assertIn("No such file or directory", seen.stdout + seen.stderr)
        # and a read of the job store's objects through the sandbox works (it is a real, readable store)
        read = BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/git", ("-C", "/workspace", "log", "--format=%H"), "git-inspect", False), worktree=job.workcopy.work)
        log = subprocess.run(read.arguments, capture_output=True, text=True, timeout=30)
        self.assertEqual((0, base), (log.returncode, log.stdout.strip()), log.stderr)


if __name__ == "__main__":
    unittest.main()
