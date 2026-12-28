"""PX11-W3 evidence S1 (worker): tests only.  External-review finding S1 (Sol, claim C7(e)) reproduced against the worker's ``forget_projects`` path.

S1: a project lock that is not free within ``FORGET_LOCK_SECONDS`` during a forget leaves the named store untouched and still advertised, yet the worker answers with the terminal outcome
``forgotten`` (the busy id only appears in ``remaining`` and in the words of ``detail``).  Nothing on the worker side tries again: once the lock is released the very next report still
advertises the store, and a later full-bundle job's ``ProjectCache.begin()`` opens that same old store and fetches into it.  Also: ``forget`` lists the cache folder once, so a store made
for a named project after that listing (while the command runs) is never looked at.

How: the project lock is held by the test itself (a second ``ProjectLock`` on the same file: ``flock`` is per open file description, so it excludes the forget in this same process); the
forget's wait is shortened by patching ``FORGET_LOCK_SECONDS`` (a bound on a wait that is known to fail, not a pause).  The old store carries a sentinel file, and the later job's
``validated`` boundary (the cache's own test seam, after the fetch and proof, while the lock is held) records which store was fetched into.  The concurrent store is made from inside the
forget's first ``read_meta`` call (after the listing, before any lock), so the interleaving is fixed.  No sleeps, no network, no controller port.  Real git, real files, real locks.

A defect that reproduces is an ``expectedFailure`` that asserts the CORRECT behaviour, so a later repair flips it (an unexpected success).  Measured facts go on one line starting ``EVIDENCE``.
The controller half of S1 (it accepts the answer and never resends) is not exercised here: this file is the worker side only.
"""

from __future__ import annotations

import shutil
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand.worker.project_cache import ProjectLock
from forgecommand.worker.runner import WorkerRunner
from tests.test_px11_w3_worker import command
from tests.test_px11_worker_cache import NEEDS_GIT, CacheWorld

SHORT_WAIT = 0.3  # (seconds: how long the forget waits for a lock the test holds; the wait is known to fail)
SENTINEL = "fc-s1-evidence-sentinel"


def evidence(**facts: Any) -> None:
    print(
        "EVIDENCE " + " ".join(f"{key}={value}" for key, value in facts.items()),
        flush=True,
    )


@unittest.skipUnless(NEEDS_GIT, "git is needed")
class S1ForgetUnderAHeldLock(CacheWorld):
    def seed(self, repository: str) -> str:
        """One cold job for ``repository``; the job directory is removed afterwards (the job is over, nothing pins the generation).  Returns the cache key."""
        source = self.project()
        sha = source.commit()
        job = self.job(
            source.bundle(sha, self.base / f"{repository}-{self.sequence}.bundle"),
            sha,
            repository_id=repository,
        )
        self.drive(job)
        shutil.rmtree(job.directory, ignore_errors=True)
        return self.key(self.context(repository))

    def advertised(self) -> list[str]:
        """The repository ids of the next report's ``project_cache`` member (the runner's own report path)."""
        inventory = self.runner.cache_inventory()
        return sorted(
            item["repository_id"] for item in (inventory or {}).get("projects", [])
        )

    def ask(self, ids: Any) -> dict[str, Any]:
        runner = SimpleNamespace(
            _cache=lambda: self.cache, cache_identity=self.runner.cache_identity
        )
        with mock.patch("forgecommand.worker.runner.FORGET_LOCK_SECONDS", SHORT_WAIT):
            return WorkerRunner._forget_projects(runner, command(ids))  # noqa: SLF001

    def forget_while_held(
        self, repository: str = "repo-a"
    ) -> tuple[str, dict[str, Any]]:
        """Seed ``repository``, mark its store, hold its lock, process ``forget_projects`` for it, then release the lock."""
        key = self.seed(repository)
        (self.cache.store_path(key) / SENTINEL).write_text(
            "the store that existed before the forget", encoding="utf-8"
        )
        lock = ProjectLock(self.cache.key_directory(key))
        lock.acquire(0.0)
        try:
            result = self.ask([repository])
        finally:
            lock.release()
        return key, result

    def later_full_bundle(self, repository: str = "repo-a") -> dict[str, Any]:
        """A later job for the same project with a full bundle (no prerequisites): ``ProjectCache.begin()``, observed at its ``validated`` boundary, then released."""
        seen: dict[str, Any] = {}
        context = self.context(repository)

        def boundary(name: str) -> None:
            if name == "validated":
                seen["sentinel_at_fetch"] = (
                    self.cache.store_path(context.key) / SENTINEL
                ).exists()

        source = self.project()
        sha = source.commit({"later.txt": b"a later full bundle\n"})
        bundle = source.bundle(sha, self.base / f"later-{repository}.bundle")
        job_dir = self.config.jobs_dir / f"later-{repository}"
        job_dir.mkdir()
        self.cache.boundary_hook = boundary
        try:
            hold = self.cache.begin(context, job_dir, bundle, sha, ())
        finally:
            self.cache.boundary_hook = None
        self.assertIsNotNone(
            hold, "the lock was free, so the later job holds the project"
        )
        assert hold is not None
        seen |= {
            "generation": hold.generation,
            "sentinel_after": (hold.store / SENTINEL).exists(),
        }
        hold.release()
        return seen

    # ---- (a) the answer and the next report
    def test_s1a_a_busy_project_is_not_answered_with_the_terminal_outcome_forgotten(
        self,
    ) -> None:
        _key, result = self.forget_while_held()
        evidence(
            part="s1a-answer",
            outcome=result["outcome"],
            forgotten=result["forgotten"],
            remaining=result["remaining"],
            detail=repr(result["detail"]),
        )
        self.assertFalse(
            result["outcome"] == "forgotten" and "repo-a" in result["remaining"],
            f"the answer is terminal '{result['outcome']}' while remaining={result['remaining']} still names the repository the command asked to forget",
        )

    def test_s1a_after_the_lock_is_released_the_next_report_does_not_advertise_the_store(
        self,
    ) -> None:
        key, result = self.forget_while_held()
        advertised = self.advertised()
        evidence(
            part="s1a-inventory",
            outcome=result["outcome"],
            remaining=result["remaining"],
            next_report=advertised,
            store_on_disk=self.cache.store_path(key).is_dir(),
            retire=(self.cache.read_meta(key) or {}).get("retire"),
        )
        self.assertNotIn(
            "repo-a",
            advertised,
            "the next report after the forget (lock released) still advertises the store the command named",
        )

    # ---- (b) a later full-bundle job
    def test_s1b_a_later_full_bundle_job_does_not_open_or_fetch_into_the_old_store(
        self,
    ) -> None:
        key, result = self.forget_while_held()
        old_generation = (self.cache.read_meta(key) or {}).get("generation")
        seen = self.later_full_bundle()
        evidence(
            part="s1b-begin",
            outcome=result["outcome"],
            remaining=result["remaining"],
            old_generation=old_generation,
            new_generation=seen["generation"],
            old_store_fetched_into=seen["sentinel_at_fetch"],
            old_store_kept_after=seen["sentinel_after"],
        )
        self.assertFalse(
            seen["sentinel_at_fetch"],
            f"begin() fetched into the store the forget named (generation {old_generation} -> {seen['generation']}, sentinel present)",
        )

    # ---- the one-shot listing
    def test_s1c_a_store_made_for_a_named_project_while_the_forget_runs_is_not_left_advertised(
        self,
    ) -> None:
        self.seed("repo-a")
        original = self.cache.read_meta
        made: dict[str, Any] = {}

        def read_meta(key: str) -> Any:
            if not made:
                made["key"] = "pending"
                made["key"] = self.seed(
                    "repo-b"
                )  # (after the forget listed the folder, before it took any lock)
            return original(key)

        self.cache.read_meta = read_meta  # type: ignore[method-assign]
        try:
            result = self.ask(["repo-a", "repo-b"])
        finally:
            self.cache.read_meta = original  # type: ignore[method-assign]
        advertised = self.advertised()
        evidence(
            part="s1c-scan",
            outcome=result["outcome"],
            forgotten=result["forgotten"],
            remaining=result["remaining"],
            next_report=advertised,
            concurrent_store_on_disk=self.cache.store_path(made["key"]).is_dir(),
        )
        self.assertNotIn(
            "repo-b",
            advertised,
            "a store made for a named project after the forget's one listing is still advertised after the 'forgotten' answer",
        )


if __name__ == "__main__":
    unittest.main()
