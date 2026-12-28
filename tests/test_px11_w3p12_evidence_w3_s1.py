"""W3P12-EVIDENCE-D (worker), W3 S1: tests only.  A forget whose marker lands after ``begin()`` has validated the store, before ``CacheHold.clone_into``.

Rule (ECO-D-162, claim C7(e)): once the deletion marker (``cache/v1/<key>.forget``) is recorded, the racing job takes the path without the cache and uses nothing more from that
store.  ``begin()`` checks the marker before the ingest and at the start of every write step, but its last check is before ``boundary("validated")``; ``clone_into`` does not check
it, so a marker recorded at that boundary is followed by a hard-linked clone of the marked store into the job.

How: the job runs in a thread and is held at the cache's own ``validated`` boundary (``threading.Event``, every wait bounded; no sleep decides the order).  The forget runs in the
test thread through the runner's ``forget_projects`` handler with a short project-lock wait (the job holds the lock, so the wait is known to fail; the marker is written first, under
the free write gate).  Every ``clone`` git command is recorded with its source path and whether that source was marked at that moment.  Real git, real files, real locks; no
network, no controller port.

A defect that reproduces is an ``expectedFailure`` asserting the CORRECT behaviour, so a repair flips it (an unexpected success).  A setup that does not reach the race is a skip, never
a counted failure.  Measured facts go on one line starting ``EVIDENCE W3-S1:``.
"""

from __future__ import annotations

import shutil
import subprocess
import threading
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand.worker.project_cache import CacheMiss, WorkCopyError
from forgecommand.worker.runner import WorkerRunner
from tests.test_px11_w3_worker import command
from tests.test_px11_worker_cache import NEEDS_GIT, CacheWorld

SHORT_WAIT = 0.3  # (seconds: the forget's wait for the project lock the held job owns; known to fail)
HOLD_LIMIT = 60.0  # (seconds: a bound on every Event wait and join, so a broken build fails instead of hanging)
REPOSITORY = "repo-a"


@unittest.skipUnless(NEEDS_GIT, "git is needed")
class W3S1ForgetAtValidatedThenClone(CacheWorld):
    def seed(self) -> str:
        source = self.project()
        sha = source.commit()
        job = self.job(
            source.bundle(sha, self.base / f"seed-{self.sequence}.bundle"),
            sha,
            repository_id=REPOSITORY,
        )
        self.drive(job)
        shutil.rmtree(job.directory, ignore_errors=True)
        return self.key(self.context(REPOSITORY))

    def forget(self) -> dict[str, Any]:
        runner = SimpleNamespace(
            _cache=lambda: self.cache, cache_identity=self.runner.cache_identity
        )
        with mock.patch("forgecommand.worker.runner.FORGET_LOCK_SECONDS", SHORT_WAIT):
            return WorkerRunner._forget_projects(runner, command([REPOSITORY]))  # noqa: SLF001

    def watch_clones(self, key: str) -> list[dict[str, Any]]:
        clones: list[dict[str, Any]] = []
        git = self.cache.git
        original = git.run_hardened

        def run_hardened(cwd: Any, *args: Any, **kwargs: Any) -> Any:
            if "clone" in [str(item) for item in args]:
                source = str(args[-2])
                clones.append(
                    {
                        "source": source,
                        "cache_store": source == str(self.cache.store_path(key)),
                        "marked": self.cache.tombstoned(key),
                    }
                )
            return original(cwd, *args, **kwargs)

        git.run_hardened = run_hardened  # type: ignore[method-assign]
        self.addCleanup(setattr, git, "run_hardened", original)
        return clones

    def test_w3_s1_a_marker_at_validated_is_honoured_by_clone_into(self) -> None:
        key = self.seed()
        source = self.project()
        sha = source.commit({"later.txt": b"a later full bundle\n"})
        job = self.job(
            source.bundle(sha, self.base / f"later-{self.sequence}.bundle"),
            sha,
            repository_id=REPOSITORY,
        )
        clones = self.watch_clones(key)
        reached, resume, outcome = threading.Event(), threading.Event(), {}

        def hook(name: str) -> None:
            if name == "validated" and not reached.is_set():
                reached.set()
                resume.wait(HOLD_LIMIT)

        self.cache.boundary_hook = hook
        self.addCleanup(resume.set)

        def body() -> None:
            try:
                self.drive(job)
            except BaseException as exc:  # noqa: BLE001 - reported to the test thread
                outcome["error"] = exc

        thread = threading.Thread(target=body, daemon=True)
        thread.start()
        if not reached.wait(HOLD_LIMIT):
            self.skipTest("setup: the job never reached boundary('validated')")
        answer = self.forget()
        marked = self.cache.tombstoned(key)
        early = list(clones)
        resume.set()
        thread.join(HOLD_LIMIT)
        self.cache.boundary_hook = None
        if thread.is_alive() or not marked or early:
            self.skipTest(
                f"setup: alive={thread.is_alive()} marked={marked} early_clones={early}"
            )
        from_marked = [
            clone for clone in clones if clone["cache_store"] and clone["marked"]
        ]
        print(
            "EVIDENCE W3-S1: forget_outcome="
            + str(answer.get("outcome"))
            + " cloned_from="
            + (",".join(clone["source"] for clone in clones) or "none")
            + f" from_marked_store={bool(from_marked)} from_cache={job.workcopy.from_cache}"
            + f" error={outcome.get('error')!r}",
            flush=True,
        )
        self.assertNotIn("error", outcome, f"the job failed: {outcome.get('error')!r}")
        self.assertEqual(
            [],
            from_marked,
            "clone_into cloned from the store a forget had marked (no marker check after validated)",
        )
        self.assertFalse(job.workcopy.from_cache, "the job used the marked store")
        self.assertEqual(sha, self.cache.git.resolve(job.workcopy.work, "HEAD"))

    # ---- W3P12-R4: the same gate span, for an incremental input, for the copy_into fallback, and a marker that bypassed the gate
    def seed_source(self) -> tuple[Any, str, str]:
        source = self.project()
        sha = source.commit()
        job = self.job(
            source.bundle(sha, self.base / f"seed-{self.sequence}.bundle"),
            sha,
            repository_id=REPOSITORY,
        )
        self.drive(job)
        shutil.rmtree(job.directory, ignore_errors=True)
        return source, sha, self.key(self.context(REPOSITORY))

    def test_w3_s1_incremental_input_a_marker_at_validated_is_a_forgotten_miss_before_accept(
        self,
    ) -> None:
        source, first, key = self.seed_source()
        second = source.commit({"later.txt": b"an incremental change\n"})
        bundle = source.bundle(
            second, self.base / f"inc-{self.sequence}.bundle", (first,)
        )
        job_dir = self.config.jobs_dir / "inc-job"
        job_dir.mkdir(parents=True)
        clones = self.watch_clones(key)
        reached, resume, outcome = threading.Event(), threading.Event(), {}

        def hook(name: str) -> None:
            if name == "validated" and not reached.is_set():
                reached.set()
                resume.wait(HOLD_LIMIT)

        self.cache.boundary_hook = hook
        self.addCleanup(resume.set)

        def body() -> None:
            try:
                outcome["hold"] = self.cache.begin(
                    self.context(REPOSITORY), job_dir, bundle, second, [first]
                )
            except BaseException as exc:  # noqa: BLE001 - reported to the test thread
                outcome["error"] = exc

        thread = threading.Thread(target=body, daemon=True)
        thread.start()
        self.assertTrue(
            reached.wait(HOLD_LIMIT), "the ingest never reached boundary('validated')"
        )
        answer = self.forget()
        marked = self.cache.tombstoned(key)
        resume.set()
        thread.join(HOLD_LIMIT)
        self.cache.boundary_hook = None
        self.assertFalse(thread.is_alive())
        error = outcome.get("error")
        print(
            f"EVIDENCE W3-S1-INC: forget_outcome={answer.get('outcome')} marked={marked} miss={getattr(error, 'reason', error)!r} clones={len(clones)}",
            flush=True,
        )
        self.assertTrue(marked, "the forget recorded its marker under the free gate")
        self.assertNotEqual(
            "forgotten",
            answer.get("outcome"),
            "the answer is never forgotten while the named store remains",
        )
        self.assertIsInstance(error, CacheMiss)
        self.assertEqual(
            "forgotten",
            error.reason,
            "an incremental input takes the full project, uncharged, before accept",
        )
        self.assertEqual([], clones, "nothing was cloned from the marked store")
        self.assertFalse(
            self.cache.store_path(key).exists(),
            "the job, holding the lock, deleted the marked store",
        )
        self.assertFalse(self.cache._ledger.grow.locked())  # noqa: SLF001

    def test_w3_s1_copy_into_fallback_a_forget_inside_the_span_waits_and_is_not_forgotten(
        self,
    ) -> None:
        source, first, key = self.seed_source()
        second = source.commit({"later.txt": b"an incremental change\n"})
        job = self.job(
            source.bundle(second, self.base / f"inc-{self.sequence}.bundle", (first,)),
            second,
            prerequisites=(first,),
            repository_id=REPOSITORY,
        )
        git = self.cache.git
        original = git.run_hardened
        fetches: list[dict[str, Any]] = []

        def run_hardened(cwd: Any, *args: Any, **kwargs: Any) -> Any:
            words = [str(item) for item in args]
            if "clone" in words:
                return subprocess.CompletedProcess(
                    list(words), 1, b"", b"refused by the test"
                )
            if "fetch" in words and str(self.cache.store_path(key)) in words:
                fetches.append({"marked": self.cache.tombstoned(key)})
            return original(cwd, *args, **kwargs)

        git.run_hardened = run_hardened  # type: ignore[method-assign]
        self.addCleanup(setattr, git, "run_hardened", original)
        answers: list[dict[str, Any]] = []

        def hook(name: str) -> None:
            if name == "intent" and not answers:
                answers.append(
                    self.forget()
                )  # (inside the gate span: the forget's gate wait fails, no marker)
                answers.append(
                    {
                        "marked": self.cache.tombstoned(key),
                        "store": self.cache.store_path(key).is_dir(),
                    }
                )

        self.cache.boundary_hook = hook
        self.drive(job)
        self.cache.boundary_hook = None
        print(
            f"EVIDENCE W3-S1-COPY: forget_outcome={answers[0].get('outcome') if answers else None} during={answers[1:]} copies={fetches} from_cache={job.workcopy.from_cache}",
            flush=True,
        )
        self.assertEqual(2, len(answers), "the forget ran inside clone_into")
        self.assertNotEqual("forgotten", answers[0].get("outcome"))
        self.assertEqual(
            {"marked": False, "store": True},
            answers[1],
            "no marker could be published inside the span; the store remains",
        )
        self.assertTrue(fetches, "the failed clone fell back to copy_into")
        self.assertEqual(
            [],
            [item for item in fetches if item["marked"]],
            "copy_into never copied from a marked store",
        )
        self.assertEqual(second, self.cache.git.resolve(job.workcopy.work, "HEAD"))
        self.assertEqual(
            "forgotten",
            self.forget().get("outcome"),
            "once the hold ended the forget completes",
        )

    def test_w3_s1_clone_and_copy_refuse_a_marked_store(self) -> None:
        source, _first, key = self.seed_source()
        sha = source.commit({"later.txt": b"a later full bundle\n"})
        job_dir = self.config.jobs_dir / "marked-job"
        job_dir.mkdir(parents=True)
        hold = self.cache.begin(
            self.context(REPOSITORY),
            job_dir,
            source.bundle(sha, self.base / f"m-{self.sequence}.bundle"),
            sha,
            [],
        )
        self.assertIsNotNone(hold)
        assert hold is not None
        self.addCleanup(hold.release)
        self.cache._write_tombstone(key)  # noqa: SLF001 - a marker that bypassed the gate (never in production): the defensive check still refuses
        for step in (hold.clone_into, hold.copy_into):
            with self.assertRaises(WorkCopyError):
                step(job_dir / "repo.git", sha)
            self.assertFalse((job_dir / "repo.git").exists())
        hold.release()
        self.assertIsNone(hold.gate)


if __name__ == "__main__":
    unittest.main()
