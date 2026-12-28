"""PX11-W3 round-3 S1 (ECO-D-162, claim C7(e)), worker side: a forget that races a job's ``ProjectCache.begin()``.

Rule (operator): once the deletion marker (``cache/v1/<key>.forget``) is recorded, the racing job writes nothing more into that store and takes the path without the cache.  A re-check
after the fetch is not enough: the marker write is ordered against the START of every write into the store.

Hold points are fixed with ``threading.Event`` (no sleeps decide the order): the job runs in a thread and is held at a wrapper of one ``ProjectCache`` step; the forget runs in the test's
thread with a short project-lock wait (a wait known to fail, because the job holds the lock).  Every write into the store (git commands run in it, meta writes) and the marker write are
recorded in one ordered log, and no write may start after the marker.  Real git, real files, real locks; no network, no controller port.
"""

from __future__ import annotations

import shutil
import threading
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand.worker.runner import WorkerRunner
from tests.test_px11_w3_worker import command
from tests.test_px11_worker_cache import NEEDS_GIT, CacheWorld

SHORT_WAIT = 0.3  # (seconds: the forget's wait for a project lock the job holds; known to fail)
LONG_WAIT = 10.0  # (seconds: the forget during the fetch waits out the fetch's write step for the gate)
HOLD_LIMIT = 60.0  # (seconds: a bound on every Event wait, so a broken build fails instead of hanging)
SENTINEL = "fc-s1-race-sentinel"
WRITES = {"fetch", "update-ref", "gc", "init", "read-tree", "repack", "pack-refs"}


@unittest.skipUnless(NEEDS_GIT, "git is needed")
class ForgetRacesBegin(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.log: list[tuple[str, str]] = []
        self.log_lock = threading.Lock()

    # ---- helpers
    def note(self, kind: str, what: str) -> None:
        with self.log_lock:
            self.log.append((kind, what))

    def seed(self, repository: str = "repo-a") -> str:
        source = self.project()
        sha = source.commit()
        job = self.job(source.bundle(sha, self.base / f"seed-{self.sequence}.bundle"), sha, repository_id=repository)
        self.drive(job)
        shutil.rmtree(job.directory, ignore_errors=True)
        key = self.key(self.context(repository))
        (self.cache.store_path(key) / SENTINEL).write_text("the store before the forget", encoding="utf-8")
        return key

    def watch_writes(self, key: str) -> None:
        """Log every write into the key's folder: git write commands run in the store, and meta writes; the marker write is logged too."""
        store = self.cache.store_path(key)
        git = self.cache.git
        original_run = git.run_hardened

        def run_hardened(cwd: Any, *args: Any, **kwargs: Any) -> Any:
            verb = next((str(item) for item in args if not str(item).startswith("-")), "")
            inside = str(cwd) == str(store)
            if inside and verb in WRITES:
                self.note("write-start", verb)
            try:
                return original_run(cwd, *args, **kwargs)
            finally:
                if inside and verb in WRITES:
                    self.note("write-end", verb)

        git.run_hardened = run_hardened  # type: ignore[method-assign]
        self.addCleanup(setattr, git, "run_hardened", original_run)
        for name in ("write_meta", "update_meta"):
            original = getattr(self.cache, name)

            def wrapped(*args: Any, _original: Any = original, _name: str = name, **kwargs: Any) -> Any:
                if (args[0].key if hasattr(args[0], "key") else args[0]) == key and "retire" not in kwargs:      # (the forget's own retire mark is not a job write)
                    self.note("write-start", _name)
                return _original(*args, **kwargs)

            setattr(self.cache, name, wrapped)
        original_tomb = self.cache._write_tombstone  # noqa: SLF001

        def write_tombstone(name: str) -> None:
            original_tomb(name)
            if name == key:
                self.note("marker", name)

        self.cache._write_tombstone = write_tombstone  # type: ignore[method-assign]  # noqa: SLF001

    def forget(self, repository: str = "repo-a", wait: float = SHORT_WAIT) -> dict[str, Any]:
        runner = SimpleNamespace(_cache=lambda: self.cache, cache_identity=self.runner.cache_identity)
        with mock.patch("forgecommand.worker.runner.FORGET_LOCK_SECONDS", wait):
            return WorkerRunner._forget_projects(runner, command([repository]))  # noqa: SLF001

    def later_job(self, repository: str = "repo-a") -> tuple[Any, str]:
        source = self.project()
        sha = source.commit({"later.txt": b"a later full bundle\n"})
        return self.job(source.bundle(sha, self.base / f"later-{self.sequence}.bundle"), sha, repository_id=repository), sha

    def run_job_held(self, job: Any, step: str, *, after: bool) -> tuple[threading.Thread, threading.Event, threading.Event, dict[str, Any]]:
        """Run ``job`` (download, accept, prepare) in a thread, held at the ProjectCache step ``step`` (on entry, or ``after`` it returned) until ``resume`` is set."""
        reached, resume, outcome = threading.Event(), threading.Event(), {}
        original = getattr(self.cache, step)

        def held(*args: Any, **kwargs: Any) -> Any:
            if not after:
                reached.set()
                resume.wait(HOLD_LIMIT)
            result = original(*args, **kwargs)
            if after:
                reached.set()
                resume.wait(HOLD_LIMIT)
            return result

        setattr(self.cache, step, held)

        def body() -> None:
            try:
                self.drive(job)
            except BaseException as exc:  # noqa: BLE001 - reported to the test thread
                outcome["error"] = exc

        thread = threading.Thread(target=body, daemon=True)
        thread.start()
        self.addCleanup(resume.set)
        return thread, reached, resume, outcome

    def assert_cache_free_and_ordered(self, job: Any, sha: str, key: str, thread: threading.Thread, outcome: dict[str, Any]) -> None:
        thread.join(HOLD_LIMIT)
        self.assertFalse(thread.is_alive(), "the job did not finish")
        self.assertNotIn("error", outcome, f"the job failed: {outcome.get('error')!r}")
        self.assertFalse(job.workcopy.from_cache, "the job used the store a forget had marked")
        self.assertEqual(sha, self.cache.git.resolve(job.workcopy.work, "HEAD"), "the job's working copy is not at its base (it did not complete without the cache)")
        self.assertEqual("none", (self.cache.read_record(job.directory) or {}).get("state"), "the job's record says it holds a cache generation")
        marker = [index for index, (kind, _what) in enumerate(self.log) if kind == "marker"]
        self.assertTrue(marker, "the forget recorded no marker")
        late = [what for kind, what in self.log[marker[0]:] if kind == "write-start"]
        self.assertEqual([], late, f"writes into the store started after the deletion marker: {self.log}")
        self.assertFalse((self.cache.store_path(key) / SENTINEL).exists(), "the marked store is still on disk after the job held its lock")
        self.assertNotIn("repo-a", [item["repository_id"] for item in self.runner.cache_inventory()["projects"]])
        again = self.forget()
        self.assertEqual("forgotten", again["outcome"], again)

    def assert_honest(self, answer: dict[str, Any]) -> None:
        self.assertEqual("failed", answer["outcome"], answer)
        self.assertIn("repo-a", answer["remaining"], answer)
        self.assertNotIn("repo-a", answer["forgotten"], answer)

    # ---- Sol's check: begin held just after its tombstone check, before _ingest
    def test_a_forget_between_the_tombstone_check_and_the_ingest_gets_no_fetch_into_the_store(self) -> None:
        key = self.seed()
        self.watch_writes(key)
        job, sha = self.later_job()
        thread, reached, resume, outcome = self.run_job_held(job, "_ingest", after=False)
        self.assertTrue(reached.wait(HOLD_LIMIT), "the job never reached the ingest")
        answer = self.forget()      # (marker written; the project lock is the job's, so the wait fails)
        self.assert_honest(answer)
        resume.set()
        thread.join(HOLD_LIMIT)
        self.assertNotIn(("write-start", "fetch"), self.log, f"a fetch went into the store the forget marked: {self.log}")
        self.assert_cache_free_and_ordered(job, sha, key, thread, outcome)

    # ---- the marker appears mid-ingest: after the fetch, before the refs and meta are recorded
    def test_a_marker_after_the_fetch_stops_every_later_write_and_the_job_goes_without_the_cache(self) -> None:
        key = self.seed()
        self.watch_writes(key)
        job, sha = self.later_job()
        thread, reached, resume, outcome = self.run_job_held(job, "_fetch_and_prove", after=True)
        self.assertTrue(reached.wait(HOLD_LIMIT), "the job never finished its fetch")
        answer = self.forget()
        self.assert_honest(answer)
        resume.set()
        self.assert_cache_free_and_ordered(job, sha, key, thread, outcome)

    # ---- the marker is asked for while the fetch command runs: it is recorded only after that write step ended
    def test_a_forget_during_the_fetch_records_its_marker_only_after_the_fetch_ended(self) -> None:
        key = self.seed()
        self.watch_writes(key)
        job, _sha = self.later_job()
        git = self.cache.git
        inner = git.run_hardened
        answers: list[dict[str, Any]] = []
        forget_running = threading.Event()
        forgetter: list[threading.Thread] = []

        def run_hardened(cwd: Any, *args: Any, **kwargs: Any) -> Any:
            if "fetch" in args and str(cwd) == str(self.cache.store_path(key)) and not forgetter:
                started = threading.Thread(target=lambda: (forget_running.set(), answers.append(self.forget(wait=LONG_WAIT))), daemon=True)
                forgetter.append(started)
                started.start()
                forget_running.wait(HOLD_LIMIT)
                marked = threading.Event()
                for _ in range(30):      # (a bounded look for a marker written while the fetch has not started; none may appear)
                    if self.cache.tombstoned(key) or marked.wait(0.01):
                        break
            return inner(cwd, *args, **kwargs)

        git.run_hardened = run_hardened  # type: ignore[method-assign]
        self.drive(job)
        forgetter[0].join(HOLD_LIMIT)
        self.assertTrue(answers, "the forget did not answer")
        fetch_end = self.log.index(("write-end", "fetch"))
        marker = [index for index, (kind, _what) in enumerate(self.log) if kind == "marker"]
        self.assertTrue(marker, f"the forget recorded no marker: {self.log}")
        self.assertGreater(marker[0], fetch_end, f"the marker was recorded while the fetch into the store ran: {self.log}")
        late = [what for kind, what in self.log[marker[0]:] if kind == "write-start"]
        self.assertEqual([], late, f"writes into the store started after the deletion marker: {self.log}")
        if answers[0]["outcome"] == "forgotten":
            self.assertNotIn("repo-a", answers[0]["remaining"], answers[0])
        else:
            self.assert_honest(answers[0])


if __name__ == "__main__":
    unittest.main()
