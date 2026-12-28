"""FC-PX-11 worker side, first slice: the project cache under the worker's own executor (real git, real files, real locks; no git is mocked).

The numbers are the contract's tests: 8 (a job store is independent of the cache), 11 (two jobs of one project), 13 (sha1 and sha256; a pod never uses the cache), 23 (a corrupt
reachable object that is already present is a miss before accept), 24 (an old enrollment's store is never used), 25 (a crash between the clone and the pin), 25b (eviction at every
boundary of the lock hold), 25c (a lock that is not free never deletes).  Three more: with no cache context the path is today's, SSH/stdio never gets a context (contract r3c H1),
and the newest eight bases are kept.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import tests  # noqa: F401  (PX-R8 E0: the suite seam (delegated-scope answer, private runtime dir) must not depend on another module importing `tests` first)

from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobAborted, JobExecution
from forgecommand.worker.project_cache import BASES_PREFIX, CacheContext, CacheIdentity, CacheMiss, ProjectCache, ProjectLock
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.workcopy import BASE_REF, WorkCopyError

NEEDS_GIT = shutil.which("git") is not None
AUTHORITY = "a" * 64
EPOCH = "e" * 32
EPOCH_TWO = "f" * 32
ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test", "HOME": "/nonexistent"}


def git(path: Path, *args: str, data: bytes | None = None) -> str:
    done = subprocess.run(["git", "-C", str(path), *args], capture_output=True, env=ENV, input=data, check=False)
    if done.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {done.stderr.decode(errors='replace')}")
    return done.stdout.decode().strip()


class Simulated(BaseException):
    """A crash: not an Exception, so nothing in the code under test catches it."""


class Project:
    """A source repository the 'controller' ships bundles from."""

    def __init__(self, path: Path, fmt: str = "sha1") -> None:
        self.path, self.fmt = path, fmt
        path.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", f"--object-format={fmt}", "-b", "main", str(path)], check=True, env=ENV)
        self.count = 0

    def commit(self, files: dict[str, bytes] | None = None) -> str:
        self.count += 1
        for name, data in (files or {f"file-{self.count}.txt": f"content {self.count}\n".encode() * 20}).items():
            (self.path / name).write_bytes(data)
        git(self.path, "add", "-A")
        git(self.path, "commit", "-q", "-m", f"commit {self.count}")
        return git(self.path, "rev-parse", "HEAD")

    def bundle(self, sha: str, target: Path, prerequisites: tuple[str, ...] = ()) -> Path:
        git(self.path, "update-ref", "refs/forgecommand/ship/x", sha)
        git(self.path, "bundle", "create", str(target), "refs/forgecommand/ship/x", *[f"^{item}" for item in prerequisites])
        return target


class FakeClient:
    def __init__(self) -> None:
        self.files: dict[str, Path] = {}
        self.posts: list[str] = []
        self.on_accept = lambda: None

    def download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, pair: str | None = None, cancel: Any = None) -> None:  # noqa: ARG002
        shutil.copyfile(self.files[path.rsplit("/", 1)[1]], target)

    def post_json(self, path: str, body: dict, *, timeout: float | None = None) -> SimpleNamespace:  # noqa: ARG002
        kind = path.rsplit("/", 1)[1]
        self.posts.append(kind)
        if kind == "full":      # (inputs/full: this stub controller never replaces a bundle; the negotiation tests use a fuller one)
            return SimpleNamespace(status=409, json=lambda: {"error": {"code": "rebase_refused", "message": ""}}, error=lambda: ("rebase_refused", ""))
        self.on_accept()
        return SimpleNamespace(status=200, json=lambda: {})


@unittest.skipUnless(NEEDS_GIT, "git is needed")
class CacheWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "worker"
        self.root.mkdir()
        self.config = WorkerConfig(root=self.root, controller="127.0.0.1:1", machine_id="machine-1")
        self.config.jobs_dir.mkdir()
        self.runner = WorkerRunner(self.config)
        self.addCleanup(self.runner.stopping.set)
        self.runner.enrolled_authority_digest = lambda: AUTHORITY      # type: ignore[method-assign]
        self.runner.cache_epoch = EPOCH
        self.client = FakeClient()
        self.runner.client = lambda: self.client      # type: ignore[method-assign]
        self.cache = ProjectCache(self.root, self.config.jobs_dir, lock_seconds=1.0)
        self.runner.project_cache = self.cache
        self.sequence = 0

    # ---- helpers
    def project(self, fmt: str = "sha1") -> Project:
        return Project(self.base / f"source-{fmt}-{self.sequence}", fmt)

    def context(self, repository_id: str = "repo-1", fmt: str = "sha1", epoch: str = EPOCH) -> CacheContext:
        return CacheIdentity(AUTHORITY, "machine-1", epoch).context(repository_id, fmt)

    def job(self, bundle: Path, base: str, *, prerequisites: tuple[str, ...] = (), repository_id: str = "repo-1", client: FakeClient | None = None) -> JobExecution:
        self.sequence += 1
        job_id = f"job-{self.sequence}"
        packet = self.base / f"packet-{self.sequence}.json"
        packet.write_text(json.dumps({"base_sha": base, "dispatch_id": "dispatch-1", "repository_id": repository_id}), encoding="utf-8")
        files = {"packet": packet, "bundle": bundle}
        grant = {"job_id": job_id, "kind": "STEP", "dispatch_id": "dispatch-1", "runner_id": f"runner-{self.sequence}", "attempt_id": None, "lease_id": None,
                 "packet_sha256": hashlib.sha256(packet.read_bytes()).hexdigest(), "base_sha": base, "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "endpoint-1",
                 "inputs": [{"name": name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": max(1, path.stat().st_size)} for name, path in files.items()]}
        job = JobExecution(self.runner, grant)
        if prerequisites:
            job.grant["bundle_prerequisites"] = list(prerequisites)      # (the grant schema is Lane B's; the field is read with .get)
        (client or self.client).files = files
        if client is not None:
            job.runner = SimpleNamespace(**{**vars(self.runner), "client": lambda: client})      # (a second client for a concurrent job)
            job.runner.cache_identity, job.runner.project_cache = self.runner.cache_identity, self.cache
        return job

    def drive(self, job: JobExecution) -> None:
        """What a job does up to a working copy: the downloads, the accept, and the prepare (exactly the executor's own methods)."""
        job.fetch()
        job.workcopy.prepare(job.directory / "inputs" / "bundle", job.base_sha)

    def key(self, context: CacheContext | None = None) -> str:
        return (context or self.context()).key

    def store(self, context: CacheContext | None = None) -> Path:
        return self.cache.key_directory(self.key(context)) / "store.git"

    def refs(self, repo: Path) -> list[str]:
        return git(repo, "for-each-ref", "--format=%(refname)").splitlines()

    def corrupt_blob(self, store: Path, blob: str) -> None:
        """Change the stored bytes of one object that stays present (a loose file, or inside its pack), so existence and connectivity checks still pass."""
        path = store / "objects" / blob[:2] / blob[2:]
        if path.exists():
            os.chmod(path, 0o644)
            path.write_bytes(b"x\x9c\x03\x00\x00\x00\x00\x01")      # (a valid zlib stream of nothing: present, but not this object)
            return
        for pack in (store / "objects" / "pack").glob("*.pack"):
            listing = git(store, "verify-pack", "-v", str(pack.with_suffix(".idx")))
            for line in listing.splitlines():
                fields = line.split()
                if fields and fields[0] == blob and len(fields) >= 5:
                    at = int(fields[4]) + int(fields[3]) // 2 + 1
                    os.chmod(pack, 0o644)
                    with open(pack, "r+b") as handle:
                        handle.seek(at)
                        byte = handle.read(1)
                        handle.seek(at)
                        handle.write(bytes([byte[0] ^ 0xFF]))
                    return
        self.fail("the blob was not found to corrupt")


class TodayTests(CacheWorld):
    def test_no_cache_context_keeps_todays_path(self) -> None:
        self.runner.cache_epoch = None
        source = self.project()
        base = source.commit()
        job = self.job(source.bundle(base, self.base / "b.bundle"), base)
        with patch.object(ProjectCache, "begin", side_effect=AssertionError("the cache was used")):
            self.drive(job)
        self.assertFalse(job.workcopy.from_cache)
        self.assertFalse((self.root / "cache").exists())
        self.assertFalse((job.directory / "cache-ref.json").exists())
        self.assertEqual(["accept"], self.client.posts)
        self.assertEqual([BASE_REF], self.refs(job.workcopy.store))
        self.assertEqual(base, git(job.workcopy.work, "rev-parse", "HEAD"))

    def test_ssh_stdio_never_builds_a_context_even_with_everything_else_present(self) -> None:
        source = self.project()
        base = source.commit()
        self.assertIsNotNone(self.runner.cache_identity(), "with the transport left as TLS this runner has every field")
        self.runner.transport = object()      # an SSH/stdio session's StdioClient (the field exists only on that transport)
        self.assertIsNone(self.runner.cache_identity())
        self.client.on_accept = lambda: None
        job = self.job(source.bundle(base, self.base / "b.bundle"), base)
        with patch.object(ProjectCache, "begin", side_effect=AssertionError("the cache was used")):
            self.drive(job)
        self.assertIsNone(job.cache_context())
        self.assertFalse(job.workcopy.from_cache)
        self.assertFalse((self.root / "cache").exists())
        self.assertFalse((job.directory / "cache-ref.json").exists())
        self.assertEqual([BASE_REF], self.refs(job.workcopy.store))

    def test_pod_only_and_single_job_runners_never_use_the_cache(self) -> None:
        self.runner.pod_only = object()
        self.assertIsNone(self.runner.cache_identity())
        self.runner.pod_only = None
        self.runner.single = object()
        self.runner.single_job = True
        self.assertIsNone(self.runner.cache_identity())
        self.runner.single, self.runner.single_job = None, False
        self.assertIsNotNone(self.runner.cache_identity())
        self.runner.cache_epoch = ""
        self.assertIsNone(self.runner.cache_identity())


class CacheUseTests(CacheWorld):
    def test_13_cold_then_incremental_job_in_both_object_formats_and_job_store_independence_8(self) -> None:
        for fmt in ("sha1", "sha256"):
            with self.subTest(fmt=fmt):
                self.reset_cache()
                source = self.project(fmt)
                first, second = source.commit(), source.commit()
                cold = self.job(source.bundle(first, self.base / f"c-{fmt}.bundle"), first)
                self.drive(cold)
                context = self.context(fmt=fmt)
                self.assertTrue(cold.workcopy.from_cache)
                self.assertEqual({"layout": "v1", "repository_id": "repo-1", "object_format": fmt, "cache_epoch": EPOCH, "generation": 1, "bases": [first]},
                                 {key: value for key, value in self.cache.read_meta(context.key).items() if key != "last_used"})
                self.assertEqual(0o700, self.store(context).stat().st_mode & 0o777)
                self.assertEqual(fmt, git(cold.workcopy.store, "rev-parse", "--show-object-format"))
                warm = self.job(source.bundle(second, self.base / f"w-{fmt}.bundle", (first,)), second, prerequisites=(first,))
                self.drive(warm)
                self.assertTrue(warm.workcopy.from_cache)
                self.assertEqual([second, first], self.cache.read_meta(context.key)["bases"])
                self.assertEqual({f"{BASES_PREFIX}{first}", f"{BASES_PREFIX}{second}"}, set(self.refs(self.store(context))))
                # the job store: only the base ref, no remote, the base checked out, the cache's objects hard-linked
                self.assertEqual([BASE_REF], self.refs(warm.workcopy.store))
                remotes = subprocess.run(["git", "-C", str(warm.workcopy.store), "config", "--local", "--get-regexp", "^(remote|branch)\\."], capture_output=True, env=ENV)
                self.assertNotEqual(0, remotes.returncode, "the job store has no remote")
                self.assertEqual(second, git(warm.workcopy.work, "rev-parse", "HEAD"))
                self.assertEqual({"state": "pinned", "key": context.key, "generation": 1, "workspace_mode": "full"}, json.loads((warm.directory / "cache-ref.json").read_text()))
                self.assertEqual(["accept"], self.client.posts[-1:])
                linked = [path for path in (self.store(context) / "objects").rglob("*") if path.is_file()]
                self.assertTrue(linked)
                for path in linked:
                    twin = warm.workcopy.store / path.relative_to(self.store(context))
                    self.assertEqual(path.stat().st_ino, twin.stat().st_ino, f"{path.name} is hard-linked, not copied")
                # test 8: remove and gc the cache while the job's working copy exists
                git(self.store(context), "gc", "--prune=now", "-q")
                shutil.rmtree(self.cache.key_directory(context.key))
                self.assertIn(first, git(warm.workcopy.work, "log", "--format=%H"))
                git(warm.workcopy.store, "fsck", "--no-dangling")
                (warm.workcopy.work / "new.txt").write_text("agent change\n")
                git(warm.workcopy.work, "add", "-A")
                git(warm.workcopy.work, "commit", "-q", "-m", "candidate")
                candidate = git(warm.workcopy.work, "rev-parse", "HEAD")
                digest, size = warm.workcopy.make_bundle(candidate_sha=candidate, base_sha=second, target=self.base / f"r-{fmt}.bundle")
                self.assertTrue(size > 0 and len(digest) == 64)
                git(warm.workcopy.store, "bundle", "verify", str(self.base / f"r-{fmt}.bundle"))

    def reset_cache(self) -> None:
        shutil.rmtree(self.root / "cache", ignore_errors=True)
        shutil.rmtree(self.config.jobs_dir, ignore_errors=True)
        self.config.jobs_dir.mkdir()

    def test_the_newest_eight_bases_are_kept(self) -> None:
        source = self.project()
        shas = [source.commit() for _ in range(10)]
        for sha in shas:
            self.drive(self.job(source.bundle(sha, self.base / f"{sha}.bundle"), sha))
        context = self.context()
        self.assertEqual(list(reversed(shas))[:8], self.cache.read_meta(context.key)["bases"])
        self.assertEqual({f"{BASES_PREFIX}{sha}" for sha in shas[2:]}, set(self.refs(self.store(context))))

    def test_a_bundle_with_prerequisites_the_grant_does_not_name_is_not_a_miss_and_touches_no_cache(self) -> None:
        source = self.project()
        first, second = source.commit(), source.commit()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        meta = self.cache.read_meta(self.key())
        job = self.job(source.bundle(second, self.base / "b.bundle", (first,)), second, prerequisites=())
        job.fetch()      # (no prerequisites in the grant: the bundle is wrong, not a miss; the job is accepted and prepare refuses it)
        self.assertEqual(["accept", "accept"], self.client.posts)
        with self.assertRaises(WorkCopyError):
            job.workcopy.prepare(job.directory / "inputs" / "bundle", job.base_sha)
        self.assertEqual(meta, self.cache.read_meta(self.key()))

    def test_23_a_corrupt_reachable_object_that_is_already_present_is_a_miss_before_accept(self) -> None:
        source = self.project()
        first = source.commit({"keep.txt": b"keep me\n" * 40})
        second = source.commit()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        blob = git(source.path, "rev-parse", f"{first}:keep.txt")
        self.corrupt_blob(self.store(), blob)
        git(self.store(), "fsck", "--no-dangling", "--connectivity-only")      # (the corruption is invisible to existence and connectivity checks)
        posts = len(self.client.posts)
        job = self.job(source.bundle(second, self.base / "b.bundle", (first,)), second, prerequisites=(first,))
        with self.assertRaises(JobAborted) as caught:
            job.fetch()
        self.assertIsInstance(caught.exception.__context__, CacheMiss)
        self.assertEqual("damaged", caught.exception.__context__.reason)
        self.assertRegex(str(caught.exception.__context__), "does not match its id|could not be read", "it was the re-read of the objects that found it, not the fetch")
        self.assertNotIn("accept", self.client.posts[posts:], "no accept was sent")
        self.assertFalse(self.store().exists(), "the damaged store was deleted")
        self.assertFalse(job.workcopy.store.exists())
        other = ProjectLock(self.cache.key_directory(self.key()))
        other.acquire(0.0)      # (the lock was released)
        other.release()

    def test_23_the_same_corruption_with_a_full_bundle_reseeds_a_new_store_and_the_job_runs(self) -> None:
        source = self.project()
        first = source.commit({"keep.txt": b"keep me\n" * 40})
        second = source.commit()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        self.corrupt_blob(self.store(), git(source.path, "rev-parse", f"{first}:keep.txt"))
        job = self.job(source.bundle(second, self.base / "b.bundle"), second)
        self.drive(job)
        self.assertEqual(2, self.cache.read_meta(self.key())["generation"])
        self.assertEqual(second, git(job.workcopy.work, "rev-parse", "HEAD"))
        git(self.store(), "fsck", "--no-dangling")

    def test_a_refused_full_bundle_is_todays_refusal_and_leaves_no_store(self) -> None:
        source = self.project()
        base = source.commit()
        bundle = source.bundle(base, self.base / "a.bundle")
        data = bytearray(bundle.read_bytes())
        data[-30] ^= 0xFF      # (the pack is damaged)
        bundle.write_bytes(bytes(data))
        job = self.job(bundle, base)
        job.fetch()      # (no JobAborted: the bundle is wrong, not a cache miss)
        self.assertEqual(["accept"], self.client.posts)
        with self.assertRaises(WorkCopyError) as caught:      # (the executor turns this into JobFailed in _prepare_and_start)
            job.workcopy.prepare(job.directory / "inputs" / "bundle", job.base_sha)
        self.assertIn("Git refused the base bundle's objects", str(caught.exception))
        self.assertFalse(self.store().exists())

    def test_a_header_mismatch_with_prerequisites_goes_to_the_seam_before_accept(self) -> None:
        source = self.project()
        first, second = source.commit(), source.commit()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        job = self.job(source.bundle(second, self.base / "b.bundle"), second, prerequisites=(first,))      # (a FULL bundle where the grant says incremental)
        seen: list[CacheMiss] = []
        job.request_full_inputs_after_cache_miss = seen.append      # type: ignore[method-assign]
        posts = len(self.client.posts)
        with self.assertRaises(JobAborted):
            job.fetch()
        self.assertEqual(1, len(seen))
        self.assertEqual("bundle_refused", seen[0].reason)
        self.assertNotIn("accept", self.client.posts[posts:], "no accept was sent")

    def test_24_a_store_from_an_old_enrollment_is_neither_advertised_nor_cloned(self) -> None:
        source = self.project()
        first, second = source.commit(), source.commit()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        old_identity, new_identity = CacheIdentity(AUTHORITY, "machine-1", EPOCH), CacheIdentity(AUTHORITY, "machine-1", EPOCH_TWO)
        self.assertEqual([self.key()], [item["cache_key"] for item in self.cache.inventory(old_identity)])
        self.assertEqual([], self.cache.inventory(new_identity))
        # the machine is reset and enrolled again under the same machine id: the old cache is put back where the new enrollment's would be
        new_key = self.context(epoch=EPOCH_TWO).key
        self.assertNotEqual(self.key(), new_key)
        shutil.copytree(self.cache.key_directory(self.key()), self.cache.key_directory(new_key))
        self.assertEqual([], self.cache.inventory(new_identity), "meta.json still names the old epoch")
        self.runner.cache_epoch = EPOCH_TWO
        incremental = self.job(source.bundle(second, self.base / "i.bundle", (first,)), second, prerequisites=(first,))
        with self.assertRaises(JobAborted) as caught:
            incremental.fetch()
        self.assertIsInstance(caught.exception.__context__, CacheMiss)
        self.assertFalse((incremental.directory / "repo.git").exists(), "the old store was not cloned")
        self.assertNotIn(first, self.refs(self.cache.key_directory(new_key) / "store.git") if (self.cache.key_directory(new_key) / "store.git").exists() else [])
        full = self.job(source.bundle(second, self.base / "f.bundle"), second)
        self.drive(full)
        meta = self.cache.read_meta(new_key)
        self.assertEqual((EPOCH_TWO, [second]), (meta["cache_epoch"], meta["bases"]))
        self.assertEqual([new_key], [item["cache_key"] for item in self.cache.inventory(new_identity)])
        self.assertEqual([self.key()], [item["cache_key"] for item in self.cache.inventory(old_identity)], "the old enrollment's own store is untouched")

    def test_11_two_jobs_of_one_project_take_turns_under_the_lock(self) -> None:
        source = self.project()
        first, second = source.commit(), source.commit()
        gate, state = threading.Lock(), {"inside": 0, "most": 0}

        def boundary(name: str) -> None:
            with gate:
                if name == "validated":
                    state["inside"] += 1
                    state["most"] = max(state["most"], state["inside"])
            if name == "validated":
                threading.Event().wait(0.3)      # (long enough for the other job to arrive and wait)
            with gate:
                if name == "cloned":
                    state["inside"] -= 1
        self.cache.boundary_hook = boundary
        self.cache.lock_seconds = 20.0
        clients = [FakeClient(), FakeClient()]
        jobs = [self.job(source.bundle(first, self.base / "a.bundle"), first, client=clients[0]),
                self.job(source.bundle(second, self.base / "b.bundle"), second, client=clients[1])]
        failures: list[BaseException] = []

        def go(job: JobExecution) -> None:
            try:
                self.drive(job)
            except BaseException as exc:  # noqa: BLE001
                failures.append(exc)
        threads = [threading.Thread(target=go, args=(job,)) for job in jobs]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual([], failures)
        self.assertEqual(1, state["most"], "never two jobs inside the project lock at once")
        self.assertEqual([first, second], [git(job.workcopy.work, "rev-parse", "HEAD") for job in jobs])
        self.assertEqual({first, second}, set(self.cache.read_meta(self.key())["bases"]))


class LockAndCrashTests(CacheWorld):
    def seeded(self) -> tuple[Project, str, str]:
        source = self.project()
        first, second = source.commit(), source.commit()
        return source, first, second

    def test_25b_eviction_at_every_boundary_of_the_hold_cannot_remove_the_generation(self) -> None:
        source, first, _second = self.seeded()
        results: dict[str, str] = {}
        late: list[threading.Thread] = []

        def evict_at(name: str) -> None:
            results[name] = self.cache.evict_project(self.key(), timeout=0.0)

        def boundary(name: str) -> None:
            evict_at(name)
            if name == "validated":
                waiter = threading.Thread(target=lambda: results.__setitem__("waiter", self.cache.evict_project(self.key(), timeout=20.0)))
                waiter.start()
                late.append(waiter)
        self.cache.boundary_hook = boundary
        self.client.on_accept = lambda: evict_at("accept")
        job = self.job(source.bundle(first, self.base / "a.bundle"), first)
        self.drive(job)
        self.assertEqual({"validated": "locked", "accept": "locked", "intent": "locked", "cloned": "locked"}, {name: results[name] for name in ("validated", "accept", "intent", "cloned")})
        for waiter in late:
            waiter.join(30)
        self.assertEqual("pinned", results["waiter"], "an eviction that waited for the hold finds the generation pinned")
        self.assertEqual(first, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertTrue(self.store().is_dir())
        self.assertEqual("pinned", self.cache.evict_project(self.key()))
        shutil.rmtree(job.directory)      # (today's job lifecycle removes the job; only then is the generation free)
        self.assertEqual("evicted", self.cache.evict_project(self.key()))
        self.assertFalse(self.cache.key_directory(self.key()).exists())
        self.assertEqual("absent", self.cache.evict_project(self.key()))

    def test_25_a_crash_between_the_clone_and_the_pin_is_repinned_at_startup(self) -> None:
        source, first, _second = self.seeded()

        def crash(name: str) -> None:
            if name == "cloned":
                raise Simulated()
        self.cache.boundary_hook = crash
        job = self.job(source.bundle(first, self.base / "a.bundle"), first)
        with self.assertRaises(Simulated):
            job.fetch()
        record = json.loads((job.directory / "cache-ref.json").read_text())
        self.assertEqual("intent", record["state"])
        self.assertTrue((job.directory / "repo.git").is_dir())
        self.assertEqual("pinned", self.cache.evict_project(self.key()), "an intent record already pins the generation, and the lock was released")
        self.cache.boundary_hook = None
        self.assertEqual({"repinned": 1, "removed": 0, "skipped": 0}, ProjectCache(self.root, self.config.jobs_dir).reconcile())
        self.assertEqual({"state": "pinned", "key": self.key(), "generation": 1}, json.loads((job.directory / "cache-ref.json").read_text()))
        self.assertEqual("pinned", self.cache.evict_project(self.key()))

    def test_25_a_crash_before_the_clone_removes_the_intent_and_frees_the_generation(self) -> None:
        source, first, _second = self.seeded()

        def crash(name: str) -> None:
            if name == "intent":
                raise Simulated()
        self.cache.boundary_hook = crash
        job = self.job(source.bundle(first, self.base / "a.bundle"), first)
        with self.assertRaises(Simulated):
            job.fetch()
        self.assertEqual("intent", json.loads((job.directory / "cache-ref.json").read_text())["state"])
        self.assertFalse((job.directory / "repo.git").exists())
        self.cache.boundary_hook = None
        self.assertEqual({"repinned": 0, "removed": 1, "skipped": 0}, self.cache.reconcile())
        self.assertFalse((job.directory / "cache-ref.json").exists())
        self.assertEqual("evicted", self.cache.evict_project(self.key()))

    def test_25_a_job_store_with_no_record_pins_every_generation_on_disk(self) -> None:
        source, first, _second = self.seeded()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        shutil.rmtree(self.config.jobs_dir)
        self.config.jobs_dir.mkdir()
        self.assertEqual("evicted", self.cache.evict_project(self.key()), "nothing references it now")
        self.drive(self.job(source.bundle(first, self.base / "b.bundle"), first))
        shutil.rmtree(self.config.jobs_dir)
        (self.config.jobs_dir / "old-job" / "repo.git").mkdir(parents=True)      # (a job store from before the cache: no record)
        self.assertEqual("pinned", self.cache.evict_project(self.key()))
        with patch.object(ProjectCache, "reconcile", return_value={}) as reconcile:
            self.runner.resume_jobs()
        reconcile.assert_called_once()

    def test_25c_a_lock_that_is_not_free_never_deletes_and_the_other_job_takes_the_full_path(self) -> None:
        source, first, second = self.seeded()
        self.assertEqual(30.0, ProjectCache(self.root, self.config.jobs_dir).lock_seconds, "the contract's 30 seconds is the default (these tests wait 1 second)")
        reached, release = threading.Event(), threading.Event()
        holder = {}

        def boundary(name: str) -> None:
            if name == "validated" and threading.current_thread() is holder.get("thread"):
                reached.set()
                release.wait(60)
        self.cache.boundary_hook = boundary
        client_a, client_b = FakeClient(), FakeClient()
        job_a = self.job(source.bundle(first, self.base / "a.bundle"), first, client=client_a)
        job_b = self.job(source.bundle(second, self.base / "b.bundle"), second, client=client_b)
        outcome: list[BaseException] = []

        def run_a() -> None:
            try:
                self.drive(job_a)
            except BaseException as exc:  # noqa: BLE001
                outcome.append(exc)
        thread = threading.Thread(target=run_a)
        holder["thread"] = thread
        thread.start()
        self.assertTrue(reached.wait(30), "job A validated its generation and holds the lock")
        before = (self.cache.read_meta(self.key()), self.refs(self.store()), sorted(path.name for path in (self.store() / "objects").rglob("*")))
        self.drive(job_b)      # (the lock is not free for longer than its timeout: job B takes today's path)
        after = (self.cache.read_meta(self.key()), self.refs(self.store()), sorted(path.name for path in (self.store() / "objects").rglob("*")))
        self.assertEqual(before, after, "job B did not touch the cache")
        self.assertFalse(job_b.workcopy.from_cache)
        self.assertEqual({"state": "none", "workspace_mode": "full"}, json.loads((job_b.directory / "cache-ref.json").read_text()))
        self.assertEqual([BASE_REF], self.refs(job_b.workcopy.store))
        self.assertEqual(second, git(job_b.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual(["accept"], client_b.posts)
        # a job whose bundle needs the cache cannot take the full path: a miss (the seam), and still nothing is deleted
        needing = self.job(source.bundle(second, self.base / "c.bundle", (first,)), second, prerequisites=(first,), client=FakeClient())
        with self.assertRaises(JobAborted) as caught:
            needing.fetch()
        self.assertEqual("lock_timeout", caught.exception.__context__.reason)
        self.assertEqual(before, (self.cache.read_meta(self.key()), self.refs(self.store()), sorted(path.name for path in (self.store() / "objects").rglob("*"))))
        release.set()
        thread.join(60)
        self.assertEqual([], outcome)
        self.assertTrue(job_a.workcopy.from_cache)
        self.assertEqual(first, git(job_a.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual(["accept"], client_a.posts)
        self.assertEqual({"state": "pinned", "key": self.key(), "generation": 1, "workspace_mode": "full"}, json.loads((job_a.directory / "cache-ref.json").read_text()))
        self.assertEqual([first], self.cache.read_meta(self.key())["bases"], "A's validated generation is intact")


class ErrorWords(unittest.TestCase):
    def test_an_incomplete_context_is_refused_in_plain_words(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = ProjectCache(Path(tmp), Path(tmp) / "jobs")
            with self.assertRaises(WorkCopyError) as caught:
                cache.begin(CacheContext(AUTHORITY, "m", "", "repo", "sha1"), Path(tmp), Path(tmp) / "x", "0" * 40, [])
            self.assertIn("so the job was not run", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
