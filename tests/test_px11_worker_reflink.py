"""FC-PX-11 worker side, W1b-A: the reflink workspace (probe, snapshot, link-safe materialization).  Real git, real files, real filesystem; no git call is mocked.

The reflink root comes from the environment variable ``FC_TEST_REFLINK_DIR`` (a writable directory on a filesystem that supports reflink, such as XFS with reflink=1).  A run without it
skips these tests and says why (a machine that follows the documented gate has no such folder; docs/testing/README.md says how to make one); a run that names a folder which
is not a directory fails.

The numbers are the contract's tests: 16 (the probe), 18 (a tampered snapshot is caught, ``work/`` and the snapshot are deleted, the full checkout runs, the attempt is not charged), 22
(the sandbox argv has no ``cache/`` or ``trees/`` path in either mode) and 28 (absolute, escaping, dangling, looping and FIFO-targeting symlinks are kept as link text and never opened; an
entry swapped between the lstat and the open aborts the copy and falls back).  Also: at most two snapshots, none for a retired store, a cap of 0 or a project over half the cap, snapshots
counted by the cap pass and removed with their project, the project lock held through the copy, and the copy's own refusals (FIFO, socket, a failing clone).
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import socket
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.runtime.acp import BubblewrapCommand, CommandSpec, OMPACPLaunch
from forgecommand.worker import reflink
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobAborted
from forgecommand.worker.project_cache import CacheMiss, ProjectCache, ProjectLock, LockTimeout, tree_bytes
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.space_ledger import SpaceLedger
from tests.test_px11_worker_cache import AUTHORITY, EPOCH, CacheWorld, FakeClient, Project, git

REFLINK_DIR = os.environ.get("FC_TEST_REFLINK_DIR", "")


def digest_tree(path: Path) -> str:
    """Every path, mode and byte under ``path`` except the git pointer (a link by its target)."""
    whole = hashlib.sha256()
    for item in sorted(path.rglob("*")):
        relative = item.relative_to(path)
        if relative.parts[0] == ".git":
            continue
        details = item.lstat()
        whole.update(f"{relative}|{stat.S_IFMT(details.st_mode)}|{stat.S_IMODE(details.st_mode)}|".encode())
        if item.is_symlink():
            whole.update(os.readlink(item).encode())
        elif item.is_file():
            whole.update(item.read_bytes())
    return whole.hexdigest()


class ReflinkWorld(CacheWorld):
    """The same world as the cache tests, with the worker's root on the reflink filesystem."""

    def setUp(self) -> None:
        if not REFLINK_DIR:
            self.skipTest("FC_TEST_REFLINK_DIR is not set: these tests need a directory on a reflink filesystem (XFS with reflink=1 or Btrfs); docs/testing/README.md says how to make one")
        self.assertTrue(Path(REFLINK_DIR).is_dir(), "FC_TEST_REFLINK_DIR must name a directory on a reflink filesystem")
        self.tmp = tempfile.TemporaryDirectory(dir=REFLINK_DIR, prefix="w1ba-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "worker"
        self.root.mkdir()
        self.config = WorkerConfig(root=self.root, controller="127.0.0.1:1", machine_id="machine-1")
        self.config.jobs_dir.mkdir()
        self.runner = WorkerRunner(self.config)
        # (FC-PX-11 S2: the reflink test filesystem is ~4 GiB, under the 2 GiB floor plus the 2 GiB default estimate; these tests are not about space, so the ledger sees a roomy disk)
        self.runner.space = SpaceLedger(self.root, statvfs=lambda _path: SimpleNamespace(f_bavail=1 << 30, f_frsize=4096, f_blocks=1 << 30))
        self.addCleanup(self.runner.stopping.set)
        self.runner.enrolled_authority_digest = lambda: AUTHORITY      # type: ignore[method-assign]
        self.runner.cache_epoch = EPOCH
        self.client = FakeClient()
        self.runner.client = lambda: self.client      # type: ignore[method-assign]
        self.cache = ProjectCache(self.root, self.config.jobs_dir, lock_seconds=1.0)
        self.runner.project_cache = self.cache
        self.sequence = 0

    def mode(self, mode: str) -> None:
        """Make the runner say ``mode`` for this root (the probe itself is tested in ProbeTests)."""
        self.runner.workspace_mode, self.runner.workspace_root = mode, self.root

    def record(self, job) -> dict:  # noqa: ANN001
        return json.loads((job.directory / "cache-ref.json").read_text())

    def snapshot(self, base: str) -> Path:
        return self.cache.snapshot_directory(self.key(), base)

    def seed(self, source: Project, base: str, name: str = "b", prerequisites: tuple[str, ...] = ()):  # noqa: ANN201
        bundle = source.bundle(base, self.base / f"{name}-{base[:8]}.bundle", prerequisites)
        return self.job(bundle, base, prerequisites=prerequisites)

    def rich_project(self) -> tuple[Project, str]:
        """A tree with nested directories, an executable, an empty file, a symlink, a gitlink (a submodule entry) and a few incompressible files."""
        source = self.project()
        (source.path / "bin").mkdir()
        (source.path / "src" / "deep" / "er").mkdir(parents=True)
        (source.path / "bin" / "run.sh").write_text("#!/bin/sh\necho hi\n")
        os.chmod(source.path / "bin" / "run.sh", 0o755)
        (source.path / "empty.txt").write_bytes(b"")
        (source.path / "src" / "deep" / "er" / "data.bin").write_bytes(os.urandom(40000))
        (source.path / "src" / "main.py").write_text("print('x')\n" * 50)
        os.symlink("src/main.py", source.path / "link-to-main")
        source.commit({"README.md": b"readme\n" * 30})
        git(source.path, "update-index", "--add", "--cacheinfo", f"160000,{'a' * 40},vendor/sub")
        git(source.path, "commit", "-q", "-m", "gitlink")
        return source, git(source.path, "rev-parse", "HEAD")


class ProbeTests(ReflinkWorld):
    """Test 16."""

    def test_16_reflink_on_the_reflink_filesystem_and_nothing_is_left_behind(self) -> None:
        self.assertEqual("reflink", self.runner.probe_workspace())
        self.assertEqual(("reflink", self.root), (self.runner.workspace_mode, self.runner.workspace_root))
        self.assertEqual([], [item.name for item in (self.root / "cache").iterdir()])
        self.assertEqual([], list(self.config.jobs_dir.iterdir()))

    def test_16_full_on_a_filesystem_without_reflink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1ba-ext4-") as other:
            self.assertNotEqual(os.stat(other).st_dev, os.stat(REFLINK_DIR).st_dev, "the temporary directory is on another filesystem than the reflink one")
            self.assertEqual("full", reflink.probe(Path(other) / "cache", Path(other) / "jobs"))
            config = WorkerConfig(root=Path(other) / "worker")
            runner = WorkerRunner(config)
            self.addCleanup(runner.stopping.set)
            self.assertEqual("full", runner.probe_workspace())
            self.assertEqual("full", runner.workspace_mode)

    def test_16_cache_and_jobs_on_different_filesystems_is_full(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1ba-ext4-") as other:
            self.assertEqual("full", reflink.probe(self.root / "cache", Path(other)))
            # through the runner: jobs/ is a link to a folder on the other filesystem
            shutil.rmtree(self.config.jobs_dir)
            os.symlink(other, self.config.jobs_dir)
            self.assertNotEqual(os.stat(self.root / "cache").st_dev, os.stat(self.config.jobs_dir).st_dev)
            self.assertEqual("full", self.runner.probe_workspace())
            self.assertEqual([], list((self.root / "cache").iterdir()))
            self.assertEqual([], list(Path(other).iterdir()))

    def test_16_an_ioctl_error_or_an_unknown_result_is_full(self) -> None:
        def refuse(destination: int, source: int) -> None:  # noqa: ARG001
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")
        self.assertEqual("full", reflink.probe(self.root / "cache", self.config.jobs_dir, ioctl=refuse))
        self.assertEqual("full", reflink.probe(self.root / "cache", self.config.jobs_dir, ioctl=lambda destination, source: 7))
        self.assertEqual("reflink", reflink.probe(self.root / "cache", self.config.jobs_dir, ioctl=reflink.ficlone), "the real clone call is a success")
        self.runner.reflink_ioctl = refuse
        self.assertEqual("full", self.runner.probe_workspace())
        self.assertEqual([], [item.name for item in (self.root / "cache").iterdir()], "the probe file is removed after an error")

    def test_16_the_probe_runs_again_when_the_root_changes_and_the_mode_is_in_each_jobs_record(self) -> None:
        self.assertEqual("reflink", self.runner.probe_workspace())
        with tempfile.TemporaryDirectory(prefix="w1ba-ext4-") as other:
            self.runner.config = WorkerConfig(root=Path(other) / "worker", controller="127.0.0.1:1", machine_id="machine-1")
            self.assertEqual("full", self.runner.probe_workspace())
            self.assertEqual(("full", Path(other) / "worker"), (self.runner.workspace_mode, self.runner.workspace_root))
        self.runner.config = self.config
        self.assertEqual("reflink", self.runner.probe_workspace())
        source = self.project()
        base = source.commit()
        job = self.seed(source, base)
        self.drive(job)
        self.assertEqual("reflink", self.record(job)["workspace_mode"])
        self.assertEqual("pinned", self.record(job)["state"])


class SnapshotTests(ReflinkWorld):
    def test_a_reflink_job_makes_a_validated_snapshot_and_a_proved_working_copy(self) -> None:
        source, base = self.rich_project()
        full = self.seed(source, base, "f")
        self.mode("full")
        self.drive(full)
        self.assertFalse(full.workcopy.materialized)
        self.assertEqual("full", self.record(full)["workspace_mode"])
        self.assertFalse(self.cache.trees(self.key()).exists(), "no snapshot is made in full mode")
        shutil.rmtree(full.directory)
        self.mode("reflink")
        self.client.posts.clear()
        job = self.seed(source, base, "r")
        job.fetch()
        # the job's own store, the proved copy and the snapshot are all there before prepare runs
        self.assertTrue(job.workcopy.materialized)
        snapshot = self.snapshot(base)
        self.assertEqual(0o700, snapshot.stat().st_mode & 0o777)
        facts = json.loads((snapshot.parent / (base + ".json")).read_text())
        self.assertEqual({"base_sha", "bytes", "files", "tree_id"}, set(facts))
        self.assertEqual((base, git(source.path, "rev-parse", f"{base}^{{tree}}")), (facts["base_sha"], facts["tree_id"]))
        self.assertEqual((6, True), (facts["files"], facts["bytes"] > 40000))
        job.workcopy.prepare(job.directory / "inputs" / "bundle", job.base_sha)
        self.assertEqual("reflink", self.record(job)["workspace_mode"])
        self.assertEqual(base, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual("", git(job.workcopy.work, "status", "--porcelain=v1", "--untracked-files=all", "--ignored"))
        self.assertEqual(os.readlink(job.workcopy.work / "link-to-main"), "src/main.py")
        self.assertTrue(os.access(job.workcopy.work / "bin" / "run.sh", os.X_OK))
        self.assertEqual(b"", (job.workcopy.work / "empty.txt").read_bytes())
        self.assertTrue((job.workcopy.work / "vendor" / "sub").is_dir() and not any((job.workcopy.work / "vendor" / "sub").iterdir()), "a gitlink is an empty directory, as in a full checkout")
        self.assertEqual("reflink", self.record(job)["workspace_mode"])
        self.assertEqual(["accept"], self.client.posts, "nothing but the accept was sent: not a miss, not charged")
        # the same tree a full checkout makes
        self.mode("full")
        other = self.seed(source, base, "g")
        self.drive(other)
        self.assertFalse(other.workcopy.materialized)
        self.assertEqual(digest_tree(other.workcopy.work), digest_tree(job.workcopy.work))
        # separate inodes: an in-place write in the job never reaches the snapshot or another job
        target = job.workcopy.work / "src" / "main.py"
        before = (snapshot / "src" / "main.py").read_bytes()
        self.assertNotEqual(target.stat().st_ino, (snapshot / "src" / "main.py").stat().st_ino)
        with open(target, "r+b") as handle:
            handle.write(b"CHANGED")
        self.assertEqual(before, (snapshot / "src" / "main.py").read_bytes())
        self.assertEqual(before, (other.workcopy.work / "src" / "main.py").read_bytes())

    def test_the_project_lock_is_held_through_the_copy_so_nothing_can_evict_the_snapshot(self) -> None:
        source = self.project()
        base = source.commit({"a.bin": os.urandom(5000), "b.bin": os.urandom(5000)})
        seen: list[str] = []

        def during(kind: str, relative: str) -> None:
            lock = ProjectLock(self.cache.key_directory(self.key()))
            with self.assertRaises(LockTimeout):
                lock.acquire(0.0)
            seen.append(self.cache.evict_project(self.key()))
            seen.append(str(self.snapshot(base).is_dir()))
        self.cache.copy_hook = during
        job = self.seed(source, base)
        job.fetch()
        self.assertTrue(job.workcopy.materialized)
        self.assertTrue(seen and set(seen) == {"locked", "True"}, seen)
        lock = ProjectLock(self.cache.key_directory(self.key()))
        lock.acquire(0.0)      # (released after the fetch)
        lock.release()

    def test_at_most_two_snapshots_newest_first_and_each_one_is_a_checkout_of_its_own_base(self) -> None:
        source = self.project()
        bases = [source.commit({f"f{n}.bin": os.urandom(3000)}) for n in range(3)]
        for index, base in enumerate(bases):
            job = self.seed(source, base, f"t{index}")
            self.drive(job)
            self.assertTrue(job.workcopy.materialized)
        self.assertEqual([bases[2], bases[1]], self.cache.snapshots(self.key()))
        self.assertEqual(sorted([bases[1], bases[2], bases[1] + ".json", bases[2] + ".json"]), sorted(item.name for item in self.cache.trees(self.key()).iterdir()))
        self.assertTrue(self.snapshot(bases[2]).joinpath("f0.bin").exists())
        # using the older one again makes it the newest and keeps both
        again = self.seed(source, bases[1], "again")
        self.drive(again)
        self.assertEqual([bases[1], bases[2]], self.cache.snapshots(self.key()))

    def test_no_snapshot_for_a_retired_store_a_cap_of_zero_or_full_mode(self) -> None:
        source = self.project()
        base = source.commit({"x.bin": os.urandom(4000)})
        job = self.seed(source, base)
        self.drive(job)
        context, store = self.context(), self.store()
        self.assertEqual(self.snapshot(base), self.cache.ensure_snapshot(context, store, base))
        self.cache.delete_snapshot(self.key(), base)
        self.cache.update_meta(self.key(), retire=True)
        self.assertIsNone(self.cache.ensure_snapshot(context, store, base), "a retired store gets no snapshot")
        self.cache.update_meta(self.key(), retire=False)
        self.cache.cap_bytes = 0
        self.assertIsNone(self.cache.ensure_snapshot(context, store, base), "a cap of 0 gets no snapshot")
        self.assertFalse(self.snapshot(base).exists())
        # a retired generation that a running job still pins: the next job takes the no-cache path, with no snapshot and a record that says full
        self.cache.cap_bytes = None
        self.cache.update_meta(self.key(), retire=True)
        second = self.seed(source, base, "second")
        self.drive(second)
        self.assertFalse(second.workcopy.from_cache or second.workcopy.materialized)
        self.assertEqual({"state": "none", "workspace_mode": "full"}, self.record(second))
        self.assertFalse(self.snapshot(base).exists())

    def test_no_snapshot_for_a_project_over_half_the_cap(self) -> None:
        source = self.project()
        base = source.commit({"x.bin": os.urandom(30000)})
        probe = self.seed(source, base, "p")
        self.drive(probe)
        store_bytes = tree_bytes(self.store())
        snapshot_bytes = tree_bytes(self.snapshot(base))
        self.assertGreater(snapshot_bytes, 25000)
        shutil.rmtree(self.cache.root)
        shutil.rmtree(self.config.jobs_dir)
        self.config.jobs_dir.mkdir()
        # the store alone is under half the cap; the store and a snapshot are not
        self.runner.cache_cap_bytes = 2 * (store_bytes + snapshot_bytes // 2)
        other = self.project()
        other_base = other.commit({"x.bin": os.urandom(30000)})
        job = self.seed(other, other_base, "o")
        self.drive(job)
        self.assertTrue(job.workcopy.from_cache and not job.workcopy.materialized)
        self.assertEqual([], self.cache.snapshots(self.key()))
        self.assertEqual("full", self.record(job)["workspace_mode"])
        # with room (a bigger cap) the same project does get one
        self.runner.cache_cap_bytes = 20 * (store_bytes + snapshot_bytes)
        again = self.seed(other, other_base, "again")
        self.drive(again)
        self.assertTrue(again.workcopy.materialized)

    def test_snapshots_are_counted_by_the_cap_pass_and_removed_with_their_project(self) -> None:
        source = self.project()
        base = source.commit({"x.bin": os.urandom(30000)})
        job = self.seed(source, base)
        self.drive(job)
        folder = self.cache.key_directory(self.key())
        self.assertGreater(tree_bytes(folder), tree_bytes(self.store()) + 25000, "the folder is counted whole: the snapshot is in it")
        summary = self.cache.enforce(10**12)
        self.assertEqual(tree_bytes(folder), summary["total_bytes"])
        shutil.rmtree(job.directory)      # (the job ends: nothing pins the generation any more)
        self.assertEqual("evicted", self.cache.evict_project(self.key()))
        self.assertFalse(folder.exists(), "the store, the snapshot and the lock file go together")
        # a pass with a small cap evicts the project (snapshot included) the same way
        again = self.seed(source, base, "again")
        self.drive(again)
        self.assertTrue(self.snapshot(base).is_dir())
        shutil.rmtree(again.directory)
        summary = self.cache.enforce(1000)
        self.assertEqual([self.key()], summary["evicted"] + summary["stale_deleted"])
        self.assertFalse(folder.exists())


class TamperTests(ReflinkWorld):
    """Test 18: the tamper happens after the pre-accept validation (at the ``cloned`` boundary, still under the lock), so the proof after the copy is what catches it."""

    def tamper_and_run(self, change) -> tuple:  # noqa: ANN001
        source = self.project()
        base = source.commit({"keep.txt": b"keep\n" * 40, "victim.bin": os.urandom(6000), "other.txt": b"other\n"})
        armed = {"on": True}

        def boundary(name: str) -> None:
            if name == "cloned" and armed["on"]:
                armed["on"] = False
                change(self.snapshot(base))
        self.cache.boundary_hook = boundary
        job = self.seed(source, base)
        self.drive(job)      # (fetch with the accept, then prepare: it must succeed)
        return source, base, job

    def check_fallback(self, source: Project, base: str, job, why: str) -> None:  # noqa: ANN001
        self.assertFalse(job.workcopy.materialized)
        self.assertIn(why, job.workcopy.materialize_failure or "", "the copy was refused for the reason under test")
        self.assertTrue(job.workcopy.from_cache)
        self.assertFalse(self.snapshot(base).exists(), "the suspect snapshot is deleted")
        self.assertFalse((self.cache.trees(self.key()) / (base + ".json")).exists())
        self.assertEqual("full", self.record(job)["workspace_mode"])
        self.assertEqual(base, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual("", git(job.workcopy.work, "status", "--porcelain=v1", "--untracked-files=all"))
        self.assertEqual(b"keep\n" * 40, (job.workcopy.work / "keep.txt").read_bytes())
        self.assertEqual(b"other\n", (job.workcopy.work / "other.txt").read_bytes())
        self.assertEqual(2, len(git(job.workcopy.store, "worktree", "list").splitlines()), "the bare store lists itself and the one working copy: no stale registration")
        self.assertEqual(["accept"], self.client.posts, "no rebase request, no failure: the attempt is not charged")
        self.assertEqual(job.workcopy.work.name, "work")
        self.assertIn(str(job.workcopy.work), git(job.workcopy.store, "worktree", "list"))
        # the next job of the project makes a new snapshot and uses it
        self.cache.boundary_hook = None
        shutil.rmtree(job.directory)
        later = self.seed(source, base, "later")
        self.drive(later)
        self.assertTrue(later.workcopy.materialized)
        self.assertTrue(self.snapshot(base).is_dir())

    def test_18_a_flipped_byte_is_caught(self) -> None:
        def flip(snapshot: Path) -> None:
            path = snapshot / "victim.bin"
            data = bytearray(path.read_bytes())
            data[3000] ^= 0xFF
            stamp = path.stat()
            path.write_bytes(bytes(data))
            os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))      # (same size and same time: only hashing can tell)
        self.check_fallback(*self.tamper_and_run(flip), "does not match the base")

    def test_18_an_extra_untracked_file_is_caught(self) -> None:
        self.check_fallback(*self.tamper_and_run(lambda snapshot: (snapshot / "extra.txt").write_text("not in the tree\n")), "status is not empty")

    def test_18_a_removed_file_is_caught(self) -> None:
        self.check_fallback(*self.tamper_and_run(lambda snapshot: (snapshot / "other.txt").unlink()), "does not match the base")

    def test_18_an_emptied_snapshot_directory_is_caught(self) -> None:
        def empty(snapshot: Path) -> None:
            for item in snapshot.iterdir():
                item.unlink()
        self.check_fallback(*self.tamper_and_run(empty), "does not match the base")

    def test_a_snapshot_that_fails_the_pre_accept_validation_deletes_the_store_and_asks_for_the_full_project(self) -> None:
        source = self.project()
        first = source.commit({"a.bin": os.urandom(4000)})
        second = source.commit({"b.bin": os.urandom(4000)})
        warm = self.seed(source, first, "w")
        self.drive(warm)
        job = self.seed(source, second, "s", (first,))
        self.drive(job)
        self.assertTrue(job.workcopy.materialized)
        shutil.rmtree(job.directory)
        shutil.rmtree(warm.directory)
        (self.snapshot(second) / "b.bin").write_bytes(b"tampered")
        client = FakeClient()
        third = self.seed(source, second, "t", (first,))
        third.runner = SimpleNamespace(**{**vars(self.runner), "client": lambda: client})
        third.runner.cache_identity, third.runner.project_cache = self.runner.cache_identity, self.cache
        client.files = self.client.files
        with self.assertRaises(JobAborted):
            third.fetch()      # (the stub controller refuses the rebase request: the job is let go before accept)
        self.assertEqual(["full"], client.posts, "the one D4 rebase request was sent and the job was never accepted")
        self.assertFalse(self.store().exists() or self.cache.trees(self.key()).exists(), "the store and its snapshots were deleted")
        with self.assertRaises(CacheMiss) as raised:
            self.cache.begin(self.context(), third.directory, third.directory / "inputs" / "bundle", second, [first], workspace_mode="reflink")
        self.assertEqual("damaged", raised.exception.reason, "the store is gone, so the incremental bundle cannot be served either")

    def test_a_tampered_snapshot_with_a_full_bundle_is_rebuilt_in_a_new_store(self) -> None:
        source = self.project()
        base = source.commit({"a.bin": os.urandom(4000)})
        first = self.seed(source, base, "f")
        self.drive(first)
        shutil.rmtree(first.directory)
        (self.snapshot(base) / "a.bin").write_bytes(b"tampered")
        second = self.seed(source, base, "s")
        self.drive(second)
        self.assertTrue(second.workcopy.materialized)
        self.assertEqual((source.path / "a.bin").read_bytes(), (second.workcopy.work / "a.bin").read_bytes())
        self.assertEqual((source.path / "a.bin").read_bytes(), (self.snapshot(base) / "a.bin").read_bytes())
        self.assertEqual(["accept", "accept"], self.client.posts)

    def test_a_failing_clone_falls_back_to_the_full_checkout_uncharged(self) -> None:
        def refuse(destination: int, source: int) -> None:  # noqa: ARG001
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")
        self.cache.ioctl = refuse
        source = self.project()
        base = source.commit({"a.bin": os.urandom(4000)})
        job = self.seed(source, base)
        self.drive(job)
        self.assertFalse(job.workcopy.materialized)
        self.assertIn("could not be copied", job.workcopy.materialize_failure or "")
        self.assertFalse(self.snapshot(base).exists())
        self.assertEqual("full", self.record(job)["workspace_mode"])
        self.assertEqual("", git(job.workcopy.work, "status", "--porcelain=v1", "--untracked-files=all"))
        self.assertEqual(["accept"], self.client.posts)


class SandboxTests(ReflinkWorld):
    """Test 22."""

    def argv_has_no_cache_path(self, job) -> None:  # noqa: ANN001
        work = job.workcopy.work
        omp = self.base / "omp"
        omp.write_text("binary", encoding="utf-8")
        launch = OMPACPLaunch.build(omp_executable=omp, worktree=work, configuration_root=self.base / "config", state_dir=self.base / "state", model_identity="example-model", runtime_limit=60,
                                    read_scope=("**",), workspace_view=self.base / "views" / job.job_id, network="host")
        commands = [BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/git", ("-C", "/workspace", "status"), "git-inspect", False), worktree=work).arguments,
                    BubblewrapCommand.for_command(spec=CommandSpec("/usr/bin/true", (), "required-check", False), worktree=work).arguments, tuple(launch.arguments)]
        cache_root = str(self.root / "cache")
        for arguments in commands:
            self.assertTrue(arguments)
            for argument in arguments:
                parts = Path(argument).parts
                self.assertFalse(argument.startswith(cache_root) or cache_root in argument, f"a cache path is in the sandbox argv: {argument}")
                self.assertNotIn("trees", parts)
                self.assertNotIn("cache", parts)
        # nothing in the job's own store or working copy points back into the cache either
        self.assertFalse((job.workcopy.store / "objects" / "info" / "alternates").exists())
        pointer = (work / ".git").read_text()
        self.assertNotIn(cache_root, pointer)
        self.assertNotIn("trees", Path(pointer.split(": ", 1)[1].strip()).parts)
        self.assertIn(str(job.workcopy.store.resolve()), commands[0])

    def test_22_the_sandbox_argv_has_no_cache_or_trees_path_in_either_mode(self) -> None:
        source = self.project()
        base = source.commit({"a.bin": os.urandom(4000)})
        reflinked = self.seed(source, base, "r")
        self.drive(reflinked)
        self.assertTrue(reflinked.workcopy.materialized)
        self.assertTrue(self.snapshot(base).is_dir())
        self.argv_has_no_cache_path(reflinked)
        self.mode("full")
        full = self.seed(source, base, "f")
        self.drive(full)
        self.assertFalse(full.workcopy.materialized)
        self.argv_has_no_cache_path(full)


class LinkSafetyTests(ReflinkWorld):
    """Test 28 and the copy's own refusals."""

    def links_project(self) -> tuple[Project, str, Path, Path]:
        outside = Path(tempfile.mkdtemp(dir=self.base, prefix="outside-"))
        secret = outside / "secret.txt"
        secret.write_text("TOP SECRET\n")
        fifo = outside / "fifo"
        os.mkfifo(fifo)
        source = self.project()
        os.symlink("/etc/passwd", source.path / "absolute")
        os.symlink("../../../../../../etc/shadow", source.path / "escaping")
        os.symlink("does/not/exist", source.path / "dangling")
        os.symlink("loop", source.path / "loop")
        os.symlink("ping", source.path / "pong")
        os.symlink("pong", source.path / "ping")
        os.symlink(str(fifo), source.path / "to-fifo")
        os.symlink(str(secret), source.path / "to-secret")
        os.symlink(".", source.path / "to-self")
        os.symlink("a" * 200, source.path / "long-link")
        (source.path / "sub").mkdir()
        os.symlink("../absolute", source.path / "sub" / "up")
        base = source.commit({"target.txt": b"payload\n" * 100, "plain.txt": b"plain\n"})
        return source, base, secret, fifo

    def test_28_symlinks_are_kept_as_link_text_and_never_opened(self) -> None:
        source, base, secret, fifo = self.links_project()
        opened: list[tuple] = []
        real_open = os.open

        def watching(path, flags, mode=0o777, *, dir_fd=None):  # noqa: ANN001, ANN202
            opened.append((os.fsdecode(path), dir_fd is not None))
            return real_open(path, flags, mode, dir_fd=dir_fd)
        job = self.seed(source, base)
        with patch.object(reflink.os, "open", watching):
            job.fetch()
        self.assertTrue(job.workcopy.materialized)
        work = job.workcopy.work
        for name in ("absolute", "escaping", "dangling", "loop", "pong", "ping", "to-fifo", "to-secret", "to-self", "long-link", "sub/up"):
            self.assertTrue((work / name).is_symlink(), name)
            self.assertEqual(os.readlink(source.path / name), os.readlink(work / name), name)
        names = {name for name, _ in opened}
        for link in ("absolute", "escaping", "dangling", "loop", "pong", "ping", "to-fifo", "to-secret", "to-self", "long-link", "up"):
            self.assertNotIn(link, names, "a symlink is never opened")
        for target in (str(fifo), str(secret), "/etc/passwd"):
            self.assertFalse([name for name in names if target in name], "no link target is opened")
        self.assertTrue(all(by_descriptor for name, by_descriptor in opened if "/" not in name and name not in {str(work), str(self.snapshot(base))}))
        self.assertEqual("", git(work, "status", "--porcelain=v1", "--untracked-files=all"))
        self.assertEqual("TOP SECRET\n", secret.read_text())

    def swap(self, kind: str) -> tuple[Project, str, Path, object]:
        source, base, secret, _ = self.links_project()

        def hook(name: str, relative: str) -> None:
            if relative != "target.txt" or name != "entry":
                return
            path = self.snapshot(base) / "target.txt"
            path.unlink()
            if kind == "symlink":
                os.symlink(str(secret), path)
            elif kind == "fifo":
                os.mkfifo(path)
            else:
                path.mkdir()
        self.cache.copy_hook = hook
        job = self.seed(source, base)
        self.drive(job)      # (it must still succeed: the fallback runs)
        return source, base, secret, job

    def test_28_an_entry_swapped_for_a_symlink_between_the_lstat_and_the_open_aborts_the_copy(self) -> None:
        source, base, secret, job = self.swap("symlink")
        self.assertFalse(job.workcopy.materialized)
        self.assertIn("changed type", job.workcopy.materialize_failure or "")
        self.assertFalse(self.snapshot(base).exists(), "the snapshot is deleted")
        self.assertEqual(b"payload\n" * 100, (job.workcopy.work / "target.txt").read_bytes(), "the full checkout has the real file, not the secret")
        self.assertEqual("", git(job.workcopy.work, "status", "--porcelain=v1", "--untracked-files=all"))
        self.assertNotIn(b"TOP SECRET", b"".join(item.read_bytes() for item in job.workcopy.work.rglob("*") if item.is_file() and not item.is_symlink()))
        self.assertEqual("full", self.record(job)["workspace_mode"])
        self.assertEqual(["accept"], self.client.posts)

    def test_28_an_entry_swapped_for_a_fifo_or_a_directory_aborts_the_copy_without_waiting(self) -> None:
        for kind in ("fifo", "directory"):
            with self.subTest(kind=kind):
                shutil.rmtree(self.cache.root, ignore_errors=True)
                shutil.rmtree(self.config.jobs_dir, ignore_errors=True)
                self.config.jobs_dir.mkdir()
                self.client.posts.clear()
                source, base, secret, job = self.swap(kind)
                self.assertFalse(job.workcopy.materialized)
                self.assertIn("changed" if kind == "directory" else "", job.workcopy.materialize_failure or "x")
                self.assertFalse(self.snapshot(base).exists())
                self.assertEqual(b"payload\n" * 100, (job.workcopy.work / "target.txt").read_bytes())
                self.assertEqual("full", self.record(job)["workspace_mode"])

    def test_the_copy_refuses_a_fifo_a_socket_and_a_failing_clone_in_the_snapshot(self) -> None:
        for kind in ("fifo", "socket"):
            with self.subTest(kind=kind):
                snapshot, target = self.base / f"snap-{kind}", self.base / f"tgt-{kind}"
                snapshot.mkdir()
                target.mkdir()
                (snapshot / "ok.txt").write_text("fine\n")
                if kind == "fifo":
                    os.mkfifo(snapshot / "pipe")
                else:
                    listener = socket.socket(socket.AF_UNIX)
                    self.addCleanup(listener.close)
                    listener.bind(str(snapshot / "sock"))
                with self.assertRaises(reflink.SnapshotCopyError):
                    reflink.copy_tree(snapshot, target)
        snapshot, target = self.base / "snap-clone", self.base / "tgt-clone"
        snapshot.mkdir()
        target.mkdir()
        (snapshot / "a.txt").write_text("a\n")

        def refuse(destination: int, source: int) -> None:  # noqa: ARG001
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        with self.assertRaises(reflink.SnapshotCopyError):
            reflink.copy_tree(snapshot, target, ioctl=refuse)

    def test_the_copy_keeps_directory_and_file_modes_and_makes_every_file_with_o_excl(self) -> None:
        snapshot, target = self.base / "snap-modes", self.base / "tgt-modes"
        (snapshot / "d" / "e").mkdir(parents=True)
        target.mkdir()
        (snapshot / "d" / "e" / "x.sh").write_text("#!/bin/sh\n")
        os.chmod(snapshot / "d" / "e" / "x.sh", 0o755)
        (snapshot / "d" / "y.txt").write_text("y\n")
        os.chmod(snapshot / "d" / "y.txt", 0o644)
        os.chmod(snapshot / "d" / "e", 0o755)
        os.chmod(snapshot / "d", 0o750)
        self.assertEqual(4, reflink.copy_tree(snapshot, target))
        self.assertEqual([0o750, 0o755, 0o755, 0o644], [stat.S_IMODE((target / name).stat().st_mode) for name in ("d", "d/e", "d/e/x.sh", "d/y.txt")])
        with self.assertRaises(reflink.SnapshotCopyError):
            reflink.copy_tree(snapshot, target)      # (the names exist now: nothing is overwritten)
        self.assertEqual(b"y\n", (target / "d" / "y.txt").read_bytes())


if __name__ == "__main__":
    unittest.main()
