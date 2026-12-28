"""FC-PX-11 worker side, W1b-B: the physical accounting of a job's working copy (FIEMAP evidence) on a reflink filesystem.  Real git, real files, real filesystem; no git call is mocked.

Contract tests 17 (a reflink job: ``work/`` matches the base, FIEMAP shows most extents shared, an in-place write leaves the snapshot and a second job unchanged), 19 (parity with a full
checkout: the same candidate commit, tree and result bundle), 20 (eviction and ``gc --prune=now`` of the cache and snapshot while a reflinked job runs) and 21 (16 concurrent jobs on one
project: exclusive bytes are about the job's own change, one snapshot build).  Also: the evidence is recorded beside ``workspace_mode`` (after materialization and at job end, in both modes),
and an injected FIEMAP error gives ``null`` and never fails the job.  ``FC_TEST_REFLINK_DIR`` names a reflink directory; without it the tests skip and say why.
"""
from __future__ import annotations

import errno
import json
import os
import struct
import subprocess
import threading
import time
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import reflink
from forgecommand.worker.project_cache import ProjectCache
from tests.test_px11_worker_cache import FakeClient, Project, git
from tests.test_px11_worker_reflink import ReflinkWorld, digest_tree

MIB = 1 << 20
SCOPE = ["**"]
FILES = 4      # random 1 MiB files in the big tree


class EvidenceWorld(ReflinkWorld):
    def big_project(self) -> tuple[Project, str]:
        """A tree of a few MB: four incompressible 1 MiB files and a few small ones (a git tree of real size, so extents are real)."""
        source = self.project()
        files = {f"data/big{index}.bin": os.urandom(MIB) for index in range(FILES)}
        files.update({f"src/small{index}.txt": f"small {index}\n".encode() * 200 for index in range(6)})
        for name in files:
            (source.path / name).parent.mkdir(parents=True, exist_ok=True)
        return source, source.commit(files)

    def fields(self, job) -> dict:  # noqa: ANN001
        return self.record(job)

    def write_in_place(self, work: Path, name: str, at: int = 5000, data: bytes = b"CHANGED-IN-PLACE") -> None:
        with open(work / name, "r+b") as handle:
            handle.seek(at)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())


class FiemapUnitTests(EvidenceWorld):
    def test_shared_extents_are_not_counted_and_paging_and_last_are_honoured(self) -> None:
        extents = [(0, 4096, 0), (4096, 8192, reflink.FIEMAP_EXTENT_SHARED), (12288, 4096, 0), (16384, 4096, reflink.FIEMAP_EXTENT_SHARED | reflink.FIEMAP_EXTENT_LAST)]
        calls: list[int] = []

        def fake(descriptor: int, buffer: bytearray) -> None:  # noqa: ARG001
            start, _length, flags, _mapped, count, _r = struct.unpack_from("=QQIIII", buffer, 0)
            self.assertTrue(flags & reflink.FIEMAP_FLAG_SYNC, "the filesystem is asked to sync delayed allocation")
            calls.append(start)
            chosen = [item for item in extents if item[0] >= start][:2]      # (two extents per page: paging is needed)
            for index, (logical, length, flag) in enumerate(chosen):
                struct.pack_into("=QQQQQIIII", buffer, 32 + index * 56, logical, 7, length, 0, 0, flag, 0, 0, 0)
            struct.pack_into("=I", buffer, 20, len(chosen))
        path = self.base / "f.bin"
        path.write_bytes(b"x" * 20000)
        with open(path, "rb") as handle:
            self.assertEqual(8192, reflink.exclusive_bytes_of(handle.fileno(), 20000, ioctl=fake))
        self.assertEqual([0, 12288], calls, "two pages: the second starts after the last extent of the first, and the LAST flag ends it")

    def test_an_ioctl_error_is_a_fiemap_error_and_measure_gives_null_exclusive_with_the_logical_bytes(self) -> None:
        tree = self.base / "tree"
        (tree / "a").mkdir(parents=True)
        (tree / "a" / "f").write_bytes(b"y" * 1000)
        (tree / "g").write_bytes(b"z" * 500)
        os.symlink("a/f", tree / "link")
        os.symlink("/does/not/exist", tree / "dangling")

        def refuse(descriptor: int, buffer: bytearray) -> None:  # noqa: ARG001
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")
        self.assertEqual((1500, None), reflink.measure_workspace(tree, ioctl=refuse), "links are not followed or counted")
        logical, exclusive = reflink.measure_workspace(tree)
        self.assertEqual(1500, logical)
        self.assertIsInstance(exclusive, int)
        self.assertEqual((None, None), reflink.measure_workspace(self.base / "missing"))
        self.assertEqual((None, None), reflink.measure_workspace(tree / "link"), "a symlink as the root is refused, not followed")

    def test_the_walk_is_bounded_by_entries_and_by_the_clock(self) -> None:
        tree = self.base / "big"
        tree.mkdir()
        for index in range(20):
            (tree / f"f{index:02d}").write_bytes(b"x" * 10)
        status: dict = {}
        self.assertEqual((100, None), reflink.measure_workspace(tree, max_entries=10, status=status))
        self.assertTrue(status.get("incomplete"))
        ticks = iter(range(1000))
        status = {}
        logical, exclusive = reflink.measure_workspace(tree, max_seconds=5, clock=lambda: float(next(ticks)), status=status)
        self.assertEqual((50, None), (logical, exclusive))
        self.assertTrue(status["incomplete"])
        status = {}
        self.assertEqual(200, reflink.measure_workspace(tree, status=status)[0])
        self.assertEqual({}, status)

    def test_a_walk_never_follows_a_link_out_of_the_tree(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "huge").write_bytes(b"h" * 100000)
        tree = self.base / "tree2"
        tree.mkdir()
        os.symlink(outside, tree / "dir-link")
        os.symlink(outside / "huge", tree / "file-link")
        (tree / "own").write_bytes(b"o" * 10)
        self.assertEqual(10, reflink.measure_workspace(tree)[0])


class SharedTreeTests(EvidenceWorld):
    """Test 17."""

    def test_17_a_reflink_job_shares_most_extents_and_an_in_place_write_changes_neither_the_snapshot_nor_another_job(self) -> None:
        source, base = self.big_project()
        self.mode("reflink")
        first = self.seed(source, base, "a")
        self.drive(first)
        second = self.job(self.client.files["bundle"], base, client=FakeClient())
        self.drive(second)
        for job in (first, second):
            self.assertTrue(job.workcopy.materialized)
            self.assertEqual("", git(job.workcopy.work, "status", "--porcelain=v1", "--untracked-files=all"))
            self.assertEqual("", git(job.workcopy.work, "diff-index", base))
        snapshot = self.snapshot(base)
        self.assertEqual(digest_tree(snapshot), digest_tree(first.workcopy.work), "work/ holds the base tree")
        record = self.fields(first)
        logical = record["workspace_logical_bytes"]
        materialized = record["workspace_exclusive_bytes_materialized"]
        self.assertGreater(logical, FILES * MIB)
        self.assertIsInstance(materialized, int)
        self.assertLess(materialized, logical // 10, f"most bytes are shared: exclusive {materialized} of logical {logical}")
        # the in-place write, in the first job only
        before = {name: (snapshot / name).read_bytes() for name in ("data/big0.bin", "data/big1.bin")}
        second_before = (second.workcopy.work / "data" / "big0.bin").read_bytes()
        self.write_in_place(first.workcopy.work, "data/big0.bin")
        self.assertEqual(b"CHANGED-IN-PLACE", (first.workcopy.work / "data" / "big0.bin").read_bytes()[5000:5016])
        for name, data in before.items():
            self.assertEqual(data, (snapshot / name).read_bytes(), f"the snapshot's {name} did not change")
            self.assertEqual(source.path.joinpath(name).read_bytes(), (snapshot / name).read_bytes())
        self.assertEqual(second_before, (second.workcopy.work / "data" / "big0.bin").read_bytes(), "the second job's file did not change")
        self.assertEqual(source.path.joinpath("data/big0.bin").read_bytes(), (snapshot / "data" / "big0.bin").read_bytes(), "and the snapshot is still the source's bytes")
        first.record_end_evidence()
        ended = self.fields(first)["workspace_exclusive_bytes_end"]
        self.assertIsInstance(ended, int)
        self.assertGreater(ended, materialized, "the written block is now exclusive to the job")
        self.assertLess(ended - materialized, 256 * 1024, "only about the changed blocks")
        self.assertLess(ended, logical // 10)
        self.assertEqual(logical, self.fields(first)["workspace_logical_bytes"], "the logical bytes are recorded once")

    def test_17_the_evidence_sits_beside_the_workspace_mode_and_the_end_value_is_taken_once(self) -> None:
        source, base = self.big_project()
        self.mode("reflink")
        job = self.seed(source, base)
        self.drive(job)
        record = self.fields(job)
        self.assertEqual("reflink", record["workspace_mode"])
        self.assertEqual("pinned", record["state"], "the cache record is otherwise untouched")
        self.assertNotIn("workspace_exclusive_bytes_end", record)
        calls: list[int] = []
        real = reflink.measure_workspace_bounded      # (the executor's call: the walk itself runs in the helper process, PX-R2 R-S3)
        with patch.object(reflink, "measure_workspace_bounded", side_effect=lambda *a, **k: (calls.append(1), real(*a, **k))[1]):
            job.record_end_evidence()
            job.record_end_evidence()
            job.cleanup_files()      # (the clean-up asks for it too, and finds it already taken)
        self.assertEqual(1, len(calls))
        self.assertFalse(job.directory.exists())

    def test_full_mode_records_the_same_fields(self) -> None:
        source, base = self.big_project()
        self.mode("full")
        job = self.seed(source, base)
        self.drive(job)
        self.assertFalse(job.workcopy.materialized)
        job.after_prepare()      # (what _prepare_and_start does after prepare)
        job.record_end_evidence()
        record = self.fields(job)
        self.assertEqual("full", record["workspace_mode"])
        self.assertGreater(record["workspace_logical_bytes"], FILES * MIB)
        self.assertGreater(record["workspace_exclusive_bytes_materialized"], FILES * MIB, "a full checkout owns its bytes")
        self.assertGreater(record["workspace_exclusive_bytes_end"], FILES * MIB)

    def test_a_job_without_a_cache_record_records_nothing_and_does_not_fail(self) -> None:
        source, base = self.big_project()
        self.mode("full")
        job = self.seed(source, base)
        self.drive(job)
        (job.directory / "cache-ref.json").unlink()
        job.after_prepare()
        job.record_end_evidence()
        self.assertFalse((job.directory / "cache-ref.json").exists())


class FailureTests(EvidenceWorld):
    def test_an_injected_fiemap_error_gives_null_and_the_job_proceeds(self) -> None:
        def refuse(descriptor: int, buffer: bytearray) -> None:  # noqa: ARG001
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")
        self.cache.fiemap = refuse
        source, base = self.big_project()
        self.mode("reflink")
        job = self.seed(source, base)
        self.drive(job)
        self.assertTrue(job.workcopy.materialized, "the job went on in reflink mode")
        record = self.fields(job)
        self.assertEqual("reflink", record["workspace_mode"])
        self.assertIsNone(record["workspace_exclusive_bytes_materialized"])
        self.assertIn("workspace_exclusive_bytes_materialized", record)
        self.assertGreater(record["workspace_logical_bytes"], FILES * MIB, "the logical bytes do not depend on FIEMAP")
        job.record_end_evidence()
        self.assertIsNone(self.fields(job)["workspace_exclusive_bytes_end"])

    def test_a_blocking_fiemap_call_never_holds_the_end_step_past_the_bound_and_marks_the_evidence_incomplete(self) -> None:
        """PX-R2 R-S3: the walk runs in a killable helper; a FIEMAP call that never answers is killed at the hard bound and the job goes on."""
        def block(descriptor: int, buffer: bytearray) -> None:  # noqa: ARG001
            time.sleep(120)
        self.cache.fiemap = block
        source, base = self.big_project()
        self.mode("reflink")
        job = self.seed(source, base)
        with patch.object(reflink, "MEASURE_MAX_SECONDS", 0.5):
            self.drive(job)
            started = time.monotonic()
            job.record_end_evidence()
            took = time.monotonic() - started
        self.assertLessEqual(took, 0.5 + 0.5, f"the end step waited {took:.2f} s")
        self.assertTrue(job.workcopy.materialized, "the job went on in reflink mode")
        record = self.fields(job)
        self.assertIsNone(record["workspace_exclusive_bytes_materialized"])
        self.assertIsNone(record["workspace_exclusive_bytes_end"])
        self.assertIs(True, record["workspace_evidence_incomplete"])

    def test_an_unexpected_error_in_the_counter_never_fails_the_job(self) -> None:
        source, base = self.big_project()
        self.mode("reflink")
        job = self.seed(source, base)
        with patch.object(reflink, "measure_workspace", side_effect=RuntimeError("boom")):
            self.drive(job)
            job.record_end_evidence()
        self.assertTrue(job.workcopy.materialized)
        record = self.fields(job)
        self.assertEqual(("reflink", None, None), (record["workspace_mode"], record["workspace_exclusive_bytes_materialized"], record["workspace_exclusive_bytes_end"]))

    def test_a_record_that_cannot_be_written_does_not_fail_the_end_step(self) -> None:
        source, base = self.big_project()
        self.mode("reflink")
        job = self.seed(source, base)
        self.drive(job)
        with patch.object(ProjectCache, "record_workspace_mode", side_effect=OSError(errno.ENOSPC, "full")):
            job.record_end_evidence()      # (must not raise)


class ParityTests(EvidenceWorld):
    """Test 19, at the working-copy level: the executor's own fetch and prepare, then the calls ``_deliver`` makes (make_candidate, make_bundle)."""

    def result_of(self, job, name: str):  # noqa: ANN001, ANN202
        self.write_in_place(job.workcopy.work, "data/big2.bin", 777, b"PARITY-CHANGE")
        (job.workcopy.work / "src" / "new.txt").write_text("a new file\n")
        changed = ["data/big2.bin", "src/new.txt"]
        candidate, tree = job.workcopy.make_candidate(base_sha=job.base_sha, changed_files=changed, allowed_scope=SCOPE, message="forgecommand candidate attempt-1")
        digest, size = job.workcopy.make_bundle(candidate_sha=candidate, base_sha=job.base_sha, target=job.directory / "result" / f"{name}.bundle")
        return candidate, tree, digest, size, (job.directory / "result" / f"{name}.bundle").read_bytes()

    def test_19_reflink_and_full_give_the_same_candidate_tree_and_bundle(self) -> None:
        source, base = self.big_project()
        results = {}
        # A commit carries the wall clock, and the controller's git runs under its own environment allowlist (GitCoordinator._FINALIZATION_ENV), which does not inherit os.environ:
        # a date set there never reached git, so the two commits differed whenever a second boundary fell between them.  The same instant is put in that allowlist for this test only.
        clock = {"GIT_AUTHOR_DATE": "1700000000 +0000", "GIT_COMMITTER_DATE": "1700000000 +0000"}
        patched = patch.dict("forgecommand.gitops.GitCoordinator._FINALIZATION_ENV", clock)
        patched.start()
        self.addCleanup(patched.stop)
        for mode in ("reflink", "full"):
            self.mode(mode)
            job = self.seed(source, base, mode)
            self.drive(job)
            self.assertEqual(mode == "reflink", job.workcopy.materialized)
            (job.directory / "result").mkdir(mode=0o700, exist_ok=True)
            results[mode] = self.result_of(job, mode)
            job.record_end_evidence()
        self.assertEqual(results["full"][1], results["reflink"][1], "the same tree")
        self.assertEqual(results["full"][0], results["reflink"][0], "the same candidate commit")
        self.assertEqual(results["full"][1], results["reflink"][1], "the same tree")
        self.assertEqual(results["full"][2:4], results["reflink"][2:4], "the same bundle digest and size")
        self.assertEqual(results["full"][4], results["reflink"][4], "byte-identical bundles")
        self.assertEqual(40, len(results["reflink"][0]))


class RunningJobSurvivesTests(EvidenceWorld):
    """Test 20."""

    def test_20_eviction_and_gc_prune_now_while_the_job_runs(self) -> None:
        source, base = self.big_project()
        self.mode("reflink")
        job = self.seed(source, base)
        self.drive(job)      # (the hold is released inside the fetch: nothing but separate inodes is left to the job)
        self.assertTrue(job.workcopy.materialized)
        work, key = job.workcopy.work, self.key()
        self.write_in_place(work, "data/big3.bin", 100, b"RUNNING-JOB")
        expected = digest_tree(work)
        store, snapshot = self.store(), self.snapshot(base)
        self.assertTrue(store.is_dir() and snapshot.is_dir())
        gone = subprocess.run(["git", "-C", str(store), "gc", "--prune=now", "-q"], capture_output=True, check=False)
        self.assertEqual(0, gone.returncode, gone.stderr)
        self.assertIn(self.cache.evict_project(key), ("pinned", "evicted"), "the job's own record may pin the generation; the removal below is forced")
        self.cache.remove_project(key)      # (what a cap pass or retire does once nothing pins the generation: the store, its trees/ and the lock file go)
        self.assertFalse(store.exists() or snapshot.exists() or self.cache.trees(key).exists())
        self.assertEqual(expected, digest_tree(work), "every file of work/ is as it was")
        self.assertEqual(b"RUNNING-JOB", (work / "data" / "big3.bin").read_bytes()[100:111])
        log = git(work, "log", "--format=%H")
        self.assertEqual(base, log.splitlines()[0])
        (job.directory / "result").mkdir(mode=0o700, exist_ok=True)
        candidate, tree = job.workcopy.make_candidate(base_sha=base, changed_files=["data/big3.bin"], allowed_scope=SCOPE, message="forgecommand candidate attempt-1")
        digest, size = job.workcopy.make_bundle(candidate_sha=candidate, base_sha=base, target=job.directory / "result" / "result.bundle")
        self.assertEqual(size, (job.directory / "result" / "result.bundle").stat().st_size)
        self.assertEqual(64, len(digest))
        job.record_end_evidence()
        ended = self.fields(job)["workspace_exclusive_bytes_end"]
        self.assertIsInstance(ended, int)
        self.assertEqual(0, subprocess.run(["git", "-C", str(work), "fsck", "--no-dangling"], capture_output=True, check=False).returncode)
        # with the snapshot gone nothing else shares the job's extents: they are all exclusive now (the accounting moves with the extents)
        self.assertGreater(ended, self.fields(job)["workspace_logical_bytes"] // 2)


class ConcurrentTests(EvidenceWorld):
    """Test 21."""

    JOBS = 16

    def test_21_sixteen_concurrent_jobs_on_one_project(self) -> None:
        source, base = self.big_project()
        self.mode("reflink")
        self.cache.lock_seconds = 120.0      # (the jobs queue on the project lock; the default 1 s of these tests would send the late ones to the no-cache path)
        first = self.seed(source, base, "seed")
        bundle = self.client.files["bundle"]
        jobs = [first] + [self.job(bundle, base, client=FakeClient()) for _ in range(self.JOBS - 1)]
        builds: list[str] = []
        real = ProjectCache.prove_tree

        def counted(cache, store, tree, base_sha, scratch):  # noqa: ANN001, ANN202
            if Path(tree).name.startswith(".build-"):
                builds.append(Path(tree).name)
            return real(cache, store, tree, base_sha, scratch)
        errors: list[BaseException] = []
        gate = threading.Barrier(self.JOBS)

        def run(index: int, job) -> None:  # noqa: ANN001
            try:
                gate.wait(30)
                self.drive(job)
                self.write_in_place(job.workcopy.work, f"data/big{index % FILES}.bin", 4096 * (index + 1), f"JOB-{index:02d}".encode())
                job.record_end_evidence()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
        with patch.object(ProjectCache, "prove_tree", counted):
            threads = [threading.Thread(target=run, args=(index, job)) for index, job in enumerate(jobs)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(240)
        self.assertEqual([], errors)
        self.assertEqual([f".build-{base}"], builds, "the project lock serialized the snapshot build: exactly one build")
        self.assertEqual([base], self.cache.snapshots(self.key()))
        reference = digest_tree(self.snapshot(base))
        rows = []
        for index, job in enumerate(jobs):
            record = self.fields(job)
            self.assertTrue(job.workcopy.materialized, f"job {index} used the reflink copy")
            self.assertEqual("reflink", record["workspace_mode"])
            self.assertEqual("", git(job.workcopy.work, "diff-index", "--name-only", base, "--", ":!data"), "only the job's own file may differ")
            own = job.workcopy.work / "data" / f"big{index % FILES}.bin"
            self.assertEqual(f"JOB-{index:02d}".encode(), own.read_bytes()[4096 * (index + 1):4096 * (index + 1) + 6])
            logical, materialized, ended = record["workspace_logical_bytes"], record["workspace_exclusive_bytes_materialized"], record["workspace_exclusive_bytes_end"]
            self.assertLess(materialized, logical // 10)
            self.assertGreater(ended, materialized)
            self.assertLess(ended - materialized, 256 * 1024, f"job {index}: exclusive growth is about its own change")
            self.assertLess(ended, logical // 10, f"job {index}: exclusive {ended} of logical {logical}")
            rows.append((index, logical, materialized, ended))
        self.assertEqual(reference, digest_tree(self.snapshot(base)), "the snapshot never changed")
        # the other files of every job are the base's, byte for byte (a sample: the files no job wrote to by index)
        for index, job in enumerate(jobs):
            untouched = [name for name in range(FILES) if name != index % FILES]
            for name in untouched:
                self.assertEqual((self.snapshot(base) / "data" / f"big{name}.bin").read_bytes(), (job.workcopy.work / "data" / f"big{name}.bin").read_bytes())
        (self.base / "w1bb-test21-numbers.json").write_text(json.dumps(rows))
        print("\nTEST21 jobs: index logical exclusive_materialized exclusive_end")
        for row in rows:
            print("TEST21", *row)
