"""RC-F2, worker W1: the worker's snapshot root, its tombstones, their removal on every path that ends an agent, and the start-up sweep.

Item 0: a retried dispatch that returns its earlier staging also drops the staged folder copy.  Fakes only: no network, no model, a scratch folder as the worker root.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand import folder_snapshot
from forgecommand.pull_adapter import PullAdapter, job_directory
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID, process_identity
from forgecommand.worker import executor as executor_module
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution, JobFailed
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.snapshots import SnapshotError, SnapshotRoot, sweep_at_start

GRANT_A = ("grant-a", "a" * 64)
GRANT_B = ("grant-b", "b" * 64)
PACKET = {"dispatch_id": "d-1", "repository_id": "r-1", "base_sha": "1" * 40}


def force_remove(path: Path) -> None:
    for folder, names, _files in os.walk(path):
        os.chmod(folder, 0o700)
        for name in names:
            if not os.path.islink(os.path.join(folder, name)):
                os.chmod(os.path.join(folder, name), 0o700)
    shutil.rmtree(path, ignore_errors=True)


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.mkdtemp(prefix="rc-f2-w1-")
        self.addCleanup(force_remove, Path(self.temp))
        self.base = Path(self.temp)

    def tomb_names(self, root: SnapshotRoot) -> list[tuple[str, str, str]]:
        return sorted((item["grant_id"], item["outcome"], item["manifest_digest"]) for item in root.list_tombstones())


class RootWorld(Scratch):
    def setUp(self) -> None:
        super().setUp()
        self.worker_root = self.base / "worker"
        self.worker_root.mkdir(mode=0o700)
        self.snap = SnapshotRoot(self.worker_root / "snapshots")
        self.snap.ensure()

    def place(self, job_id: str, grants: tuple[tuple[str, str], ...] = (GRANT_A,), *, read_only: bool = True) -> Path:
        """A placed copy: a record entry first, then a tree with a nested folder, read-only like a finished placement."""
        for number, (grant_id, digest) in enumerate(grants):
            self.snap.record_placed(job_id, grant_id, digest, 11)
            tree = self.snap.tree(job_id, number)
            (tree / "docs").mkdir(parents=True)
            (tree / "docs" / "a.txt").write_bytes(b"hello world")
            if read_only:
                os.chmod(tree / "docs" / "a.txt", 0o400)
                os.chmod(tree / "docs", 0o500)
                os.chmod(tree, 0o500)
        return self.snap.path(job_id)


# ================================================================================================ the root and the record
class RootTests(RootWorld):
    def test_the_root_and_the_tombstone_folder_are_0700_and_the_root_is_not_under_jobs(self) -> None:
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.snap.directory).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.snap.tombstones).st_mode))
        self.assertEqual(self.worker_root / "snapshots", self.snap.directory)
        self.assertEqual(self.worker_root / "snapshot-tombstones", self.snap.tombstones)
        self.assertNotIn("jobs", self.snap.directory.parts[-2:])

    def test_the_runner_makes_its_root_beside_the_jobs_folder_and_the_start_creates_it_0700(self) -> None:
        config = WorkerConfig(root=self.worker_root / "second", controller="127.0.0.1:1", machine_id="machine-1")
        config.root.mkdir(mode=0o700)
        config.jobs_dir.mkdir()
        runner = WorkerRunner(config)
        self.addCleanup(runner.stopping.set)
        self.assertEqual([config.root / "snapshots"], [root.directory for root in runner.snapshot_roots])
        runner.resume_jobs()
        self.assertEqual(0o700, stat.S_IMODE(os.stat(config.root / "snapshots").st_mode))

    def test_the_path_of_a_job_is_a_single_safe_component(self) -> None:
        self.assertEqual(self.snap.directory / "job-1", self.snap.path("job-1"))
        for bad in ("", ".", "..", "../x", "a/b", "/abs", "a\\b", "x" * 200, ".hidden"):
            with self.subTest(bad=bad), self.assertRaises(SnapshotError):
                self.snap.path(bad)

    def test_a_link_in_place_of_the_root_is_refused(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.base / "linked")
        with self.assertRaises(SnapshotError):
            SnapshotRoot(self.base / "linked").ensure()

    def test_the_record_sits_outside_the_trees_and_lists_what_was_placed(self) -> None:
        folder = self.place("job-1", (GRANT_A, GRANT_B))
        self.assertTrue((folder / "record.json").is_file())
        self.assertEqual(self.snap.directory / "job-1" / "g1", self.snap.tree("job-1", 1))
        entries = {item["grant_id"]: item for item in self.snap.read_record("job-1")}
        self.assertEqual({"grant-a", "grant-b"}, set(entries))
        self.assertEqual({"grant_id", "manifest_digest", "bytes", "storage", "placed_at"}, set(entries["grant-a"]))
        self.assertEqual(("a" * 64, 11, "disk"), (entries["grant-a"]["manifest_digest"], entries["grant-a"]["bytes"], entries["grant-a"]["storage"]))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(folder).st_mode))
        self.assertFalse(any(name == "record.json" for tree in ("g0", "g1") for name in os.listdir(folder / tree)))

    def test_a_second_root_takes_its_own_directory_and_storage_word(self) -> None:
        memory = SnapshotRoot(self.base / "mem" / "snapshots", storage="memory")
        memory.ensure()
        memory.record_placed("job-1", *GRANT_A, 5)
        self.assertEqual("memory", memory.read_record("job-1")[0]["storage"])
        self.assertTrue(memory.drop_snapshots("job-1"))
        self.assertEqual("memory", memory.list_tombstones()[0]["storage"])
        self.assertEqual([], self.snap.list_tombstones())


# ================================================================================================ removal and tombstones
class DropTests(RootWorld):
    def test_a_placed_copy_gets_a_removed_tombstone_and_the_folder_goes_read_only_tree_included(self) -> None:
        self.place("job-1")
        self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A]))
        self.assertFalse(self.snap.path("job-1").exists())
        [tombstone] = self.snap.list_tombstones()
        self.assertEqual({"job_id", "grant_id", "manifest_digest", "outcome", "storage", "at"}, set(tombstone))
        self.assertEqual(("job-1", "grant-a", "a" * 64, "removed", "disk"), tuple(tombstone[key] for key in ("job_id", "grant_id", "manifest_digest", "outcome", "storage")))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.snap.tombstones).st_mode))

    def test_a_copy_the_packet_listed_and_the_worker_never_wrote_is_never_placed(self) -> None:
        self.place("job-1", (GRANT_A,))
        self.assertTrue(self.snap.drop_snapshots("job-1", [{"grant_id": "grant-a", "manifest_digest": "a" * 64}, {"grant_id": "grant-b", "manifest_digest": "b" * 64}]))
        self.assertEqual([("grant-a", "removed", "a" * 64), ("grant-b", "never_placed", "b" * 64)], self.tomb_names(self.snap))

    def test_nothing_placed_and_nothing_expected_writes_nothing(self) -> None:
        self.assertTrue(self.snap.drop_snapshots("job-1", []))
        self.assertEqual([], self.snap.list_tombstones())
        self.assertEqual([], os.listdir(self.snap.directory))

    def test_a_job_with_expected_copies_and_no_folder_is_all_never_placed(self) -> None:
        self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A, GRANT_B]))
        self.assertEqual([("grant-a", "never_placed", "a" * 64), ("grant-b", "never_placed", "b" * 64)], self.tomb_names(self.snap))

    def test_the_tombstone_is_synced_and_renamed_into_place_before_the_folder_is_touched(self) -> None:
        self.place("job-1")
        seen: dict[str, Any] = {}
        real_rmtree, real_fsync, real_replace = shutil.rmtree, os.fsync, os.replace
        order: list[str] = []

        def rmtree(path: Any, *args: Any, **kwargs: Any) -> Any:
            seen["tombstones"] = self.snap.list_tombstones()
            seen["leftovers"] = [name for name in os.listdir(self.snap.tombstones) if name.startswith(".")]
            order.append("rmtree")
            return real_rmtree(path, *args, **kwargs)

        def fsync(descriptor: int) -> None:
            order.append("fsync")
            real_fsync(descriptor)

        def replace(source: Any, target: Any) -> None:
            order.append("replace")
            real_replace(source, target)
        with patch("forgecommand.worker.snapshots.shutil.rmtree", rmtree), patch("forgecommand.worker.snapshots.os.fsync", fsync), patch("forgecommand.worker.snapshots.os.replace", replace):
            self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A]))
        self.assertEqual(["removed"], [item["outcome"] for item in seen["tombstones"]], "the tombstone was already in place when the folder was deleted")
        self.assertEqual([], seen["leftovers"], "no temp name is left behind")
        self.assertLess(order.index("fsync"), order.index("replace"), "synced before the rename")
        self.assertLess(order.index("replace"), order.index("rmtree"))

    def test_a_second_call_is_a_no_op_and_the_first_word_of_a_tombstone_stands(self) -> None:
        self.place("job-1")
        self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A, GRANT_B]))
        first = self.snap.list_tombstones()
        self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A]))
        self.assertEqual(first, self.snap.list_tombstones())
        self.place("job-1")      # (a copy of the same grant appears again: the old word is kept, nothing is rewritten)
        self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A]))
        self.assertEqual(first, self.snap.list_tombstones())

    def test_a_link_inside_the_tree_is_removed_as_a_link_and_never_followed(self) -> None:
        outside = self.base / "outside"
        (outside / "inner").mkdir(parents=True)
        (outside / "inner" / "keep.txt").write_text("keep")
        os.chmod(outside / "inner", 0o500)
        folder = self.place("job-1", read_only=False)
        os.symlink(outside, folder / "g0" / "link-to-folder")
        os.symlink(outside / "inner" / "keep.txt", folder / "g0" / "link-to-file")
        self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A]))
        self.assertFalse(folder.exists())
        self.assertEqual("keep", (outside / "inner" / "keep.txt").read_text())
        self.assertEqual(0o500, stat.S_IMODE(os.stat(outside / "inner").st_mode), "the folder behind the link was not made writable")

    def test_a_link_in_place_of_the_job_folder_is_removed_as_a_link(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep")
        os.symlink(outside, self.snap.directory / "job-1")
        self.assertTrue(self.snap.drop_snapshots("job-1", []))
        self.assertFalse(os.path.lexists(self.snap.directory / "job-1"))
        self.assertEqual("keep", (outside / "keep.txt").read_text())

    def test_a_folder_that_cannot_be_removed_says_so_and_the_tombstone_stays(self) -> None:
        self.place("job-1")
        with patch("forgecommand.worker.snapshots.shutil.rmtree", side_effect=PermissionError("no")):
            self.assertFalse(self.snap.drop_snapshots("job-1", [GRANT_A]))
        self.assertTrue(self.snap.path("job-1").exists())
        self.assertEqual(1, len(self.snap.list_tombstones()))
        self.assertTrue(self.snap.drop_snapshots("job-1", [GRANT_A]), "the next try finishes the job")
        self.assertEqual(1, len(self.snap.list_tombstones()))


class AckTests(RootWorld):
    def test_ack_deletes_only_the_files_the_controller_recorded(self) -> None:
        self.place("job-1", (GRANT_A, GRANT_B))
        self.snap.drop_snapshots("job-1", [GRANT_A, GRANT_B])
        self.assertEqual(2, len(self.snap.list_tombstones()))
        entry = {"job_id": "job-1", "grant_id": "grant-a", "manifest_digest": "a" * 64}
        self.assertEqual(0, self.snap.ack([{**entry, "manifest_digest": "c" * 64}, {**entry, "job_id": "job-2"}, {"job_id": "job-1"}, "junk", {**entry, "job_id": "../x"}]))
        self.assertEqual(2, len(self.snap.list_tombstones()), "nothing that did not match was deleted")
        self.assertEqual(1, self.snap.ack([entry]))
        self.assertEqual([("grant-b", "removed", "b" * 64)], self.tomb_names(self.snap))
        self.assertEqual(0, self.snap.ack([entry]), "an entry acknowledged twice is no error")

    def test_list_tombstones_skips_a_damaged_file(self) -> None:
        self.snap.drop_snapshots("job-1", [GRANT_A])
        (self.snap.tombstones / "damaged.json").write_text("{not json")
        self.assertEqual([("grant-a", "never_placed", "a" * 64)], self.tomb_names(self.snap))


# ================================================================================================ every end path
class FakeClient:
    def __init__(self) -> None:
        self.posts: list[str] = []
        self.on_stopped: Any = None

    def post_json(self, path: str, body: dict[str, Any], *, timeout: float | None = None) -> Any:  # noqa: ARG002
        self.posts.append(path.rsplit("/", 1)[1])
        if self.posts[-1] == "stopped" and self.on_stopped is not None:
            self.on_stopped()
        return SimpleNamespace(status=200, error=lambda: ("", ""), json=lambda: {})

    def upload(self, path: str, source: Path, *, sha256: str) -> Any:  # noqa: ARG002
        self.posts.append("upload-" + path.rsplit("/", 1)[1])
        return SimpleNamespace(status=200)


class JobWorld(RootWorld):
    def setUp(self) -> None:
        super().setUp()
        self.config = WorkerConfig(root=self.worker_root, controller="127.0.0.1:1", machine_id="machine-1")
        self.config.jobs_dir.mkdir()
        self.runner = WorkerRunner(self.config)
        self.addCleanup(self.runner.stopping.set)
        self.client = FakeClient()
        self.runner.client = lambda: self.client      # type: ignore[method-assign]
        self.snap = self.runner.snapshot_roots[0]
        self.runner.flush_activity = lambda job: None      # type: ignore[method-assign]

    def grant(self, job_id: str = "job-1") -> dict[str, Any]:
        digest = hashlib.sha256(b"x").hexdigest()
        return {"job_id": job_id, "kind": "STEP", "dispatch_id": "dispatch-1", "runner_id": f"runner-{job_id}", "attempt_id": None, "lease_id": None, "packet_sha256": digest,
                "base_sha": "1" * 40, "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "endpoint-1", "inputs": [{"name": "packet", "sha256": digest, "bytes": 1}]}

    def job(self, job_id: str = "job-1", packet: dict[str, Any] | None = None) -> JobExecution:
        job = JobExecution(self.runner, self.grant(job_id))
        job.directory.mkdir(parents=True, exist_ok=True)
        job.packet = packet if packet is not None else {"attempt_id": "a1", "directory_snapshots": [{"grant_id": g, "manifest_digest": d} for g, d in (GRANT_A, GRANT_B)]}
        job.note = lambda *args, **kwargs: None      # type: ignore[method-assign]
        return job

    def assert_dropped(self, job_id: str = "job-1") -> None:
        self.assertFalse(self.snap.path(job_id).exists(), "the snapshot folder is gone")
        self.assertEqual([("grant-a", "removed", "a" * 64), ("grant-b", "never_placed", "b" * 64)], self.tomb_names(self.snap), "and the tombstones say what happened")


class EndPathTests(JobWorld):
    def test_normal_end_the_copy_is_gone_before_the_candidate_and_the_bundle_are_made(self) -> None:
        job = self.job()
        result = job.directory / "result"
        result.mkdir()
        packet = {"attempt_id": "a1", "result_path": str(job.directory / "result.json"), "allowed_write_scope": ["docs/"], "result_template": {},
                  "directory_snapshots": [{"grant_id": g, "manifest_digest": d} for g, d in (GRANT_A, GRANT_B)]}
        (job.directory / "run-packet.json").write_text(json.dumps(packet), encoding="utf-8")
        Path(packet["result_path"]).write_text(json.dumps({"status": "SUCCESS", "changed_files": ["docs/a.txt"]}), encoding="utf-8")
        self.place("job-1")
        gone_when: dict[str, bool] = {}

        def make_candidate(**_kwargs: Any) -> tuple[str, str]:
            gone_when["candidate"] = not self.snap.path("job-1").exists()
            return "c" * 40, "d" * 40

        def make_bundle(*, target: Path, **_kwargs: Any) -> tuple[str, int]:
            gone_when["bundle"] = not self.snap.path("job-1").exists()
            target.write_bytes(b"bundle")
            return "e" * 64, 6
        job.workcopy = SimpleNamespace(work=job.directory / "work", make_candidate=make_candidate, make_bundle=make_bundle, object_format=lambda: "sha1", remove=lambda: None)      # type: ignore[assignment]
        job.resume, job.state, job.space_refusal = True, "RUNNING", None
        with patch.object(JobExecution, "_monitor", lambda self: None), patch.object(executor_module, "validate_result_packet", lambda result: None):
            job.guarded()
        self.assertEqual({"candidate": True, "bundle": True}, gone_when)
        self.assertIn("finish", self.client.posts)
        self.assert_dropped()

    def test_failure(self) -> None:
        job = self.job()
        self.place("job-1")
        job.hand_over("failed", "the agent ended without publishing a result")
        self.assertIn("stopped", self.client.posts)
        self.assert_dropped()

    def test_an_error_in_the_job_thread_after_the_copy_was_placed_is_a_failure_path_too(self) -> None:
        job = self.job()
        self.place("job-1")

        def broken(self: JobExecution) -> None:
            raise JobFailed("the working copy could not be made")
        with patch.object(JobExecution, "_fetch", lambda self: None), patch.object(JobExecution, "_prepare_and_start", broken):
            job.guarded()
        self.assert_dropped()
        self.assertTrue(job.finished.is_set())

    def test_placement_failure_is_a_job_that_never_placed_anything(self) -> None:
        job = self.job()
        self.snap.record_placed("job-1", *GRANT_A, 0)      # (the record was written before the first byte, then the placement failed)
        self.snap.tree("job-1", 0).mkdir()
        (self.snap.tree("job-1", 0) / "half").write_bytes(b"ha")

        def broken(self: JobExecution) -> None:
            raise JobFailed("the copy does not match its listing")
        with patch.object(JobExecution, "_fetch", lambda self: None), patch.object(JobExecution, "_prepare_and_start", broken):
            job.guarded()
        self.assertFalse(self.snap.path("job-1").exists())
        self.assertEqual([("grant-a", "removed", "a" * 64), ("grant-b", "never_placed", "b" * 64)], self.tomb_names(self.snap))

    def test_cancel(self) -> None:
        job = self.job()
        self.place("job-1")
        job.request_stop("cancel")
        job.guarded_stop()
        self.assert_dropped()

    def test_interrupt(self) -> None:
        job = self.job()
        self.place("job-1")
        job.request_stop("interrupt")
        job.guarded_stop()
        self.assert_dropped()

    def test_lost_lease_the_worker_fences_itself_and_the_controller_asks_for_the_work(self) -> None:
        job = self.job()
        self.place("job-1")
        job.request_stop("fence")
        job.recover_requested.set()      # (the heartbeat answer ``lease: gone`` sets both)
        job.guarded_stop()
        self.assert_dropped()

    def test_fence_with_the_work_kept_the_copy_goes_at_the_stop_and_not_at_the_release(self) -> None:
        job = self.job()
        self.place("job-1")
        job.request_stop("fence")
        self.runner.stopping.set()      # (the job waits for a controller word that never comes; the worker is stopping)
        job.guarded_stop()
        self.assert_dropped()
        self.assertTrue(job.directory.is_dir(), "the job folder is kept as evidence")

    def test_guard_stop_the_job_folder_is_kept_and_holds_no_copy(self) -> None:
        job = self.job()
        self.place("job-1")
        work = job.directory / "work"
        work.mkdir()
        (work / "partial.txt").write_text("partial")
        job.space_stop = "the free space is below the floor"
        self.client.on_stopped = self.runner.stopping.set      # (the kept job waits for a release or a recover; the worker stops once the notice is out)
        job.guarded_stop()
        self.assertEqual("partial", (work / "partial.txt").read_text(), "the kept folder is as it was")
        self.assert_dropped()
        for folder, _names, files in os.walk(job.directory):
            self.assertNotIn("record.json", files, folder)

    def test_a_released_job_and_a_job_that_ended_before_it_ran_drop_the_copy_in_the_clean_up(self) -> None:
        job = self.job()
        self.place("job-1")
        job.cleanup_files()
        self.assert_dropped()

    def test_the_drop_is_made_once_per_job_and_a_later_clean_up_adds_nothing(self) -> None:
        job = self.job()
        self.place("job-1")
        job.hand_over("failed", "x")
        first = self.snap.list_tombstones()
        self.snap.ack([{"job_id": "job-1", "grant_id": "grant-a", "manifest_digest": "a" * 64}])
        job.cleanup_files()
        job.hand_over("failed", "y")
        self.assertEqual([item for item in first if item["grant_id"] == "grant-b"], self.snap.list_tombstones(), "an acknowledged tombstone does not come back")

    def test_a_step_with_no_shared_folder_touches_nothing(self) -> None:
        job = self.job(packet={"attempt_id": "a1"})
        job.hand_over("failed", "x")
        self.assertEqual([], self.snap.list_tombstones())
        self.assertEqual([], os.listdir(self.snap.directory))

    def test_the_copies_come_from_the_stored_packet_when_the_job_had_not_loaded_it(self) -> None:
        job = self.job(packet={})
        (job.directory / "inputs").mkdir()
        (job.directory / "inputs" / "packet").write_text(json.dumps({"directory_snapshots": [{"grant_id": g, "manifest_digest": d} for g, d in (GRANT_A, GRANT_B)]}), encoding="utf-8")
        job.hand_over("failed", "x")
        self.assertEqual([("grant-a", "never_placed", "a" * 64), ("grant-b", "never_placed", "b" * 64)], self.tomb_names(self.snap))


# ================================================================================================ the start-up sweep
class SweepWorld(JobWorld):
    def setUp(self) -> None:
        super().setUp()
        self.runner.snapshot_roots[0].ensure()

    def store(self, job_id: str, state: str) -> None:
        grant = self.grant(job_id)
        with self.runner.ledger.transaction() as connection:
            connection.execute("INSERT INTO jobs(job_id,kind,state,grant_json,attempt_id,runner_id,base_sha,started_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                               (job_id, "STEP", state, json.dumps(grant, sort_keys=True), None, grant["runner_id"], grant["base_sha"], "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))
        (self.config.jobs_dir / job_id).mkdir(exist_ok=True)

    def state_of(self, job_id: str) -> str:
        return self.runner.ledger.query("SELECT state FROM jobs WHERE job_id=?", (job_id,))[0]["state"]

    def resume(self) -> list[str]:
        started: list[str] = []

        def start(job: JobExecution) -> None:
            started.append(job.job_id)
        with patch.object(JobExecution, "start", start), patch.object(JobExecution, "reserve_on_resume", lambda self: None):
            self.runner.resume_jobs()
        return started

    def cgroups(self, folder_for: dict[str, Path]) -> None:
        self.runner.job_groups = SimpleNamespace(folder=lambda job_id: folder_for.get(job_id))      # type: ignore[assignment]


class SweepTests(SweepWorld):
    def test_a_partial_snapshot_after_a_kill_is_swept_and_the_fetching_job_is_released(self) -> None:
        self.store("job-fetch", "FETCHING")
        self.place("job-fetch", (GRANT_A,), read_only=False)
        (self.snap.tree("job-fetch", 0) / "docs" / "b.txt.partial").write_bytes(b"half a file")      # (killed between two file writes)
        (self.config.jobs_dir / "job-fetch" / "inputs").mkdir()
        (self.config.jobs_dir / "job-fetch" / "inputs" / "packet").write_text(json.dumps({"directory_snapshots": [{"grant_id": g, "manifest_digest": d} for g, d in (GRANT_A, GRANT_B)]}))
        started = self.resume()
        self.assertEqual([], started)
        self.assertFalse(self.snap.path("job-fetch").exists())
        self.assertEqual("RELEASED", self.state_of("job-fetch"))
        self.assertEqual([("grant-a", "removed", "a" * 64), ("grant-b", "never_placed", "b" * 64)], self.tomb_names(self.snap))
        self.assertEqual({}, self.snap.held)

    def test_the_sweep_runs_before_any_job_is_taken(self) -> None:
        self.store("job-fetch", "FETCHING")
        self.place("job-fetch")
        seen: list[bool] = []

        def construct(runner: Any, grant: dict[str, Any], *, resume: bool = False) -> Any:
            seen.append(self.snap.path("job-fetch").exists())
            raise ValueError("stop here")
        with patch("forgecommand.worker.runner.JobExecution", construct):
            self.runner.resume_jobs()
        self.assertEqual([False], seen)

    def test_an_agent_that_may_be_alive_keeps_its_copy_and_a_cgroup_that_cannot_be_read_holds_it(self) -> None:
        alive, unknown = self.base / "cg-alive", self.base / "cg-unknown"
        alive.mkdir()
        (alive / "cgroup.procs").write_text("4242\n")
        unknown.mkdir()      # (a group folder with no readable member list)
        self.cgroups({"job-alive": alive, "job-unknown": unknown})
        for job_id in ("job-alive", "job-unknown"):
            self.store(job_id, "STOPPED")
            self.place(job_id)
        self.resume()
        self.assertTrue(self.snap.path("job-alive").exists())
        self.assertTrue(self.snap.path("job-unknown").exists())
        self.assertEqual(["job-unknown"], sorted(self.snap.held), "only the one it could not judge is held")
        self.assertEqual([], self.snap.list_tombstones())

    def test_a_held_copy_is_looked_at_again_each_tick_and_goes_when_the_group_is_gone(self) -> None:
        unknown = self.base / "cg-unknown"
        unknown.mkdir()
        self.cgroups({"job-unknown": unknown})
        self.store("job-unknown", "STOPPED")
        self.place("job-unknown")
        self.resume()
        self.assertEqual(["job-unknown"], sorted(self.snap.held))
        self.runner.heartbeat_once()
        self.assertTrue(self.snap.path("job-unknown").exists(), "still unreadable: kept")
        unknown.rmdir()      # (the group is gone)
        self.runner.heartbeat_once()
        self.assertFalse(self.snap.path("job-unknown").exists())
        self.assertEqual({}, self.snap.held)
        self.assertEqual("removed", self.snap.list_tombstones()[0]["outcome"])

    def test_a_running_job_the_worker_resumes_keeps_its_copy_live(self) -> None:
        self.store("job-run", "RUNNING")
        self.place("job-run")
        started = self.resume()
        self.assertEqual(["job-run"], started)
        self.assertTrue(self.snap.path("job-run").exists())
        self.assertEqual({}, self.snap.held, "live, not held")
        self.assertEqual([], self.snap.list_tombstones())

    def test_a_finished_or_unknown_job_and_a_folder_with_no_ledger_row_are_swept(self) -> None:
        self.store("job-done", "DONE")
        for job_id in ("job-done", "job-orphan"):
            self.place(job_id)
        (self.snap.directory / "not a job id!").mkdir()
        self.resume()
        self.assertEqual(["not a job id!"], os.listdir(self.snap.directory), "a name the worker does not make is left alone")
        self.assertEqual(2, len(self.snap.list_tombstones()))

    def test_a_guard_stopped_job_keeps_its_folder_and_holds_no_copy_and_a_held_one_is_not_resumed(self) -> None:
        self.store("job-stop", "STOPPED_UNDELIVERED")
        self.store("job-held", "RUNNING")
        for job_id in ("job-stop", "job-held"):
            self.place(job_id)
            (self.config.jobs_dir / job_id / "work").mkdir()
        self.runner.stop_guard_enabled = True
        self.runner.space_guard = SimpleNamespace(ensure_reconciled=lambda: None, reconciled=lambda: True, released_ids=lambda: [], stopped_ids=lambda: ["job-stop"],
                                                  held_ids=lambda: ["job-held"], unreported_proof=lambda job_id: None, degraded=lambda: [])      # type: ignore[assignment]
        started = self.resume()
        self.assertEqual(["job-stop"], started, "the guard-held job is never resumed")
        for job_id in ("job-stop", "job-held"):
            self.assertFalse(self.snap.path(job_id).exists(), job_id)
            self.assertTrue((self.config.jobs_dir / job_id / "work").is_dir(), "the kept folder stays")
        self.assertEqual(2, len(self.snap.list_tombstones()))

    def test_the_sweep_runs_with_the_guard_off_too(self) -> None:
        self.store("job-stop", "STOPPED_UNDELIVERED")
        self.place("job-stop")
        self.assertFalse(self.runner.stop_guard_enabled)
        self.resume()
        self.assertFalse(self.snap.path("job-stop").exists())

    def test_a_ledger_that_cannot_be_read_judges_nothing_gone(self) -> None:
        self.place("job-1")
        with patch.object(self.runner.ledger, "query", side_effect=RuntimeError("locked")):
            self.assertEqual({"job-1": "held"}, sweep_at_start(self.runner))
        self.assertTrue(self.snap.path("job-1").exists())

    def test_a_run_row_whose_supervisor_is_still_that_process_keeps_the_copy(self) -> None:
        self.store("job-sup", "STOPPING")
        self.place("job-sup")
        mine = process_identity(os.getpid())
        with self.runner.ledger.transaction() as connection:
            connection.execute("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,pid,boot_id,process_start_ticks,"
                               "token_digest,started_at,control_socket_path) VALUES('runner-job-sup','t','a','d',?,1,'c','RUNNING',?,?,?,'x','2026-01-01T00:00:00Z','s')",
                               (RUNTIME_ADAPTER_ID, mine.pid, mine.boot_id, mine.start_ticks))
        self.resume()
        self.assertTrue(self.snap.path("job-sup").exists())


# ================================================================================================ item 0
class RetryStagingTests(Scratch):
    def test_a_retried_dispatch_that_returns_its_earlier_staging_drops_the_staged_folder_copy(self) -> None:
        adapter = PullAdapter(SimpleNamespace(query=lambda *_a, **_k: [{"state": "APPROVED"}]), self.base)
        directory = job_directory(self.base, "d-1")
        (directory / "inputs").mkdir(parents=True, mode=0o700)
        (directory / "inputs.json").write_text(json.dumps({"job_id": "d-1", "inputs": []}), encoding="utf-8")
        staged = folder_snapshot.staging_path(self.base, "d-1")
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(b"framed copy")
        returned = adapter.prepare_inputs("m-1", packet=PACKET, capability={})
        self.assertEqual({"job_id": "d-1", "inputs": []}, returned, "the earlier staging is reused as it was")
        self.assertFalse(staged.exists(), "the staged copy of the folders is gone after the early return")
        self.assertTrue((directory / "inputs.json").is_file())

    def test_a_retry_with_no_staged_copy_is_no_error(self) -> None:
        adapter = PullAdapter(SimpleNamespace(query=lambda *_a, **_k: [{"state": "APPROVED"}]), self.base)
        directory = job_directory(self.base, "d-1")
        (directory / "inputs").mkdir(parents=True, mode=0o700)
        (directory / "inputs.json").write_text("{}", encoding="utf-8")
        self.assertEqual({}, adapter.prepare_inputs("m-1", packet=PACKET, capability={}))


# ================================================================================================ W3: the feature report gate
TMPFS = 0x01021994


def pod_body(config: Any = None) -> dict[str, Any]:
    from forgecommand.worker import pod as pod_module
    return pod_module.pod_report_body(tripwire_ok=True, tripwire_detail="", checked=2, running="sandbox", measured={"user_namespace": True, "uid_map": "0 1 2"},
                                      self_test={name: {"ok": True, "detail": "x"} for name in ("sandbox", "network", "read_only_root")}, config=config)


class GateWorld(Scratch):
    def setUp(self) -> None:
        super().setUp()
        self.worker_root = self.base / "worker"
        self.worker_root.mkdir(mode=0o700)
        self.memory = self.base / "mem"
        self.memory.mkdir()
        os.chmod(self.memory, 0o700)

    def config(self, *, memory: bool = False) -> WorkerConfig:
        return WorkerConfig(root=self.worker_root, controller="127.0.0.1:1", machine_id="machine-1", snapshot_memory_dir=str(self.memory) if memory else None)


class FeatureGateTests(GateWorld):
    def test_the_report_stays_skills_only_when_the_launch_cannot_take_copies(self) -> None:
        from forgecommand.worker import folders_report, selftest
        self.assertIs(True, folders_report.LAUNCH_TAKES_COPIES)
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS), patch.object(folders_report, "LAUNCH_TAKES_COPIES", False):
            config = self.config(memory=True)
            self.assertIsNone(folders_report.folders_report(config))
            self.assertIsNone(folders_report.folders_report(config, pod=True))
            self.assertEqual(["skills"], selftest.facts(None, config)["features"])
            self.assertEqual(["skills"], pod_body(config)["features"])
            self.assertNotIn("snapshot_storage", selftest.facts(None, config))

    def test_with_both_conditions_true_a_disk_worker_reports_folders_and_disk(self) -> None:
        from forgecommand.worker import folders_report
        found = folders_report.folders_report(self.config(), launch_takes_copies=True)
        self.assertEqual(("folders", "disk"), (found.feature, found.storage))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.worker_root / "snapshots").st_mode), "the snapshot root was made 0700")

    def test_a_memory_folder_that_passes_with_room_says_memory(self) -> None:
        from forgecommand.worker import folders_report
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS):
            found = folders_report.folders_report(self.config(memory=True), launch_takes_copies=True)
        self.assertEqual("memory", found.storage)

    def test_a_memory_folder_with_no_room_says_disk_for_a_machine_and_nothing_for_a_pod(self) -> None:
        from forgecommand.worker import folders_report
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS), patch("forgecommand.worker.placement.free_bytes", lambda _path: 10):
            self.assertEqual("disk", folders_report.folders_report(self.config(memory=True), launch_takes_copies=True).storage)
            self.assertIsNone(folders_report.folders_report(self.config(memory=True), pod=True, launch_takes_copies=True))

    def test_a_memory_folder_that_fails_its_start_check_gives_no_folders(self) -> None:
        from forgecommand.worker import folders_report
        self.assertIsNone(folders_report.folders_report(self.config(memory=True), launch_takes_copies=True), "not tmpfs")
        os.chmod(self.memory, 0o755)
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS):
            self.assertIsNone(folders_report.folders_report(self.config(memory=True), launch_takes_copies=True), "wrong mode")

    def test_a_snapshot_root_that_is_a_link_gives_no_folders(self) -> None:
        from forgecommand.worker import folders_report
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.worker_root / "snapshots")
        self.assertIsNone(folders_report.folders_report(self.config(), launch_takes_copies=True))

    def test_a_pod_reports_folders_only_from_a_memory_filesystem(self) -> None:
        from forgecommand.worker import folders_report
        self.assertIsNone(folders_report.folders_report(self.config(), pod=True, launch_takes_copies=True), "no snapshot volume set")
        self.assertIsNone(folders_report.folders_report(self.config(memory=True), pod=True, launch_takes_copies=True), "a volume that is not a memory filesystem")
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS):
            found = folders_report.folders_report(self.config(memory=True), pod=True, launch_takes_copies=True)
        self.assertEqual(("folders", "memory"), (found.feature, found.storage))

    def test_the_pod_makes_its_snapshot_folder_only_on_a_memory_filesystem(self) -> None:
        from forgecommand.worker import folders_report
        volume = self.base / "volume"
        volume.mkdir()
        self.assertIsNone(folders_report.prepare_pod_snapshot_dir(volume), "a disk volume")
        self.assertEqual([], os.listdir(volume), "nothing was made on it")
        self.assertIsNone(folders_report.prepare_pod_snapshot_dir(self.base / "absent"))
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS):
            made = folders_report.prepare_pod_snapshot_dir(volume)
        self.assertEqual(volume / "store", made)
        self.assertEqual(0o700, stat.S_IMODE(os.stat(made).st_mode))

    def test_when_both_conditions_hold_the_reports_carry_the_members(self) -> None:
        from forgecommand.worker import folders_report, selftest
        with patch.object(folders_report, "LAUNCH_TAKES_COPIES", True):
            facts = selftest.facts(None, self.config())
            self.assertEqual(["skills", "folders"], facts["features"])
            self.assertEqual("disk", folders_report.folders_report(self.config()).storage)
            self.assertEqual(["skills"], pod_body(self.config())["features"], "a pod with no memory folder stays skills-only")
            with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS):
                self.assertEqual(["skills", "folders"], pod_body(self.config(memory=True))["features"])
        from forgecommand import worker_protocol
        worker_protocol.validate("facts", facts)


# ================================================================================================ W3: tombstones on the wire
class WireClient(FakeClient):
    """Records each body.  ``lose`` answers are lost after the controller took the body; ``acking`` makes the controller answer with every entry it was sent."""

    def __init__(self) -> None:
        super().__init__()
        self.bodies: list[tuple[str, dict[str, Any]]] = []
        self.lose = 0
        self.acking = True

    def post_json(self, path: str, body: dict[str, Any], *, timeout: float | None = None) -> Any:  # noqa: ARG002
        import copy
        from forgecommand.worker.client import ControllerUnreachable
        kind = path.rsplit("/", 1)[1]
        self.posts.append(kind)
        self.bodies.append((kind, copy.deepcopy(body)))
        if self.lose > 0:
            self.lose -= 1
            raise ControllerUnreachable("the answer was lost")
        answer: dict[str, Any] = {}
        if self.acking and body.get("snapshot_tombstones"):
            answer["snapshot_acked"] = [{"grant_id": item["grant_id"], "manifest_digest": item["manifest_digest"]} for item in body["snapshot_tombstones"]]
        return SimpleNamespace(status=200, error=lambda: ("", ""), json=lambda: dict(answer))

    def sent(self, kind: str) -> list[list[tuple[str, str]]]:
        return [[(item["grant_id"], item["outcome"]) for item in body.get("snapshot_tombstones", [])] for name, body in self.bodies if name == kind]


class WireWorld(JobWorld):
    def setUp(self) -> None:
        super().setUp()
        self.client = WireClient()
        self.runner.client = lambda: self.client      # type: ignore[method-assign]

    def running(self, job_id: str = "job-1") -> JobExecution:
        job = self.job(job_id)
        job.state = "RUNNING"
        self.runner.jobs[job_id] = job
        return job


class TombstoneWireTests(WireWorld):
    def test_a_heartbeat_carries_the_jobs_tombstones_and_an_answer_removes_exactly_the_acked_ones(self) -> None:
        job = self.running()
        self.place("job-1")
        self.assertTrue(self.snap.drop_snapshots("job-1", job.packet["directory_snapshots"]))
        self.client.acking = False
        self.runner.heartbeat_once()
        self.assertEqual([[("grant-a", "removed"), ("grant-b", "never_placed")]], self.client.sent("heartbeat"))
        self.assertEqual(2, len(self.snap.list_tombstones()), "no answer entry: nothing is deleted")
        body = self.client.bodies[0][1]["snapshot_tombstones"][0]
        self.assertEqual({"grant_id", "manifest_digest", "outcome", "storage", "at"}, set(body), "the wire shape has no job id")
        self.assertIsInstance(body["at"], int)
        self.client.acking = True
        self.runner.heartbeat_once()
        self.assertEqual([], self.snap.list_tombstones())
        self.runner.heartbeat_once()
        self.assertEqual([], self.client.sent("heartbeat")[-1], "nothing more is sent once the file is gone")
        self.assertNotIn("snapshot_tombstones", self.client.bodies[-1][1])

    def test_an_answer_that_names_one_entry_removes_only_that_one(self) -> None:
        from forgecommand.worker import snapshots
        job = self.running()
        self.place("job-1")
        self.snap.drop_snapshots("job-1", job.packet["directory_snapshots"])
        taken = SimpleNamespace(status=200, json=lambda: {"snapshot_acked": [{"grant_id": "grant-a", "manifest_digest": "a" * 64}, {"grant_id": "grant-x", "manifest_digest": "c" * 64}, "junk"]})
        snapshots.take_acks(self.runner, "job-1", taken)
        self.assertEqual([("grant-b", "never_placed", "b" * 64)], self.tomb_names(self.snap))

    def test_only_this_jobs_tombstones_go_on_this_jobs_routes_oldest_first_and_at_most_eight(self) -> None:
        from forgecommand.worker import snapshots
        stamps = iter(f"2026-01-01T00:00:{second:02d}Z" for second in range(60))
        with patch.object(snapshots, "_now", lambda: next(stamps)):
            for number in range(10):
                self.snap.drop_snapshots("job-1", [(f"grant-{9 - number}", f"{number:064x}")])
            self.snap.drop_snapshots("job-2", [("grant-other", "d" * 64)])
        self.running()
        self.client.acking = False
        self.runner.heartbeat_once()
        first = self.client.sent("heartbeat")[0]
        self.assertEqual([f"grant-{9 - number}" for number in range(8)], [grant for grant, _outcome in first], "oldest first, eight at most")
        self.assertNotIn("grant-other", [grant for grant, _outcome in first])
        self.client.acking = True
        self.runner.heartbeat_once()
        self.runner.heartbeat_once()
        self.assertEqual(["grant-1", "grant-0"], [grant for grant, _outcome in self.client.sent("heartbeat")[2]])
        self.assertEqual(["grant-other"], [item["grant_id"] for item in self.snap.list_tombstones()], "another job's tombstone is never taken for this job")

    def test_a_tombstone_the_controller_would_refuse_is_never_sent(self) -> None:
        job = self.running()
        self.snap.drop_snapshots("job-1", [("grant-a", ""), ("bad grant id", "a" * 64), ("grant-b", "b" * 64)])
        self.runner.heartbeat_once()
        self.assertEqual([[("grant-b", "never_placed")]], self.client.sent("heartbeat"))
        self.assertIs(job, self.runner.jobs["job-1"])

    def test_a_lost_answer_means_the_same_entries_go_again_after_a_restart_until_acked(self) -> None:
        job = self.running()
        self.place("job-1")
        self.snap.drop_snapshots("job-1", job.packet["directory_snapshots"])
        self.client.lose = 1
        self.runner.heartbeat_once()
        self.assertEqual(2, len(self.snap.list_tombstones()), "the controller took them but the answer was lost")
        self.runner.stopping.set()
        # the worker restarts: a new runner over the same folder, the job resumed
        again = WorkerRunner(self.config)
        self.addCleanup(again.stopping.set)
        client = WireClient()
        client.acking = False
        again.client = lambda: client      # type: ignore[method-assign]
        again.flush_activity = lambda job: None      # type: ignore[method-assign]
        resumed = JobExecution(again, self.grant())
        resumed.state = "RUNNING"
        resumed.note = lambda *args, **kwargs: None      # type: ignore[method-assign]
        again.jobs["job-1"] = resumed
        again.heartbeat_once()
        self.assertEqual([[("grant-a", "removed"), ("grant-b", "never_placed")]], client.sent("heartbeat"), "sent again on the next heartbeat")
        again.heartbeat_once()
        self.assertEqual(2, len(client.sent("heartbeat")[1]), "and again, until acked")
        client.acking = True
        again.heartbeat_once()
        self.assertEqual([], again.snapshot_roots[0].list_tombstones())
        again.heartbeat_once()
        self.assertEqual([[], ], client.sent("heartbeat")[-1:], "nothing more is sent")

    def test_the_stop_notice_carries_the_tombstones_and_a_lost_answer_resends_them(self) -> None:
        job = self.job()
        self.place("job-1")
        self.client.lose = 1
        with patch.object(executor_module.time, "sleep", lambda _seconds: None):
            job.hand_over("failed", "the agent ended without publishing a result")
        stopped = self.client.sent("stopped")
        self.assertEqual(2, len(stopped), "the lost answer made the notice go again")
        self.assertEqual(stopped[0], stopped[1])
        self.assertEqual([("grant-a", "removed"), ("grant-b", "never_placed")], stopped[0])
        self.assertEqual([], self.snap.list_tombstones(), "the answer that came listed them")

    def test_the_finish_notice_carries_the_tombstones_until_acked(self) -> None:
        job = self.job()
        result = job.directory / "result"
        result.mkdir()
        packet = {"attempt_id": "a1", "result_path": str(job.directory / "result.json"), "allowed_write_scope": ["docs/"], "result_template": {},
                  "directory_snapshots": [{"grant_id": g, "manifest_digest": d} for g, d in (GRANT_A, GRANT_B)]}
        (job.directory / "run-packet.json").write_text(json.dumps(packet), encoding="utf-8")
        Path(packet["result_path"]).write_text(json.dumps({"status": "SUCCESS", "changed_files": ["docs/a.txt"]}), encoding="utf-8")
        self.place("job-1")
        job.workcopy = SimpleNamespace(work=job.directory / "work", make_candidate=lambda **_kw: ("c" * 40, "d" * 40), object_format=lambda: "sha1", remove=lambda: None,
                                       make_bundle=lambda *, target, **_kw: (target.write_bytes(b"bundle"), ("e" * 64, 6))[1])      # type: ignore[assignment]
        job.resume, job.state, job.space_refusal = True, "RUNNING", None
        self.client.acking = False
        with patch.object(JobExecution, "_monitor", lambda self: None), patch.object(executor_module, "validate_result_packet", lambda result: None):
            job.guarded()
        self.assertEqual([[("grant-a", "removed"), ("grant-b", "never_placed")]], self.client.sent("finish"))
        self.assertEqual(2, len(self.snap.list_tombstones()), "not acked: kept for the next post")

    def test_the_memory_roots_tombstones_are_sent_after_a_restart_in_the_same_pod(self) -> None:
        config = WorkerConfig(root=self.worker_root / "pod", controller="127.0.0.1:1", machine_id="machine-1", snapshot_memory_dir=str(self.base / "mem"))
        config.root.mkdir(mode=0o700)
        config.jobs_dir.mkdir()
        (self.base / "mem").mkdir()
        os.chmod(self.base / "mem", 0o700)
        with patch("forgecommand.worker.placement.filesystem_type", lambda _path: TMPFS):
            first = WorkerRunner(config)
            self.addCleanup(first.stopping.set)
            memory = first.snapshot_roots[1]
            memory.ensure()
            memory.record_placed("job-1", *GRANT_A, 3)
            memory.drop_snapshots("job-1")
            second = WorkerRunner(config)      # (the container restarted: the memory folder and the work volume are still there)
            self.addCleanup(second.stopping.set)
        client = WireClient()
        client.acking = False
        second.client = lambda: client      # type: ignore[method-assign]
        job = JobExecution(second, self.grant())
        job.state = "RUNNING"
        second.jobs["job-1"] = job
        second.heartbeat_once()
        self.assertEqual([[("grant-a", "removed")]], client.sent("heartbeat"))
        self.assertEqual("memory", client.bodies[0][1]["snapshot_tombstones"][0]["storage"])


# ================================================================================================ W3: the pod's job spec
class PodSpecTests(unittest.TestCase):
    def build(self, **changes: Any) -> dict[str, Any]:
        import copy
        from forgecommand import kube_config, kube_pod_spec
        body = {key: value for key, value in copy.deepcopy(kube_config.EXAMPLE).items() if key != "insecure_network"} | {"image": "registry.example.test/forgecommand-worker@sha256:" + "b" * 64} | changes
        return kube_pod_spec.build_job(kube_config.parse_config(body), "example-cluster", "job-1", token="TOKEN", fingerprint="f" * 64)

    def test_the_job_has_a_memory_snapshot_volume_at_the_default_cap(self) -> None:
        from forgecommand import kube_pod_spec
        pod = self.build()["spec"]["template"]["spec"]
        volume = next(item for item in pod["volumes"] if item["name"] == "snapshots")
        self.assertEqual({"medium": "Memory", "sizeLimit": "64Mi"}, volume["emptyDir"])
        self.assertEqual(64 * 1024 * 1024, folder_snapshot.MAX_TOTAL_BYTES)
        self.assertIn({"name": "snapshots", "mountPath": kube_pod_spec.SNAPSHOT_MOUNT}, pod["containers"][0]["volumeMounts"])

    def test_the_cap_is_added_to_the_memory_request_and_limit(self) -> None:
        from forgecommand import kube_config
        plain = {"requests": {"cpu": "1", "memory": "2Gi"}, "limits": {"cpu": "2", "memory": "4Gi"}}
        resources = self.build()["spec"]["template"]["spec"]["containers"][0]["resources"]
        cap = 64 * 1024 * 1024
        self.assertEqual(kube_config.quantity_value("2Gi") + cap, kube_config.quantity_value(resources["requests"]["memory"]))
        self.assertEqual(kube_config.quantity_value("4Gi") + cap, kube_config.quantity_value(resources["limits"]["memory"]))
        self.assertEqual(("1", "2"), (resources["requests"]["cpu"], resources["limits"]["cpu"]), "nothing else changes")
        self.assertEqual("2112Mi", resources["requests"]["memory"])
        self.assertEqual(plain["limits"]["cpu"], resources["limits"]["cpu"])

    def test_a_request_with_no_memory_gets_none_added(self) -> None:
        resources = self.build(resources={"requests": {"cpu": "1"}, "limits": {"cpu": "2", "memory": "4Gi"}})["spec"]["template"]["spec"]["containers"][0]["resources"]
        self.assertEqual({"cpu": "1"}, resources["requests"])
        self.assertEqual("4160Mi", resources["limits"]["memory"])

    def test_a_spec_without_the_memory_medium_or_the_volume_or_the_mount_is_refused(self) -> None:
        import copy
        from forgecommand import kube_pod_spec
        good = self.build()
        kube_pod_spec.check_job_spec(good)
        pod = good["spec"]["template"]["spec"]
        cases = {}
        for name in ("no medium", "disk medium", "no size", "no volume", "no mount", "volume is a host path"):
            broken = copy.deepcopy(good)
            broken_pod = broken["spec"]["template"]["spec"]
            volume = next(item for item in broken_pod["volumes"] if item["name"] == "snapshots")
            if name == "no medium":
                del volume["emptyDir"]["medium"]
            elif name == "disk medium":
                volume["emptyDir"]["medium"] = ""
            elif name == "no size":
                del volume["emptyDir"]["sizeLimit"]
            elif name == "no volume":
                broken_pod["volumes"].remove(volume)
            elif name == "no mount":
                broken_pod["containers"][0]["volumeMounts"] = [item for item in broken_pod["containers"][0]["volumeMounts"] if item["name"] != "snapshots"]
            else:
                broken_pod["volumes"][broken_pod["volumes"].index(volume)] = {"name": "snapshots", "hostPath": {"path": "/x"}}
            cases[name] = broken
        self.assertEqual(6, len(cases))
        for name, broken in cases.items():
            with self.subTest(name), self.assertRaises(kube_pod_spec.PodSpecError):
                kube_pod_spec.check_job_spec(broken)
        self.assertIn("snapshots", [item["name"] for item in pod["volumes"]])

    def test_the_check_runs_where_the_spec_is_built(self) -> None:
        from forgecommand import kube_pod_spec
        with patch.object(kube_pod_spec, "SNAPSHOT_MEDIUM", ""), self.assertRaises(kube_pod_spec.PodSpecError):
            self.build()


if __name__ == "__main__":
    unittest.main()
