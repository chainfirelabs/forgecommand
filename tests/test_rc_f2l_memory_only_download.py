"""RC-F2l: the folders input of a memory-only step never reaches the jobs folder.

A step whose packet lists a shared folder with ``require_memory`` gets its ``folders`` input written into this job's folder under the memory root, and the copy
is placed from there.  A plain step still downloads the input to ``inputs/folders``.  The tests drive ``JobExecution.download_inputs`` and ``place_folders``
on a real runner.  The memory folder is a plain scratch folder that a faked ``filesystem_type`` reports as tmpfs.  No test opens a port or mounts anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

from forgecommand import folder_manifest
from forgecommand.worker import placement
from forgecommand.worker.client import ControllerUnreachable
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobAborted, JobExecution, JobFailed
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.snapshots import sweep_at_start

GRANT_ID = "dg-0123456789abcdef"
SECRET = b"rc-f2l memory-only content, never on the jobs disk\n"
FILES = {"docs/a.txt": SECRET, "readme.txt": b"second file of the memory-only folder\n"}
JOB = "job-1"


def build() -> tuple[bytes, list[bytes]]:
    entries = [folder_manifest.dir_entry("docs")] + [folder_manifest.file_entry(name, data) for name, data in FILES.items()]
    raw = folder_manifest.encode_manifest(entries)
    ordered = [FILES[entry.path] for entry in folder_manifest.decode_manifest(raw).entries if entry.kind == folder_manifest.KIND_FILE]
    return raw, ordered


def force_remove(path: Path) -> None:
    for top, folders, _files in os.walk(path):
        for name in folders:
            child = os.path.join(top, name)
            if not os.path.islink(child):
                os.chmod(child, 0o700)
    if path.exists():
        os.chmod(path, 0o700)
        shutil.rmtree(path)


class StreamClient:
    """Stands in for ``WorkerClient.download``: the body arrives in two halves into a new file, ``probe`` runs between them, and a cut or a wrong digest
    leaves no partial file (as the real client does)."""

    def __init__(self, bodies: dict[str, bytes], probe: Callable[[str, Path], None], *, cut: str | None = None, corrupt: str | None = None) -> None:
        self.bodies, self.probe, self.cut, self.corrupt = bodies, probe, cut, corrupt
        self.targets: dict[str, Path] = {}

    def download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, pair: object = None, cancel: Any = None) -> None:  # noqa: ARG002
        name = path.rsplit("/", 1)[1]
        self.targets[name] = target
        body = self.bodies[name]
        if name == self.corrupt:
            body = body[:-1] + bytes([body[-1] ^ 1])
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            half = len(body) // 2
            os.write(descriptor, body[:half])
            self.probe(name, target)
            if name == self.cut:
                raise ControllerUnreachable("An input could not be fetched (cut).")
            os.write(descriptor, body[half:])
            if hashlib.sha256(body).hexdigest() != expected_sha256:
                raise ControllerUnreachable("An input does not match the digest the controller granted.")
        except ControllerUnreachable:
            target.unlink(missing_ok=True)
            raise
        finally:
            os.close(descriptor)


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="rc-f2l-"))
        self.addCleanup(force_remove, self.base)
        self.memory_dir = self.base / "memory"
        self.memory_dir.mkdir(mode=0o700)
        kinds = patch.object(placement, "filesystem_type", side_effect=self.fake_type)
        room = patch.object(placement, "free_bytes", side_effect=lambda _path: 1 << 30)
        kinds.start()
        room.start()
        self.addCleanup(kinds.stop)
        self.addCleanup(room.stop)
        self.worker_root = self.base / "worker"
        self.worker_root.mkdir(mode=0o700)
        self.runner = self.make_runner(memory=True)
        self.raw, self.contents = build()
        self.folders = len(self.raw).to_bytes(folder_manifest.LENGTH_BYTES, "big") + self.raw + b"".join(self.contents)
        self.seen_on_jobs_disk: list[str] = []

    def make_runner(self, *, memory: bool) -> WorkerRunner:
        config = WorkerConfig(root=self.worker_root, controller="127.0.0.1:1", machine_id="machine-1", snapshot_memory_dir=str(self.memory_dir) if memory else None)
        config.jobs_dir.mkdir(exist_ok=True)
        runner = WorkerRunner(config)
        self.addCleanup(runner.stopping.set)
        return runner

    def fake_type(self, path: str) -> int:
        if str(path).startswith(str(self.memory_dir)) and os.path.isdir(self.memory_dir):
            return placement.TMPFS_MAGIC
        return 0xEF53

    @property
    def memory_root(self) -> Any:
        return next(root for root in self.runner.snapshot_roots if root.storage == placement.MEMORY)

    def packet(self, *, require_memory: bool) -> bytes:
        listed = [{"grant_id": GRANT_ID, "name": "reference", "mount": "/grants/1", "manifest_digest": hashlib.sha256(self.raw).hexdigest(), "files": len(self.contents),
                   "bytes": sum(len(item) for item in self.contents), "omitted": {}, "partial_ok": False, "require_memory": require_memory}]
        return json.dumps({"dispatch_id": "dispatch-1", "repository_id": "r-1", "base_sha": "1" * 40, "attempt_id": "a1", "directory_snapshots": listed}, sort_keys=True).encode()

    def job(self, packet: bytes) -> JobExecution:
        digest = hashlib.sha256(packet).hexdigest()
        grant = {"job_id": JOB, "kind": "STEP", "dispatch_id": "dispatch-1", "runner_id": f"runner-{JOB}", "attempt_id": None, "lease_id": None, "packet_sha256": digest,
                 "base_sha": "1" * 40, "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "endpoint-1",
                 "inputs": [{"name": "packet", "sha256": digest, "bytes": len(packet)},
                            {"name": "folders", "sha256": hashlib.sha256(self.folders).hexdigest(), "bytes": len(self.folders)}]}
        job = JobExecution(self.runner, grant)
        (job.directory / "inputs").mkdir(parents=True, mode=0o700)
        job.note = lambda *args, **kwargs: None      # type: ignore[method-assign]
        return job

    def scan_jobs_disk(self, _name: str = "", _target: Path | None = None) -> None:
        """Every file under the jobs folder: none may be named ``folders`` or hold a byte run of the folder's content."""
        for top, _folders, files in os.walk(self.runner.config.jobs_dir):
            for name in files:
                data = Path(top, name).read_bytes()
                if name == "folders" or SECRET[:24] in data or self.raw[:24] in data:
                    self.seen_on_jobs_disk.append(os.path.relpath(os.path.join(top, name), self.runner.config.jobs_dir))

    def download(self, packet: bytes, **faults: str) -> tuple[JobExecution, StreamClient]:
        job = self.job(packet)
        client = StreamClient({"packet": packet, "folders": self.folders}, self.scan_jobs_disk, **faults)
        job.download_inputs(client)
        return job, client

    def memory_files(self) -> list[str]:
        return sorted(os.path.relpath(os.path.join(top, name), self.memory_dir) for top, _folders, files in os.walk(self.memory_dir) for name in files)


class MemoryOnlyTests(World):
    def test_a_memory_only_folders_input_never_touches_the_jobs_folder_and_is_placed_from_memory(self) -> None:
        job, client = self.download(self.packet(require_memory=True))
        self.assertEqual([], self.seen_on_jobs_disk, "no byte of the folders input is on the jobs disk during the download")
        self.scan_jobs_disk()
        self.assertEqual([], self.seen_on_jobs_disk, "nor after it")
        self.assertTrue(str(client.targets["folders"]).startswith(str(self.memory_dir) + os.sep), "the input was received under the memory root")
        job.packet = job._local_packet()
        mounts = job.place_folders()
        self.assertEqual(str(self.memory_root.tree(JOB, 1)), mounts[0].path)
        self.assertEqual(SECRET, (Path(mounts[0].path) / "docs" / "a.txt").read_bytes())
        self.assertFalse(client.targets["folders"].exists(), "the received input is gone once the copy is placed")
        self.scan_jobs_disk()
        self.assertEqual([], self.seen_on_jobs_disk)

    def test_a_memory_only_step_on_a_worker_without_a_memory_root_fails_before_the_folders_input_is_fetched(self) -> None:
        self.runner = self.make_runner(memory=False)
        with self.assertRaises(JobFailed) as caught:
            self.download(self.packet(require_memory=True))
        self.assertTrue(str(caught.exception).startswith("storage_not_memory:"), str(caught.exception))
        self.scan_jobs_disk()
        self.assertEqual([], self.seen_on_jobs_disk)

    def test_a_memory_root_that_is_no_longer_tmpfs_fails_before_the_folders_input_is_fetched(self) -> None:
        self.memory_root      # (the runner took the root while it was tmpfs)
        with patch.object(placement, "filesystem_type", return_value=0xEF53):
            with self.assertRaises(JobFailed) as caught:
                self.download(self.packet(require_memory=True))
        self.assertTrue(str(caught.exception).startswith("storage_not_memory:"), str(caught.exception))
        self.scan_jobs_disk()
        self.assertEqual(([], []), (self.seen_on_jobs_disk, self.memory_files()))

    def test_a_cut_memory_only_download_leaves_nothing_behind(self) -> None:
        with self.assertRaises(JobAborted):
            self.download(self.packet(require_memory=True), cut="folders")
        self.scan_jobs_disk()
        self.assertEqual([], self.seen_on_jobs_disk)
        self.assertEqual([], self.memory_files())
        self.assertFalse(self.memory_root.path(JOB).exists(), "the job's memory folder is not left behind")

    def test_a_corrupt_memory_only_download_leaves_nothing_behind(self) -> None:
        with self.assertRaises(JobAborted):
            self.download(self.packet(require_memory=True), corrupt="folders")
        self.scan_jobs_disk()
        self.assertEqual(([], []), (self.seen_on_jobs_disk, self.memory_files()))

    def test_the_memory_only_download_goes_at_release(self) -> None:
        job, client = self.download(self.packet(require_memory=True))
        self.assertTrue(client.targets["folders"].is_file())
        job._release()
        self.assertEqual([], self.memory_files())

    def test_the_memory_only_download_goes_at_restart(self) -> None:
        _job, client = self.download(self.packet(require_memory=True))
        self.assertTrue(client.targets["folders"].is_file())
        sweep_at_start(self.make_runner(memory=True))
        self.assertEqual([], self.memory_files())


class PlainStepTests(World):
    def test_a_plain_step_still_downloads_its_folders_input_to_inputs(self) -> None:
        job, client = self.download(self.packet(require_memory=False))
        self.assertEqual(job.directory / "inputs" / "folders", client.targets["folders"])
        self.assertEqual(self.folders, (job.directory / "inputs" / "folders").read_bytes())
        job.packet = job._local_packet()
        mounts = job.place_folders()
        self.assertEqual(SECRET, (Path(mounts[0].path) / "docs" / "a.txt").read_bytes())


if __name__ == "__main__":
    unittest.main()
