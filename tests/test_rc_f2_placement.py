"""RC-F2 W2: the worker places each shared-folder copy it was sent, checks it and makes it read-only, in memory when it can.

Every test uses a scratch folder; no test starts an agent, opens a port or touches a live install.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import directory_grants, folder_manifest, worker_protocol
from forgecommand.errors import ConfigurationError
from forgecommand.worker import placement
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import INPUT_CAPS, JobExecution, JobFailed, validate_grant
from forgecommand.worker.snapshots import SnapshotRoot

GRANTS = ("dg-0123456789abcdef", "dg-fedcba9876543210")
FILES = {"docs/a.txt": b"alpha\n", "readme.txt": b"read me\n"}
JOB = "job-1"


def build(files: dict[str, bytes] | None = None, dirs: tuple[str, ...] = ("docs",)) -> tuple[bytes, list[bytes]]:
    files = FILES if files is None else files
    entries = [folder_manifest.dir_entry(name) for name in dirs] + [folder_manifest.file_entry(name, data) for name, data in files.items()]
    raw = folder_manifest.encode_manifest(entries)
    ordered = [files[entry.path] for entry in folder_manifest.decode_manifest(raw).entries if entry.kind == folder_manifest.KIND_FILE]
    return raw, ordered


def frame(raw: bytes, contents: list[bytes]) -> bytes:
    return len(raw).to_bytes(folder_manifest.LENGTH_BYTES, "big") + raw + b"".join(contents)


def snapshot(raw: bytes, contents: list[bytes], number: int = 1, **changes: object) -> dict:
    body = {"grant_id": GRANTS[number - 1], "name": "reference", "mount": f"/grants/{number}", "manifest_digest": hashlib.sha256(raw).hexdigest(), "files": len(contents),
            "bytes": sum(len(item) for item in contents), "omitted": {}, "partial_ok": False, "require_memory": False}
    body.update(changes)
    return body


def force_remove(path: Path) -> None:
    for top, folders, _files in os.walk(path):
        for name in folders:
            child = os.path.join(top, name)
            if not os.path.islink(child):
                os.chmod(child, 0o700)
    if path.exists():
        os.chmod(path, 0o700)
        shutil.rmtree(path)


class World(unittest.TestCase):
    """A disk root and a memory root in a scratch folder.  The memory folder is a plain folder that the faked ``filesystem_type`` calls tmpfs."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.addCleanup(force_remove, self.base)
        self.memory_dir = self.base / "memory"
        self.memory_dir.mkdir(mode=0o700)
        self.disk = SnapshotRoot(self.base / "root" / "snapshots")
        self.memory = SnapshotRoot(self.memory_dir / "snapshots", tombstones=self.base / "root" / "snapshot-tombstones-memory", storage="memory")
        self.free = 1 << 30
        kinds = patch.object(placement, "filesystem_type", side_effect=self.fake_type)
        room = patch.object(placement, "free_bytes", side_effect=lambda _path: self.free)
        kinds.start()
        room.start()
        self.addCleanup(kinds.stop)
        self.addCleanup(room.stop)
        self.source = self.base / "folders"

    def fake_type(self, path: str) -> int:
        if str(path).startswith(str(self.memory_dir)) and os.path.isdir(self.memory_dir):
            return placement.TMPFS_MAGIC
        return 0xEF53

    def send(self, data: bytes) -> Path:
        self.source.write_bytes(data)
        return self.source

    def place(self, snapshots: list[dict], data: bytes, roots: list[SnapshotRoot] | None = None) -> tuple[directory_grants.GrantMount, ...]:
        return placement.place_snapshots(self.send(data), snapshots, job_id=JOB, roots=self.disk_and_memory() if roots is None else roots)

    def disk_and_memory(self) -> list[SnapshotRoot]:
        return [self.disk, self.memory]

    def refused(self, snapshots: list[dict], data: bytes, roots: list[SnapshotRoot] | None = None) -> str:
        with self.assertRaises(placement.PlacementError) as caught:
            self.place(snapshots, data, roots)
        return caught.exception.code


class PlacedTests(World):
    def test_a_good_copy_is_placed_read_only_with_the_mount_the_local_path_builds(self) -> None:
        raw, contents = build()
        mounts = self.place([snapshot(raw, contents)], frame(raw, contents), roots=[self.disk])
        self.assertEqual(1, len(mounts))
        mount = mounts[0]
        tree = self.disk.tree(JOB, 1)
        self.assertEqual((GRANTS[0], str(tree), "/grants/1"), (mount.grant_id, mount.path, mount.mount))
        info = os.lstat(tree)
        self.assertEqual((info.st_dev, info.st_ino), (mount.dev, mount.ino))
        self.assertEqual(FILES["docs/a.txt"], (tree / "docs" / "a.txt").read_bytes())
        self.assertEqual(FILES["readme.txt"], (tree / "readme.txt").read_bytes())
        for name in ("docs/a.txt", "readme.txt"):
            self.assertEqual(0o400, stat.S_IMODE((tree / name).lstat().st_mode), name)
        for folder in (tree, tree / "docs"):
            self.assertEqual(0o500, stat.S_IMODE(folder.lstat().st_mode), folder.name)
        record = self.disk.read_record(JOB)
        self.assertEqual([(GRANTS[0], snapshot(raw, contents)["manifest_digest"], "disk")], [(item["grant_id"], item["manifest_digest"], item["storage"]) for item in record])

    def test_the_opened_grants_code_takes_the_mount_unchanged(self) -> None:
        raw, contents = build()
        mounts = self.place([snapshot(raw, contents)], frame(raw, contents), roots=[self.disk])
        opened = directory_grants.OpenedGrants.open(mounts, mountinfo=lambda: "")
        try:
            self.assertEqual(1, len(opened.descriptors))
        finally:
            opened.close()

    def test_two_grants_are_placed_in_their_own_trees(self) -> None:
        raw, contents = build()
        other_raw, other_contents = build({"b.txt": b"beta"}, dirs=())
        mounts = self.place([snapshot(raw, contents), snapshot(other_raw, other_contents, 2)], frame(raw, contents) + frame(other_raw, other_contents), roots=[self.disk])
        self.assertEqual(["/grants/1", "/grants/2"], [item.mount for item in mounts])
        self.assertEqual(b"beta", (self.disk.tree(JOB, 2) / "b.txt").read_bytes())

    def test_memory_is_used_when_it_is_there_and_has_room(self) -> None:
        raw, contents = build()
        mounts = self.place([snapshot(raw, contents, require_memory=True)], frame(raw, contents))
        self.assertEqual(str(self.memory.tree(JOB, 1)), mounts[0].path)
        self.assertEqual("memory", self.memory.read_record(JOB)[0]["storage"])
        self.assertFalse(self.disk.path(JOB).exists(), "nothing went to disk")


class StorageTests(World):
    def test_a_full_memory_folder_and_a_grant_that_requires_memory_fails_with_nothing_on_disk(self) -> None:
        self.free = 10
        raw, contents = build()
        self.assertEqual(placement.STORAGE_NOT_MEMORY, self.refused([snapshot(raw, contents, require_memory=True)], frame(raw, contents)))
        self.assertFalse(self.disk.path(JOB).exists(), "the disk shows no snapshot folder")
        self.assertFalse(self.memory.path(JOB).exists())

    def test_a_full_memory_folder_places_a_grant_that_does_not_require_memory_on_disk(self) -> None:
        self.free = 10
        raw, contents = build()
        mounts = self.place([snapshot(raw, contents)], frame(raw, contents))
        self.assertEqual(str(self.disk.tree(JOB, 1)), mounts[0].path)
        self.assertEqual("disk", self.disk.read_record(JOB)[0]["storage"])

    def test_a_memory_folder_gone_by_placement(self) -> None:
        self.memory_dir.rmdir()
        raw, contents = build()
        self.assertEqual(placement.STORAGE_NOT_MEMORY, self.refused([snapshot(raw, contents, require_memory=True)], frame(raw, contents)))
        self.assertFalse(self.disk.path(JOB).exists())
        self.assertFalse(self.memory_dir.exists(), "the memory folder is not made again on disk")
        mounts = self.place([snapshot(raw, contents)], frame(raw, contents))
        self.assertEqual(str(self.disk.tree(JOB, 1)), mounts[0].path)
        self.assertFalse(self.memory_dir.exists())

    def test_a_worker_with_no_memory_folder_and_a_grant_that_requires_memory(self) -> None:
        raw, contents = build()
        self.assertEqual(placement.STORAGE_NOT_MEMORY, self.refused([snapshot(raw, contents, require_memory=True)], frame(raw, contents), roots=[self.disk]))
        self.assertFalse(self.disk.path(JOB).exists())


class RefusedTests(World):
    def assert_nothing_usable(self) -> None:
        tree = self.disk.tree(JOB, 1)
        if tree.exists():
            self.assertEqual([GRANTS[0]], [item["grant_id"] for item in self.disk.read_record(JOB)], "a started tree always has a record entry, so the drop removes it")

    def test_one_changed_byte(self) -> None:
        raw, contents = build()
        changed = [contents[0][:-1] + b"X", contents[1]]
        self.assertEqual(folder_manifest.FILE_HASH, self.refused([snapshot(raw, contents)], frame(raw, changed), roots=[self.disk]))
        self.assert_nothing_usable()

    def test_an_extra_file_is_a_trailing_byte(self) -> None:
        raw, contents = build()
        self.assertEqual(folder_manifest.TRAILING, self.refused([snapshot(raw, contents)], frame(raw, contents) + b"extra file", roots=[self.disk]))

    def test_a_missing_file_is_a_short_input(self) -> None:
        raw, contents = build()
        self.assertEqual(folder_manifest.TRUNCATED, self.refused([snapshot(raw, contents)], frame(raw, contents[:1]), roots=[self.disk]))
        self.assert_nothing_usable()

    def test_a_bad_name(self) -> None:
        raw, contents = build()
        bad = raw.replace(b'"readme.txt"', b'"read\\u0007e.txt"')
        self.assertEqual(folder_manifest.NAME_CONTROL, self.refused([snapshot(bad, contents)], frame(bad, contents), roots=[self.disk]))
        self.assertFalse(self.disk.path(JOB).exists(), "a manifest that fails writes nothing")

    def test_a_digest_other_than_the_packet_s(self) -> None:
        raw, contents = build()
        self.assertEqual(folder_manifest.DIGEST_MISMATCH, self.refused([snapshot(raw, contents, manifest_digest="0" * 64)], frame(raw, contents), roots=[self.disk]))

    def test_more_bytes_than_the_packet_lists(self) -> None:
        raw, contents = build()
        self.assertEqual(folder_manifest.OVER_LIMIT, self.refused([snapshot(raw, contents, bytes=3)], frame(raw, contents), roots=[self.disk]))

    def test_a_file_count_other_than_the_packet_s(self) -> None:
        raw, contents = build()
        self.assertEqual(folder_manifest.FILE_COUNT, self.refused([snapshot(raw, contents, files=5)], frame(raw, contents), roots=[self.disk]))

    def test_a_manifest_length_over_the_limit(self) -> None:
        raw, contents = build()
        data = (folder_manifest.MAX_MANIFEST_BYTES + 1).to_bytes(folder_manifest.LENGTH_BYTES, "big") + raw
        self.assertEqual(folder_manifest.MANIFEST_SIZE, self.refused([snapshot(raw, contents)], data, roots=[self.disk]))

    def test_a_mount_out_of_order_or_a_bad_grant_id(self) -> None:
        raw, contents = build()
        self.assertEqual(placement.BAD_SNAPSHOT, self.refused([snapshot(raw, contents, mount="/grants/2")], frame(raw, contents), roots=[self.disk]))
        self.assertEqual(placement.BAD_SNAPSHOT, self.refused([snapshot(raw, contents, grant_id="../x")], frame(raw, contents), roots=[self.disk]))

    def test_a_link_and_a_hard_link_in_the_target_tree_are_not_followed(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "kept.txt").write_bytes(b"kept")
        real = placement.make_fresh_tree

        def planted(path: Path) -> int:
            descriptor = real(path)
            os.symlink(str(outside / "kept.txt"), path / "readme.txt")
            os.link(outside / "kept.txt", path / "docs-link")
            return descriptor
        raw, contents = build()
        with patch.object(placement, "make_fresh_tree", side_effect=planted):
            self.assertEqual(placement.EXISTS, self.refused([snapshot(raw, contents)], frame(raw, contents), roots=[self.disk]))
        self.assertEqual(b"kept", (outside / "kept.txt").read_bytes(), "the link was not followed")
        self.assertNotEqual(0o400, stat.S_IMODE((outside / "kept.txt").stat().st_mode), "the file behind the link was not made read-only")
        raw, contents = build({"docs-link": b"new"}, dirs=())
        with patch.object(placement, "make_fresh_tree", side_effect=planted):
            self.assertEqual(placement.EXISTS, self.refused([snapshot(raw, contents)], frame(raw, contents), roots=[SnapshotRoot(self.base / "second")]))
        self.assertEqual(b"kept", (outside / "kept.txt").read_bytes(), "the hard link was not written through")

    def test_an_existing_tree_is_refused(self) -> None:
        self.disk.tree(JOB, 1).mkdir(parents=True)
        raw, contents = build()
        self.assertEqual(placement.EXISTS, self.refused([snapshot(raw, contents)], frame(raw, contents), roots=[self.disk]))

    def test_a_faked_eexist_as_on_a_filesystem_that_ignores_letter_case(self) -> None:
        real = os.open

        def faked(path: object, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
            if dir_fd is not None and flags & os.O_CREAT:
                raise FileExistsError(17, "exists")
            return real(path, flags, mode, dir_fd=dir_fd)
        raw, contents = build()
        with patch.object(placement.os, "open", side_effect=faked):
            self.assertEqual(placement.EXISTS, self.refused([snapshot(raw, contents)], frame(raw, contents), roots=[self.disk]))


class StartTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name) / "memory"
        self.folder.mkdir(mode=0o700)
        os.chmod(self.folder, 0o700)

    def check(self, kind: int = 0x01021994, uid: int | None = None) -> Path:
        with patch.object(placement, "filesystem_type", return_value=kind):
            return placement.check_memory_dir(str(self.folder), uid=uid)

    def test_an_owned_0700_tmpfs_folder_is_accepted(self) -> None:
        self.assertEqual(self.folder, self.check())

    def test_a_folder_that_is_not_tmpfs_is_refused(self) -> None:
        with self.assertRaises(ConfigurationError) as caught:
            self.check(kind=0xEF53)
        self.assertIn("tmpfs", str(caught.exception))

    def test_a_folder_of_another_user_is_refused(self) -> None:
        with self.assertRaises(ConfigurationError) as caught:
            self.check(uid=os.geteuid() + 1)
        self.assertIn("owned", str(caught.exception))

    def test_a_folder_others_can_open_is_refused(self) -> None:
        os.chmod(self.folder, 0o750)
        with self.assertRaises(ConfigurationError) as caught:
            self.check()
        self.assertIn("0700", str(caught.exception))

    def test_a_link_or_a_missing_folder_is_refused(self) -> None:
        link = Path(self.temp.name) / "link"
        link.symlink_to(self.folder)
        for path in (link, Path(self.temp.name) / "missing", Path("relative")):
            with self.assertRaises(ConfigurationError), patch.object(placement, "filesystem_type", return_value=placement.TMPFS_MAGIC):
                placement.check_memory_dir(str(path))

    def test_the_memory_root_has_its_own_tombstone_folder(self) -> None:
        config = WorkerConfig(root=Path(self.temp.name) / "root", snapshot_memory_dir=str(self.folder))
        with patch.object(placement, "filesystem_type", return_value=placement.TMPFS_MAGIC):
            root = placement.memory_root(config)
        self.assertEqual(("memory", self.folder / "snapshots"), (root.storage, root.directory))
        self.assertNotEqual(SnapshotRoot(config.root / "snapshots").tombstones, root.tombstones)
        self.assertIsNone(placement.memory_root(WorkerConfig(root=Path(self.temp.name) / "root")))

    def test_the_setting_is_read_from_worker_json(self) -> None:
        from forgecommand.worker.config import config_from_body
        base = Path(self.temp.name)
        config = config_from_body(base, base / "worker.json", {"schema_version": WorkerConfig(root=base).public()["schema_version"], "snapshot_memory_dir": str(self.folder)})
        self.assertEqual(str(self.folder), config.snapshot_memory_dir)
        self.assertEqual(str(self.folder), config.public()["snapshot_memory_dir"])
        with self.assertRaises(ConfigurationError):
            config_from_body(base, base / "worker.json", {"schema_version": WorkerConfig(root=base).public()["schema_version"], "snapshot_memory_dir": "relative"})


class AllowanceTests(unittest.TestCase):
    def test_the_worker_s_own_snapshot_tree_under_a_system_folder_is_allowed(self) -> None:
        config = WorkerConfig(root=Path("/var/lib/worker-example"))
        placement.refuse_outside_snapshots("/var/lib/worker-example/snapshots/job-1/g1", config)

    def test_a_packet_named_system_path_is_still_refused(self) -> None:
        config = WorkerConfig(root=Path("/var/lib/worker-example"))
        for path in ("/var/lib/other", "/var/lib/worker-example/jobs/job-1", "/var/lib/worker-example/snapshots", "/etc/passwd"):
            with self.assertRaises(directory_grants.DirectoryGrantError, msg=path):
                placement.refuse_outside_snapshots(path, config)

    def test_the_allowance_covers_only_paths_below_its_root(self) -> None:
        with self.assertRaises(directory_grants.DirectoryGrantError):
            directory_grants.refuse_system_path("/var/lib/worker-example/snapshots/job-1/g1")
        placement.refuse_unless_inside("/var/lib/worker-example/snapshots/job-1/g1", "/var/lib/worker-example/snapshots")
        for path, root in (("/var/lib/elsewhere", "/var/lib/worker-example/snapshots"), ("/var/lib/worker-example/snapshots", "/var/lib/worker-example/snapshots"),
                           ("/var/lib/x", "/")):
            with self.assertRaises(directory_grants.DirectoryGrantError, msg=path):
                placement.refuse_unless_inside(path, root)


class JobTests(World):
    def job(self, snapshots: list[dict] | None, data: bytes | None) -> JobExecution:
        job = object.__new__(JobExecution)
        job.job_id = JOB
        job.directory = self.base / "job"
        (job.directory / "inputs").mkdir(parents=True, exist_ok=True)
        if data is not None:
            (job.directory / "inputs" / "folders").write_bytes(data)
        job.packet = {} if snapshots is None else {"directory_snapshots": snapshots}
        job.runner = SimpleNamespace(snapshot_roots=[self.disk])
        job.config = SimpleNamespace(root=self.base / "root")
        return job

    def test_the_input_cap_and_the_grant_take_the_folders_input(self) -> None:
        self.assertEqual(worker_protocol.MAX_FOLDER_BYTES, INPUT_CAPS["folders"])
        inputs = [{"name": name, "sha256": "a" * 64, "bytes": 1} for name in ("packet", "bundle", "folders")]
        validate_grant({"job_id": "j", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": "a" * 64, "base_sha": "a" * 40,
                        "inputs": inputs, "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "e"})

    def test_a_folders_input_the_step_does_not_list_fails_the_job(self) -> None:
        raw, contents = build()
        with self.assertRaises(JobFailed):
            self.job(None, frame(raw, contents)).place_folders()

    def test_listed_folders_without_the_input_fail_the_job(self) -> None:
        raw, contents = build()
        with self.assertRaises(JobFailed):
            self.job([snapshot(raw, contents)], None).place_folders()

    def test_a_job_without_folders_places_nothing(self) -> None:
        self.assertEqual((), self.job(None, None).place_folders())

    def test_placed_folders_give_the_mounts(self) -> None:
        raw, contents = build()
        job = self.job([snapshot(raw, contents)], frame(raw, contents))
        mounts = job.place_folders()
        self.assertEqual(mounts, job.snapshot_mounts)
        self.assertEqual("/grants/1", mounts[0].mount)

    def test_a_placement_refusal_is_a_job_failure_with_its_reason_code(self) -> None:
        raw, contents = build()
        with self.assertRaises(JobFailed) as caught:
            self.job([snapshot(raw, contents, require_memory=True)], frame(raw, contents)).place_folders()
        self.assertTrue(str(caught.exception).startswith("storage_not_memory:"), str(caught.exception))


if __name__ == "__main__":
    unittest.main()
