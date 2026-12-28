"""RC-F3d (F-25): the folder for shared-folder copies must sit on the same filesystem as the jobs folder.

The check reads ``st_dev`` through ``runner.snapshot_root_stat``; every test here replaces that one name with a fake, so no second filesystem is needed.  A copy placed on one
filesystem and moved into place on another cannot be renamed atomically, so a worker with such a layout does not start and says what to change.
"""
from __future__ import annotations

import inspect
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.errors import ConfigurationError
from forgecommand.worker import placement, runner
from forgecommand.worker.snapshots import SnapshotRoot

DISK = 0xEF53


class SnapshotRootTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.jobs = self.base / "jobs"
        self.jobs.mkdir()
        self.disk_dir = self.base / "snapshots"
        self.disk_dir.mkdir()
        self.devices = {str(self.jobs): 1, str(self.disk_dir): 1}
        self.types: dict[str, int] = {}
        self.enterContext(patch.object(runner, "snapshot_root_stat", side_effect=lambda path: SimpleNamespace(st_dev=self.devices[str(path)])))
        self.enterContext(patch.object(runner, "filesystem_type", side_effect=lambda path: self.types.get(str(path), DISK)))

    def check(self, *roots: SnapshotRoot) -> None:
        runner.check_snapshot_roots(list(roots), self.jobs)

    def test_a_root_on_another_filesystem_is_refused_with_words_that_say_what_to_fix(self) -> None:
        self.devices[str(self.disk_dir)] = 2
        with self.assertRaises(ConfigurationError) as caught:
            self.check(SnapshotRoot(self.disk_dir))
        words = str(caught.exception)
        self.assertIn("different filesystem from the jobs folder", words)
        self.assertIn("did not start", words)
        self.assertIn("Put both on the same filesystem, or put the copies folder on tmpfs.", words)
        self.assertIn(str(self.disk_dir), words)

    def test_a_root_on_the_same_filesystem_is_accepted(self) -> None:
        self.check(SnapshotRoot(self.disk_dir))

    def test_a_root_that_does_not_exist_yet_is_judged_by_its_nearest_existing_folder(self) -> None:
        later = self.base / "worker" / "snapshots"
        self.devices[str(self.base)] = 1
        self.check(SnapshotRoot(later))
        self.devices[str(self.base)] = 3
        with self.assertRaises(ConfigurationError):
            self.check(SnapshotRoot(later))

    def test_a_memory_root_is_accepted_on_any_device(self) -> None:
        memory_dir = self.base / "memory" / "snapshots"
        memory_dir.mkdir(parents=True)
        self.devices[str(memory_dir)] = 9      # (tmpfs has its own device; an entry the check must not even need)
        self.check(SnapshotRoot(memory_dir, tombstones=self.base / "tomb", storage="memory"))

    def test_a_disk_path_on_tmpfs_is_accepted_on_another_device(self) -> None:
        self.devices[str(self.disk_dir)] = 2
        self.types[str(self.disk_dir)] = placement.TMPFS_MAGIC
        self.check(SnapshotRoot(self.disk_dir))

    def test_the_first_bad_root_among_good_ones_stops_the_worker(self) -> None:
        other = self.base / "other"
        other.mkdir()
        self.devices[str(other)] = 2
        with self.assertRaises(ConfigurationError):
            self.check(SnapshotRoot(self.disk_dir), SnapshotRoot(other))

    def test_the_worker_runner_makes_the_check_at_start(self) -> None:
        source = inspect.getsource(runner.WorkerRunner.__init__)
        self.assertIn("check_snapshot_roots(self.snapshot_roots, config.jobs_dir)", source)


if __name__ == "__main__":
    unittest.main()
