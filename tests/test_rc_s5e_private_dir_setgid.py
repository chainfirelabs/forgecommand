"""RC-S5e: a private folder made under a parent with the setgid bit (as on a group-owned volume) still ends up exactly 0700.

On such a volume a new child folder takes the parent's setgid bit, so ``mkdir(mode=0o700)`` gives 2700.  The code that makes a
private folder must set the mode itself after making it; the exact-mode check stays as it is, and an existing 2700 folder is
still refused, never adopted.
"""
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from forgecommand import runner_cleanup, runner_dirs
from forgecommand.errors import ConductorError
from forgecommand.runtime.omp_natives import CACHE_DIRECTORY, OmpNativesCache
from forgecommand.runner_dirs import NATIVES_SCRATCH_DIRECTORY, RunnerDirectoryError


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


class SetgidParentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.parent = self.base / "volume"
        self.parent.mkdir()
        os.chmod(self.parent, 0o2770)
        # The test only means something when the parent really carries the bit and a new child really inherits it.
        self.assertTrue(_mode(self.parent) & stat.S_ISGID, "the test folder did not keep the setgid bit")
        probe = self.parent / "probe"
        os.mkdir(probe, 0o700)
        inherited = _mode(probe) & stat.S_ISGID
        os.rmdir(probe)
        if not inherited:
            self.skipTest("this filesystem does not pass the setgid bit to new folders")

    def test_natives_cache_and_scratch_roots_are_exactly_0700(self) -> None:
        tools = self.base / "tools"
        tools.mkdir()
        program = tools / "agent-program"
        program.write_bytes(b"neutral test program\n")
        cache = OmpNativesCache(runtime_dir=self.parent, omp_executable=program, runner=lambda _command, _timeout: None)
        mount = cache.mount_for("runner-one", "1.0.0")  # nothing is extracted, so the runner gets a private on-disk copy
        self.assertFalse(mount.read_only)
        cache_root = self.parent / CACHE_DIRECTORY
        scratch_root = self.parent / NATIVES_SCRATCH_DIRECTORY
        self.assertEqual(_mode(cache_root), 0o700)
        self.assertEqual(_mode(scratch_root), 0o700)
        self.assertEqual(mount.source, scratch_root / "runner-one")

    def test_ensure_private_directory_makes_it_exactly_0700(self) -> None:
        target = self.parent / "private"
        runner_dirs.ensure_private_directory(target)
        self.assertEqual(_mode(target), 0o700)

    def test_evidence_root_is_exactly_0700(self) -> None:
        runner_dir = self.base / "runner-two"
        runner_dir.mkdir(mode=0o700)
        (runner_dir / "supervisor.log").write_text("neutral log line\n", encoding="utf-8")
        evidence_root = self.parent / "evidence"
        self.assertTrue(runner_cleanup.preserve_evidence(runner_dir, evidence_root, "test"))
        self.assertEqual(_mode(evidence_root), 0o700)

    def test_existing_2700_folder_is_still_refused(self) -> None:
        target = self.parent / "already-there"
        os.mkdir(target, 0o700)
        os.chmod(target, 0o2700)
        self.assertEqual(_mode(target), 0o2700)
        with self.assertRaises(RunnerDirectoryError):
            runner_dirs.ensure_private_directory(target)
        self.assertEqual(_mode(target), 0o2700)  # left as it was, not adopted or repaired

    def test_existing_2700_scratch_root_is_still_refused(self) -> None:
        tools = self.base / "tools"
        tools.mkdir()
        program = tools / "agent-program"
        program.write_bytes(b"neutral test program\n")
        scratch_root = self.parent / NATIVES_SCRATCH_DIRECTORY
        os.mkdir(scratch_root, 0o700)
        os.chmod(scratch_root, 0o2700)
        cache = OmpNativesCache(runtime_dir=self.parent, omp_executable=program, runner=lambda _command, _timeout: None)
        with self.assertRaises(ConductorError) as caught:
            cache.mount_for("runner-three", "1.0.0")
        self.assertIn("cannot be stored on disk", str(caught.exception))
        self.assertEqual(_mode(scratch_root), 0o2700)


if __name__ == "__main__":
    unittest.main()
