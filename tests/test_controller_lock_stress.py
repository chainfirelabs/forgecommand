"""S-O4: ``lock_is_held`` never says "not held" while the controller lock is held, even while other processes take and drop locks all around it.

/proc/locks is produced in pieces, so one reading can miss a line that is there.  The check reads several times and also asks the recorded owner's own descriptors.
"""
from __future__ import annotations

import fcntl
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import controller_lock
from forgecommand.controller_lock import acquire_controller_lock, lock_is_held


@unittest.skipUnless(Path("/proc/locks").exists(), "needs /proc/locks (Linux)")
class LockIsHeldStressTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"

    def test_a_held_lock_always_reads_held_while_other_locks_come_and_go(self) -> None:
        lock = acquire_controller_lock(self.state)
        self.addCleanup(lock.release)
        stop = threading.Event()
        churn_dir = Path(self.temp.name) / "churn"
        churn_dir.mkdir()

        def churn(index: int) -> None:
            path = churn_dir / f"c{index}"
            while not stop.is_set():
                descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(descriptor)
        threads = [threading.Thread(target=churn, args=(index,), daemon=True) for index in range(6)]
        for thread in threads:
            thread.start()
        try:
            readings = [lock_is_held(self.state) for _ in range(400)]
        finally:
            stop.set()
            for thread in threads:
                thread.join(timeout=5)
        self.assertEqual({True}, set(readings), "a held lock was reported as not held")

    def test_a_reading_that_misses_the_line_is_not_trusted_when_the_owner_still_shows_the_lock(self) -> None:
        """Every read of /proc/locks comes back without the line (as a torn read can): the owner's own descriptor still shows it."""
        lock = acquire_controller_lock(self.state)
        self.addCleanup(lock.release)
        real = Path.read_text

        def torn(path: Path, *args, **kwargs):
            return "" if str(path) == "/proc/locks" else real(path, *args, **kwargs)
        with mock.patch.object(Path, "read_text", torn):
            self.assertTrue(lock_is_held(self.state))

    def test_a_reading_that_misses_the_line_once_is_made_up_for_by_the_next(self) -> None:
        lock = acquire_controller_lock(self.state)
        self.addCleanup(lock.release)
        real = Path.read_text
        calls = {"locks": 0}

        def flaky(path: Path, *args, **kwargs):
            if str(path) == "/proc/locks":
                calls["locks"] += 1
                if calls["locks"] < 3:
                    return ""
            return real(path, *args, **kwargs)
        with mock.patch.object(Path, "read_text", flaky), mock.patch.object(controller_lock, "_owner_fdinfo_shows_lock", return_value=False):
            self.assertTrue(lock_is_held(self.state))
        self.assertGreaterEqual(calls["locks"], 3)

    def test_a_released_lock_and_a_stale_owner_record_read_not_held_without_waiting_long(self) -> None:
        lock = acquire_controller_lock(self.state)
        lock.release()
        started = time.monotonic()
        self.assertFalse(lock_is_held(self.state))
        self.assertLess(time.monotonic() - started, 1.0)


if __name__ == "__main__":
    unittest.main()
