"""FC-PX-11 PX-R2 R-S3: the workspace walk (FIEMAP evidence) runs in a killable helper process with a hard time bound.

Sol PX11 re-review S3: a per-entry budget check cannot interrupt one enumeration of a huge flat directory or one FIEMAP call a stalled filesystem holds.  These tests drive the real helper (a forked
child): a huge flat directory, an enumeration that stalls, and an injected FIEMAP call that blocks all return within the bound plus a small slack, mark the evidence incomplete, and leave no child behind
(the helper is killed and reaped: ``waitpid`` on its pid finds nothing, and no process with this one as its parent carries that pid).  Real files in a temporary directory; nothing listens on any port.
"""
from __future__ import annotations

import errno
import os
import resource
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import reflink

SLACK_SECONDS = 0.5      # (fork, kill and reap on a loaded test machine)
FLAT_ENTRIES = 100_000


class EndlessListing:
    """A fake ``os.scandir`` of a directory that never ends (millions of entries, seen from the walk): every entry is named ``name``; ``consumed`` counts the entries handed out."""

    def __init__(self, name: str) -> None:
        self.name, self.consumed, self.closed = name, 0, False

    def __call__(self, _directory: object) -> "EndlessListing":
        return self

    def __enter__(self) -> "EndlessListing":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True

    def __iter__(self) -> "EndlessListing":
        return self

    def __next__(self) -> object:
        self.consumed += 1
        return type("Entry", (), {"name": self.name})()


def mapped_bytes() -> int:
    with open("/proc/self/statm", "rb") as handle:
        return int(handle.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")


def block(descriptor: int, buffer: bytearray) -> None:  # noqa: ARG001 - a FIEMAP call that never answers (a stalled filesystem)
    time.sleep(120)


class HelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="fc-px11-fiemap-helper-"))
        self.addCleanup(shutil.rmtree, self.base, True)

    def assert_gone(self, pid: int) -> None:
        with self.assertRaises(ChildProcessError, msg="the helper was not reaped (a zombie, or still running)"):
            os.waitpid(pid, os.WNOHANG)
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        except OSError:
            return
        self.assertNotEqual(str(os.getpid()), fields[1], "a process with this pid is still this test's child")

    def small_tree(self) -> Path:
        tree = self.base / "tree"
        (tree / "a").mkdir(parents=True)
        (tree / "a" / "f").write_bytes(b"y" * 1000)
        (tree / "g").write_bytes(b"z" * 500)
        os.symlink("a/f", tree / "link")
        return tree

    def test_the_helper_gives_the_walks_answer_and_is_reaped(self) -> None:
        tree = self.small_tree()
        status: dict = {}
        self.assertEqual(reflink.measure_workspace(tree), reflink.measure_workspace_bounded(tree, status=status))
        self.assertEqual(1500, reflink.measure_workspace_bounded(tree)[0])
        self.assertNotIn("incomplete", status)
        self.assert_gone(status["helper_pid"])

    def test_the_helper_carries_the_injected_ioctl_its_failures_and_the_soft_budget(self) -> None:
        tree = self.small_tree()

        def refuse(descriptor: int, buffer: bytearray) -> None:  # noqa: ARG001
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")
        self.assertEqual((1500, None), reflink.measure_workspace_bounded(tree, ioctl=refuse), "the test seam reaches the forked helper")
        status: dict = {}
        self.assertEqual((1000, None), reflink.measure_workspace_bounded(tree, max_entries=2, status=status), "the entry budget ends the walk inside the helper with the partial numbers")
        self.assertTrue(status["incomplete"])
        self.assertNotIn("helper_killed", status)
        self.assertEqual((None, None), reflink.measure_workspace_bounded(self.base / "missing"))
        with patch.object(reflink, "measure_workspace", side_effect=RuntimeError("boom")):
            status = {}
            self.assertEqual((None, None), reflink.measure_workspace_bounded(tree, status=status), "a failing helper is (None, None), not an exception")
        self.assertNotIn("incomplete", status)
        self.assert_gone(status["helper_pid"])

    def test_an_endless_listing_is_read_only_as_far_as_the_entry_budget(self) -> None:
        """PX-R3 S3: the listing is consumed incrementally and stops at the budget; it is never materialised whole."""
        tree = self.base / "endless"
        tree.mkdir()
        (tree / "f").write_bytes(b"x")
        endless = EndlessListing("f")
        status: dict = {}
        with patch.object(reflink.os, "scandir", endless):
            found = reflink.measure_workspace(tree, max_entries=10, status=status)
        self.assertLessEqual(endless.consumed, 11, f"the walk read {endless.consumed} entries on a budget of 10")
        self.assertEqual((10, None), found, "the ten entries in budget are measured; the eleventh ends the walk")
        self.assertTrue(status["incomplete"])
        self.assertTrue(endless.closed)
        endless = EndlessListing("f")
        status = {}
        ticks = iter([0.0] + [100.0] * 100_000)      # (the deadline passes at once: reading alone must notice it)
        with patch.object(reflink.os, "scandir", endless):
            found = reflink.measure_workspace(tree, max_entries=10_000_000, max_seconds=5, clock=lambda: next(ticks), status=status)
        self.assertLessEqual(endless.consumed, reflink.MEASURE_CLOCK_STRIDE, "the soft deadline stops the reading of one directory, not only the measuring")
        self.assertEqual((0, None), found)
        self.assertTrue(status["incomplete"])

    def test_a_large_directory_within_budget_gives_the_same_totals(self) -> None:
        flat = self.base / "batches"
        flat.mkdir()
        count = 2 * reflink.MEASURE_BATCH_ENTRIES + 7
        for index in range(count):
            (flat / f"f{index:05d}").write_bytes(b"x" * (index % 5))
        (flat / "sub").mkdir()
        (flat / "sub" / "g").write_bytes(b"y" * 3)
        expected = sum(index % 5 for index in range(count)) + 3
        status: dict = {}
        self.assertEqual(expected, reflink.measure_workspace(flat, status=status)[0])
        self.assertEqual({}, status)
        status = {}
        self.assertEqual(expected, reflink.measure_workspace(flat, max_entries=count + 2, status=status)[0], "a budget of exactly every entry is enough")
        self.assertEqual({}, status)
        status = {}
        self.assertIsNone(reflink.measure_workspace(flat, max_entries=count + 1, status=status)[1])
        self.assertTrue(status["incomplete"])

    def test_the_helper_caps_its_own_address_space_and_the_parent_is_unaffected(self) -> None:
        before = resource.getrlimit(resource.RLIMIT_AS)

        def report(*_args: object, **_kwargs: object) -> tuple[int, int]:      # (runs in the helper only)
            return resource.getrlimit(resource.RLIMIT_AS)
        expected = mapped_bytes() + reflink.MEASURE_HELPER_MEMORY_HEADROOM_BYTES
        with patch.object(reflink, "measure_workspace", report):
            soft, hard = reflink.measure_workspace_bounded(self.base)
        self.assertEqual(soft, hard)
        self.assertNotEqual(resource.RLIM_INFINITY, soft)
        self.assertLess(abs(soft - expected), 256 << 20, f"the cap {soft} is not the inherited mapping plus the headroom ({expected})")
        self.assertEqual(before, resource.getrlimit(resource.RLIMIT_AS), "the cap is set in the helper, never in the worker")

    def test_a_walk_that_outgrows_the_cap_fails_in_the_helper_as_incomplete_evidence(self) -> None:
        tree = self.small_tree()

        def runaway(*_args: object, **_kwargs: object) -> None:      # (runs in the helper only: one allocation past the headroom)
            bytearray(reflink.MEASURE_HELPER_MEMORY_HEADROOM_BYTES + (64 << 20))
        status: dict = {}
        with patch.object(reflink, "_measure_directory", runaway):
            found = reflink.measure_workspace_bounded(tree, status=status)
        self.assertEqual((None, None), found)
        self.assertTrue(status["incomplete"], "a helper out of memory is incomplete evidence (workspace_evidence_incomplete), not a silent null")
        self.assertNotIn("helper_killed", status)
        self.assert_gone(status["helper_pid"])
        self.assertEqual(1500, reflink.measure_workspace_bounded(tree)[0], "the parent and the next helper are unaffected")
        self.assertEqual(1500, reflink.measure_workspace(tree)[0])

    def run_bounded(self, root: Path, bound: float, **kwargs: object) -> tuple[tuple[int | None, int | None], dict, float]:
        status: dict = {}
        started = time.monotonic()
        found = reflink.measure_workspace_bounded(root, max_seconds=bound, status=status, **kwargs)  # type: ignore[arg-type]
        return found, status, time.monotonic() - started

    def test_a_blocking_fiemap_call_is_killed_at_the_bound_and_the_evidence_is_incomplete(self) -> None:
        tree = self.small_tree()
        bound = 1.0
        found, status, took = self.run_bounded(tree, bound, ioctl=block)
        self.assertLessEqual(took, bound + SLACK_SECONDS, f"the caller waited {took:.2f} s on a bound of {bound} s")
        self.assertGreaterEqual(took, bound - 0.05, "the helper answered although its FIEMAP call never returns")
        self.assertEqual((None, None), found)
        self.assertTrue(status["incomplete"])
        self.assertTrue(status["helper_killed"])
        self.assert_gone(status["helper_pid"])

    def test_an_enumeration_that_stalls_is_killed_at_the_bound(self) -> None:
        tree = self.small_tree()
        real_scandir = os.scandir

        def stalled(path: object) -> object:      # (one enumeration that does not return: what a directory of millions of entries is, seen from the walk)
            time.sleep(120)
            return real_scandir(path)  # type: ignore[arg-type]
        with patch.object(reflink.os, "scandir", stalled):
            found, status, took = self.run_bounded(tree, 0.5)
        self.assertLessEqual(took, 0.5 + SLACK_SECONDS)
        self.assertEqual((None, None), found)
        self.assertTrue(status["incomplete"] and status["helper_killed"])
        self.assert_gone(status["helper_pid"])

    def test_a_huge_flat_directory_returns_within_the_bound(self) -> None:
        flat = self.base / "flat"
        flat.mkdir()
        directory = os.open(flat, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for index in range(FLAT_ENTRIES):
                os.close(os.open(f"f{index:06d}", os.O_CREAT | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=directory))
        finally:
            os.close(directory)
        with os.scandir(flat) as listing:
            first = next(iter(listing)).name
        (flat / first).write_bytes(b"x")      # (the first file read has an extent, so the blocking FIEMAP below is reached: the walk sorts only within a bounded batch, PX-R3 S3)
        bound = 0.25
        found, status, took = self.run_bounded(flat, bound, max_entries=10 * FLAT_ENTRIES)
        self.assertLessEqual(took, bound + SLACK_SECONDS, f"the caller waited {took:.2f} s on a bound of {bound} s over {FLAT_ENTRIES} entries")
        self.assertTrue(status["incomplete"], "the walk of the whole directory cannot finish in the bound, so the evidence says it is partial")
        self.assertIsNone(found[1])
        self.assert_gone(status["helper_pid"])
        found, status, took = self.run_bounded(flat, bound, max_entries=10 * FLAT_ENTRIES, ioctl=block)
        self.assertLessEqual(took, bound + SLACK_SECONDS)
        self.assertEqual((None, None), found)
        self.assertTrue(status["helper_killed"])
        self.assert_gone(status["helper_pid"])


if __name__ == "__main__":
    unittest.main()
