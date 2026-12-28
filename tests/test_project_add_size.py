"""FC-M2P2-PX1h-3b-ii: an existing checkout over the project size cap is refused, the size measured in the discovery child (contract F9r7).

Real temporary folders (large files are sparse, so nothing big is written); the walk runs in the real child process.  The mount and the items limit use the child's test seam.  No network, no port.
"""
from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import model_change as mc
from forgecommand import project_discovery as pd
from forgecommand.intents import IntentInvalid
from tests.test_project_add import AddWorld, fast_fixtures
from tests.test_project_discovery import World

CAP = 1024 * 1024
INTENT = "project.add"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def sparse(path: Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.truncate(size)


class Measure(World):
    def discover(self, folder: str = "proj", cap: int | None = CAP) -> pd.Discovery:
        return pd.discover(self.root_text, [folder], size_cap_bytes=cap)

    def too_large(self, folder: str = "proj", cap: int = CAP) -> str:
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.discover(folder, cap)
        self.assertEqual(pd.TOO_LARGE_CODE, caught.exception.code)
        return str(caught.exception)

    def test_under_the_cap_is_read_and_the_bytes_are_reported_and_not_bound(self) -> None:
        repo = self.repo()
        sparse(repo / "big.bin", 1000)
        found = self.discover()
        self.assertTrue(found.has_git)
        self.assertIsNotNone(found.content_bytes)
        self.assertGreaterEqual(found.content_bytes or 0, 1000)
        self.assertNotIn("content_bytes", str(found.binding()))
        self.assertEqual(self.discover(cap=None).binding(), found.binding())
        self.assertIsNone(self.discover(cap=None).content_bytes)
        sparse(repo / "more.bin", 5000)
        self.assertEqual(found.binding(), self.discover().binding())

    def test_over_the_cap_is_refused_with_both_numbers_and_the_next_step(self) -> None:
        repo = self.repo()
        sparse(repo / "src" / "big.bin", 3 * CAP)
        words = self.too_large()
        self.assertIn("more than 1 MiB", words)
        self.assertIn("at least 3.0 MiB found", words)
        self.assertIn("Admin > Settings", words)

    def test_git_bytes_count(self) -> None:
        repo = self.repo()
        sparse(repo / ".git" / "objects" / "pack.bin", 2 * CAP)
        self.assertIn("at least 2.0 MiB", self.too_large())

    def test_a_hard_link_counts_once(self) -> None:
        repo = self.repo()
        sparse(repo / "a.bin", CAP - 4096 * 4)
        os.link(repo / "a.bin", repo / "b.bin")
        os.link(repo / "a.bin", repo / "sub_c.bin")
        found = self.discover()
        self.assertLess(found.content_bytes or 0, CAP)
        self.assertGreaterEqual(found.content_bytes or 0, CAP - 4096 * 4)

    def test_a_link_to_a_big_file_outside_counts_nothing_and_is_not_followed(self) -> None:
        repo = self.repo()
        outside = self.tmp / "outside.bin"
        sparse(outside, 50 * CAP)
        os.symlink(outside, repo / "link.bin")
        os.symlink(self.tmp, repo / "dirlink")
        found = self.discover()
        self.assertLess(found.content_bytes or 0, CAP)

    def test_a_folder_on_another_file_system_is_refused_in_words(self) -> None:
        repo = self.repo()
        (repo / "mnt").mkdir()
        sparse(repo / "mnt" / "x", 10)
        pd._CHILD_PRELUDE = (
            "import os\n_real = os.scandir\n"
            "class _E:\n    def __init__(self, e):\n        self.e = e\n        self.name = e.name\n"
            "    def stat(self, follow_symlinks=True):\n        st = self.e.stat(follow_symlinks=follow_symlinks)\n"
            "        if self.name == 'mnt':\n            return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1, st.st_nlink, st.st_uid, st.st_gid, st.st_size, 0, 0, 0))\n        return st\n"
            "class _L:\n    def __init__(self, l):\n        self.l = l\n    def __iter__(self):\n        return self\n    def __next__(self):\n        return _E(next(self.l))\n"
            "    def close(self):\n        self.l.close()\n"
            "os.scandir = lambda fd: _L(_real(fd))\n")
        words = self.too_large()
        self.assertIn("another file system", words)
        self.assertIn("Admin > Settings", words)

    def test_too_many_items_is_refused(self) -> None:
        repo = self.repo()
        for number in range(20):
            sparse(repo / "files" / f"f{number}", 1)
        pd._CHILD_PRELUDE = "MAX_SIZE_ITEMS = 5\n"
        self.assertIn("files and folders", self.too_large())

    def test_too_deep_is_refused_and_the_limit_itself_is_allowed(self) -> None:
        repo = self.repo()
        deep = repo
        for _ in range(pd.MAX_SIZE_DEPTH):
            deep = deep / "d"
        deep.mkdir(parents=True)
        self.assertIsNotNone(self.discover().content_bytes)
        (deep / "d").mkdir()
        self.assertIn("deeper than 128", self.too_large())

    def test_a_folder_without_git_is_not_walked_by_discovery(self) -> None:
        folder = self.root / "plain"
        sparse(folder / "big.bin", 5 * CAP)
        found = self.discover("plain")
        self.assertFalse(found.has_git)
        self.assertIsNone(found.content_bytes)

    def test_a_timeout_is_the_existing_refusal_and_the_size_walk_gets_the_longer_deadline(self) -> None:
        self.repo()
        pd._CHILD_PRELUDE = "import time\ntime.sleep(60)\n"
        with mock.patch.object(pd, "_collect", wraps=pd._collect) as collect:
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                pd.discover(self.root_text, ["proj"], deadline=0.5, size_cap_bytes=CAP)
        self.assertEqual(pd.TIMEOUT_CODE, caught.exception.code)
        self.assertEqual(0.5, collect.call_args.args[1])
        self.assertEqual(20.0, pd.SIZE_DEADLINE_SECONDS)
        self.assertEqual(5.0, pd.DEADLINE_SECONDS)


class InPlans(AddWorld):
    def big(self) -> None:
        sparse(self.alpha / "big.bin", 3 * 1024 * 1024)
        self.set_settings(project_size_cap_mib=1)

    def test_the_plan_read_and_the_intent_refuse_in_words(self) -> None:
        self.big()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan(self.alpha)
        self.assertEqual(pd.TOO_LARGE_CODE, caught.exception.code)
        self.assertIn("Admin > Settings", str(caught.exception))
        with self.assertRaises(IntentInvalid) as invalid:
            self.service.project_add_plan(self.ana["principal"], {"path": str(self.alpha)})
        self.assertIn("more than 1 MiB", str(invalid.exception))
        self.assertIn("Admin > Settings", str(invalid.exception))
        facts = self.service.precondition(INTENT, "example/alpha", {"path": str(self.alpha), "plan_digest": "0" * 64}, principal=self.ana["principal"])["facts"]
        self.assertIn("more than 1 MiB", facts["problem"])
        self.assertIn("Admin > Settings", facts["problem"])

    def test_the_locked_replan_does_not_walk_and_the_bytes_are_not_in_the_digest(self) -> None:
        digest = self.plan(self.alpha)["digest"]
        sparse(self.alpha / "grown.bin", 100)
        self.assertEqual(digest, self.plan(self.alpha)["digest"])
        calls: list[object] = []
        real = pd.discover

        def counting(*args: object, **kwargs: object) -> pd.Discovery:
            calls.append(kwargs.get("size_cap_bytes"))
            return real(*args, **kwargs)  # type: ignore[arg-type]
        with mock.patch.object(pd, "discover", counting):
            self.plan(self.alpha)
            self.plan(self.alpha, measure=False)
        self.assertEqual(1, len([c for c in calls if c is not None]))
        self.assertEqual([None], [c for c in calls if c is None])
        self.assertEqual(self.controller.settings.project_size_cap_mib * pd.MIB, calls[0])

    def test_a_folder_grown_past_the_cap_after_the_plan_keeps_its_digest_for_the_locked_replan(self) -> None:
        self.set_settings(project_size_cap_mib=1)
        digest = self.plan(self.alpha)["digest"]
        sparse(self.alpha / "grown.bin", 5 * 1024 * 1024)
        self.assertEqual(digest, self.plan(self.alpha, measure=False)["digest"])
        with self.assertRaises(mc.ModelChangeRefusal):
            self.plan(self.alpha)


if __name__ == "__main__":
    unittest.main()
