"""Issue 169: Delete and Reset remove a folder that holds read-only folders and files the current user owns (the agent tool's cache, git object files)."""
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_reset


def _lock(path: Path, mode: int) -> None:
    os.chmod(path, mode)


class RemoveTreeReadOnlyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        for here, dirs, files in os.walk(self.base, followlinks=False):
            for name in dirs:
                path = os.path.join(here, name)
                if not os.path.islink(path):
                    os.chmod(path, 0o755)
        self._tmp.cleanup()

    def test_read_only_folder_holding_read_only_file(self) -> None:
        root = self.base / "data"
        cache = root / "cache"
        cache.mkdir(parents=True)
        node = cache / "native.node"
        node.write_text("x")
        _lock(node, 0o444)
        _lock(cache, 0o555)
        setup_reset.remove_tree(root)
        self.assertFalse(os.path.lexists(root))

    def test_nested_git_objects_like_tree(self) -> None:
        root = self.base / "work"
        objects = root / "repo" / ".git" / "objects" / "ab"
        objects.mkdir(parents=True)
        for index in range(3):
            item = objects / f"{index}cdef"
            item.write_text("blob")
            _lock(item, 0o444)
        for folder in (objects, objects.parent, objects.parent.parent, objects.parent.parent.parent):
            _lock(folder, 0o555)
        setup_reset.remove_tree(root)
        self.assertFalse(os.path.lexists(root))

    def test_link_to_read_only_folder_outside_is_not_entered_or_changed(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        keep = outside / "keep.txt"
        keep.write_text("keep")
        _lock(keep, 0o444)
        _lock(outside, 0o555)
        root = self.base / "data"
        root.mkdir()
        os.symlink(outside, root / "link")
        setup_reset.remove_tree(root)
        self.assertFalse(os.path.lexists(root))
        self.assertTrue(keep.exists())
        self.assertEqual(stat.S_IMODE(os.lstat(outside).st_mode), 0o555)
        self.assertEqual(stat.S_IMODE(os.lstat(keep).st_mode), 0o444)

    def test_half_deleted_rerun_finishes(self) -> None:
        root = self.base / "data"
        cache = root / "cache" / "inner"
        cache.mkdir(parents=True)
        (cache / "a.bin").write_text("a")
        (root / "cache" / "b.bin").write_text("b")
        _lock(cache / "a.bin", 0o444)
        _lock(cache, 0o555)
        _lock(root / "cache", 0o555)
        _lock(root, 0o555)
        calls: list[str] = []
        real = setup_reset.shutil.rmtree

        def stop_partway(path: object, *args: object, **kwargs: object) -> None:
            calls.append(str(path))
            os.chmod(str(path), 0o755)
            os.unlink(os.path.join(str(path), "cache", "b.bin")) if os.path.exists(os.path.join(str(path), "cache", "b.bin")) else None
            raise OSError(13, "stopped part way")

        setup_reset.shutil.rmtree = stop_partway      # type: ignore[assignment]
        try:
            with self.assertRaises(OSError):
                setup_reset.remove_tree(root)
        finally:
            setup_reset.shutil.rmtree = real      # type: ignore[assignment]
        self.assertTrue(root.exists())
        setup_reset.remove_tree(root)
        self.assertFalse(os.path.lexists(root))

    def test_symbolic_link_root_is_refused(self) -> None:
        target = self.base / "real"
        target.mkdir()
        link = self.base / "link"
        os.symlink(target, link)
        with self.assertRaises(OSError):
            setup_reset.remove_tree(link)
        self.assertTrue(target.exists())

    def test_missing_folder_raises_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            setup_reset.remove_tree(self.base / "nothing")

    def test_file_owned_by_another_user_is_not_changed(self) -> None:
        root = self.base / "data"
        root.mkdir()
        info = os.lstat(root)
        self.assertEqual(info.st_uid, os.geteuid())
        outside = self.base / "outside.txt"
        outside.write_text("x")
        _lock(outside, 0o444)
        setup_reset.make_owner_writable(str(outside), str(root), info.st_dev)      # outside the tree: left exactly as it was
        self.assertEqual(stat.S_IMODE(os.lstat(outside).st_mode), 0o444)


if __name__ == "__main__":
    unittest.main()
