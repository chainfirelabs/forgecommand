"""RC-F1c: four cases in the folder snapshot walk, each driven through ``folder_snapshot.cut`` only.

A socket is left out and counted, a directory on another device is skipped without being opened, a file replaced during the walk stops the copy, and a file the
controller cannot read stops it with plain words.  Scratch folders only, no network and no controller port.
"""
from __future__ import annotations

import os
import socket
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import folder_manifest, folder_snapshot

GRANT = "dg-00000000000000a1"


def frozen(path: Path, **extra: Any) -> dict[str, Any]:
    return {"grant_id": GRANT, "path": str(path), "mount": "/grants/1", "name": "reference-data", "remote_ok": True, "require_memory": False, **extra}


class Tree(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.folder = self.base / "reference-data"
        (self.folder / "notes").mkdir(parents=True)
        (self.folder / "a.txt").write_bytes(b"alpha\n")
        (self.folder / "notes" / "b.md").write_bytes(b"# b\n")
        (self.folder / "notes-x").mkdir()
        (self.folder / "notes-x" / "c.txt").write_bytes(b"c")
        self.target = self.base / "runtime" / "folder-staging" / "d-1.folders"

    def cut(self, **extra: Any) -> list[folder_snapshot.Snapshot]:
        return folder_snapshot.cut([frozen(self.folder, **extra)], self.target)


class BuilderCases(Tree):
    def test_socket_is_counted_and_the_files_stay(self) -> None:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(self.folder / "control.sock"))
        snapshot = self.cut()[0]
        self.assertEqual(snapshot.omitted["socket"], 1)
        self.assertIsNone(snapshot.over_limit)
        frame = folder_manifest.decode_frame(self.target.read_bytes(), expected_digest=snapshot.manifest_digest)
        self.assertEqual([entry.path for entry, _ in frame.files], ["a.txt", "notes-x/c.txt", "notes/b.md"])

    def test_directory_on_another_device_is_skipped_and_never_opened(self) -> None:
        # A real mount needs root, so the walk is shown a different st_dev for one subdirectory.  Every other call goes to the real lstat.
        (self.folder / "elsewhere").mkdir()
        (self.folder / "elsewhere" / "inside.txt").write_bytes(b"inside")
        real_lstat = os.lstat
        real_open = os.open
        opened: list[str] = []

        def fake_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            result = real_lstat(path, *args, **kwargs)
            if path == "elsewhere" and kwargs.get("dir_fd") is not None:
                fields = list(result)
                fields[2] = result.st_dev + 1
                return os.stat_result(fields)
            return result

        def fake_open(path: Any, *args: Any, **kwargs: Any) -> int:
            if isinstance(path, str):
                opened.append(path)
            return real_open(path, *args, **kwargs)

        with mock.patch.object(os, "lstat", fake_lstat), mock.patch.object(os, "open", fake_open):
            snapshot = self.cut()[0]
        self.assertEqual(snapshot.omitted["mount"], 1)
        frame = folder_manifest.decode_frame(self.target.read_bytes(), expected_digest=snapshot.manifest_digest)
        self.assertFalse([entry.path for entry, _ in frame.files if entry.path.startswith("elsewhere")])
        self.assertNotIn("elsewhere", opened)
        self.assertNotIn("inside.txt", opened)
        self.assertIn("a.txt", opened)

    def test_file_replaced_between_listing_and_open_stops_the_copy(self) -> None:
        # The walk lists a.txt, then the file is replaced by a new inode before it is opened.  The copy has no check for bytes that change during the read: it hashes
        # the bytes it read and writes those same bytes, so only a changed identity is caught, and only that is tested here.
        real_lstat = os.lstat
        swapped: list[bool] = []

        def fake_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            result = real_lstat(path, *args, **kwargs)
            if path == "a.txt" and kwargs.get("dir_fd") is not None and not swapped:
                swapped.append(True)
                replacement = self.base / "replacement"
                replacement.write_bytes(b"beta\n")
                os.replace(replacement, self.folder / "a.txt")
            return result

        with mock.patch.object(os, "lstat", fake_lstat):
            with self.assertRaises(folder_snapshot.FolderSnapshotError) as caught:
                self.cut()
        self.assertTrue(swapped)
        self.assertIn("changed while the controller was copying it", str(caught.exception))
        self.assertFalse(self.target.exists())

    @unittest.skipIf(os.geteuid() == 0, "root reads a file with mode 000, so the unreadable case cannot be shown")
    def test_unreadable_file_stops_the_copy_with_plain_words(self) -> None:
        secret = self.folder / "notes" / "b.md"
        secret.chmod(0o000)
        self.addCleanup(secret.chmod, 0o644)
        self.assertEqual(stat.S_IMODE(secret.stat().st_mode), 0)
        with self.assertRaises(folder_snapshot.FolderSnapshotError) as caught:
            self.cut()
        self.assertIn("cannot read", str(caught.exception))
        self.assertIn("Fix its permissions", str(caught.exception))
        self.assertFalse(self.target.exists())


if __name__ == "__main__":
    unittest.main()
