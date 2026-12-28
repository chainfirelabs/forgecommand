"""A fake file system for ``check_program_rules`` (the ``fs`` seam): chosen uid, mode and type per path, no real files."""
from __future__ import annotations

import stat
from dataclasses import dataclass
from typing import Any
from unittest import mock

from forgecommand import check_program_rules

ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32
TEST_PROGRAMS = ("example-tool", "other", "zz-secret-program", "x", "legacy", "changed", "true")


@dataclass
class Node:
    st_mode: int
    st_uid: int = 0
    target: str | None = None
    content: bytes = b""


class FakeFs:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        for directory in ("/", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/usr/lib", "/etc", "/opt", "/opt/checks", "/bin"):
            self.dir(directory)

    def dir(self, path: str, mode: int = 0o755, uid: int = 0) -> None:
        self.nodes[path] = Node(stat.S_IFDIR | mode, uid)

    def file(self, path: str, content: bytes = ELF, mode: int = 0o755, uid: int = 0) -> None:
        self.nodes[path] = Node(stat.S_IFREG | mode, uid, content=content)

    def link(self, path: str, target: str, uid: int = 0) -> None:
        self.nodes[path] = Node(stat.S_IFLNK | 0o777, uid, target=target)

    def lstat(self, path: str) -> Any:
        try:
            return self.nodes[path]
        except KeyError:
            raise FileNotFoundError(2, "No such file or directory", path) from None

    def readlink(self, path: str) -> str:
        node = self.lstat(path)
        if node.target is None:
            raise OSError(22, "Invalid argument", path)
        return node.target

    def read_head(self, path: str, size: int) -> bytes:
        node = self.lstat(path)
        if stat.S_ISLNK(node.st_mode):
            raise OSError(40, "Too many levels of symbolic links", path)
        return node.content[:size]

    def script(self, path: str, first_line: str, **kw: Any) -> None:
        self.file(path, (first_line + "\n").encode() + b"exit 0\n", **kw)


def normal() -> FakeFs:
    fs = FakeFs()
    for name in TEST_PROGRAMS:
        fs.file(f"/usr/bin/{name}")
    fs.file("/usr/bin/python3.12")
    fs.link("/usr/bin/python3", "python3.12")
    fs.file("/usr/bin/env")
    return fs


def patch_inspection(fs: FakeFs) -> Any:
    """Make ``policy_admin`` inspect on ``fs`` (a normal host would have every program a test names)."""
    real = check_program_rules.resolve_and_inspect
    return mock.patch("forgecommand.policy_admin.check_program_rules.resolve_and_inspect", lambda path, *, fs_=fs, fs=None: real(path, fs=fs if fs is not None else fs_))
