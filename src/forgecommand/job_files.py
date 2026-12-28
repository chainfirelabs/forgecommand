"""The files a job produced, read from Git and verified by hash (FC-21.4, D-065, request B1).

A job's result lists, for every path its task changed that still exists in the task's candidate commit, one ``file`` artifact: the commit it is read from, its size and the SHA-256 of the exact
bytes the fetch route returns.  Everything here is read from **Git objects** (``git ls-tree`` and ``git cat-file``), through the controller's hardened Git runner (no hooks, no global or system
configuration, no prompts, no external diff or filter), and never from a working tree: a working tree is a place where an agent wrote, and what it holds is untrusted.

* ``entries`` finds a path's tree entry in a commit: its mode, its object id and its size, for many paths at once.  A symbolic link (mode ``120000``), a submodule (``160000``) and anything that
  is not a plain file are named as such and carry no digest, because their bytes are not a file's bytes and a client could do the wrong thing with them.
* ``tree`` (FC-24) lists every entry under one folder of a commit, recursively, so a controller can read a whole folder of a verified candidate (a derived skill variant) from Git objects.  Anything that is
  not a plain file (a link, a submodule, an unusual object) is listed as such and never read.
* ``digest`` is the SHA-256 of a blob, hashed while it is read in pieces (a large file is never held in memory), up to ``MAX_HASH_BYTES``.
* ``read_blob`` returns a blob's bytes, only up to ``MAX_FETCH_BYTES``; the caller has already refused a larger file.
* ``safe_commit`` and ``safe_path`` are the shape checks for what a client sends.  A path may not be absolute, hold ``..`` or ``.`` parts, an empty part, a NUL, a backslash or a control
  character; a commit is a full lowercase hexadecimal object id.

Results are cached in memory per (checkout, commit, path), bounded.  A commit's content never changes, so a cached entry cannot go stale; the cache holds no secret that Git does not.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

MAX_FETCH_BYTES = 10 * 1024 * 1024       # the largest file the fetch route serves (10 MiB)
MAX_HASH_BYTES = 256 * 1024 * 1024       # the largest file whose digest is computed; a larger one is listed with its size and no digest
HASH_CHUNK = 1 << 20
GIT_SECONDS = 60
CACHE_LIMIT = 4096
BATCH = 100                               # paths per ``git ls-tree`` call
COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f\\]")

REGULAR_MODES = frozenset({"100644", "100755"})
SYMLINK_MODE, SUBMODULE_MODE = "120000", "160000"


@dataclass(frozen=True)
class Entry:
    """One path in one commit.  ``kind`` is ``file``, ``symlink`` or ``submodule``; ``size`` is the blob's size in bytes (``None`` for a submodule); ``sha256`` is set only for a ``file`` that is
    small enough to hash."""
    commit: str
    path: str
    kind: str
    object_id: str
    size: int | None
    sha256: str | None

    @property
    def fetchable(self) -> bool:
        return self.kind == "file" and self.sha256 is not None


def safe_commit(value: object) -> bool:
    return isinstance(value, str) and COMMIT.fullmatch(value) is not None


def safe_path(value: object) -> bool:
    """A path that names something inside a repository: relative, normal, no ``..``, no control characters."""
    if not isinstance(value, str) or not value or len(value) > 1024 or _CONTROL.search(value) or value.startswith("/"):
        return False
    return all(part not in {"", ".", ".."} for part in value.split("/"))


class JobFiles:
    """Reads files of a job's candidate commits.  ``git`` is the controller's ``GitCoordinator`` (only its hardened environment is used)."""

    def __init__(self, git: Any) -> None:
        self._git = git
        self._cache: dict[tuple[str, str, str], Entry | None] = {}
        self._lock = threading.Lock()

    # ---- running Git
    def _argv(self, repo: Path, *args: str) -> list[str]:
        config = self._git._FINALIZATION_CONFIG
        return ["git", "-C", str(repo), "--literal-pathspecs", *sum((["-c", item] for item in config), []), *args]

    def _run(self, repo: Path, *args: str) -> bytes:
        completed = subprocess.run(self._argv(repo, *args), capture_output=True, env=dict(self._git._FINALIZATION_ENV), check=True, timeout=GIT_SECONDS)
        return completed.stdout

    # ---- tree entries
    def entries(self, repo: Path, commit: str, paths: Iterable[str]) -> dict[str, Entry]:
        """The entries of ``paths`` in ``commit`` (a path that is not in the commit, or is a directory, is left out).  Raises ``OSError`` or ``subprocess.SubprocessError`` when Git cannot read the commit."""
        if not safe_commit(commit):
            return {}
        wanted = [path for path in dict.fromkeys(paths) if safe_path(path)]
        found: dict[str, Entry] = {}
        missing: list[str] = []
        with self._lock:
            for path in wanted:
                key = (str(repo), commit, path)
                if key in self._cache:
                    if self._cache[key] is not None:
                        found[path] = self._cache[key]          # type: ignore[assignment]
                else:
                    missing.append(path)
        for start in range(0, len(missing), BATCH):
            chunk = missing[start:start + BATCH]
            raw = self._run(repo, "ls-tree", "-z", "-l", commit, "--", *chunk)
            listed: dict[str, Entry] = {}
            for record in raw.split(b"\0"):
                if not record:
                    continue
                meta, _tab, name = record.partition(b"\t")
                parts = meta.split()
                if len(parts) != 4:
                    continue
                mode, kind, object_id, size = (item.decode("ascii", "replace") for item in parts)
                path = name.decode("utf-8", "surrogateescape")
                if path not in chunk or kind == "tree":
                    continue
                entry = self._entry(repo, commit, path, mode, kind, object_id, size)
                if entry is not None:
                    listed[path] = entry
            with self._lock:
                if len(self._cache) > CACHE_LIMIT:
                    self._cache.clear()
                for path in chunk:
                    self._cache[(str(repo), commit, path)] = listed.get(path)
            found.update(listed)
        return found

    def tree(self, repo: Path, commit: str, folder: str, limit: int) -> dict[str, Entry]:
        """Every entry under ``folder`` in ``commit`` (recursively), keyed by its path relative to the folder.  At most ``limit + 1`` are returned, so the caller can tell that there are too many.  An entry
        that is not a plain file has a ``kind`` other than ``file``.  Raises ``OSError`` or ``subprocess.SubprocessError`` when Git cannot read the commit; ``ValueError`` for a commit or folder that is not safe."""
        if not safe_commit(commit) or not safe_path(folder.rstrip("/")):
            raise ValueError("a commit id or a folder is not in the form the controller accepts")
        prefix = folder.rstrip("/") + "/"
        raw = self._run(repo, "ls-tree", "-r", "-z", "-l", commit, "--", prefix)
        found: dict[str, Entry] = {}
        for record in raw.split(b"\0"):
            if not record:
                continue
            meta, _tab, name = record.partition(b"\t")
            parts = meta.split()
            path = name.decode("utf-8", "surrogateescape")
            if len(parts) != 4 or not path.startswith(prefix):
                raise OSError("Git listed an entry the controller cannot read")
            mode, kind, object_id, size = (item.decode("ascii", "replace") for item in parts)
            entry = self._entry(repo, commit, path, mode, kind, object_id, size) or Entry(commit, path, "other", object_id, None, None)
            found[path[len(prefix):]] = entry
            if len(found) > limit:
                break
        return found

    def _entry(self, repo: Path, commit: str, path: str, mode: str, kind: str, object_id: str, size: str) -> Entry | None:
        if mode == SUBMODULE_MODE or kind == "commit":
            return Entry(commit, path, "submodule", object_id, None, None)
        number = int(size) if size.isdigit() else None
        if mode == SYMLINK_MODE:
            return Entry(commit, path, "symlink", object_id, number, None)
        if mode not in REGULAR_MODES or kind != "blob" or number is None:
            return None          # (anything else Git could hold is not a file a client is told about)
        return Entry(commit, path, "file", object_id, number, self.digest(repo, object_id, number))

    # ---- bytes
    def digest(self, repo: Path, object_id: str, size: int) -> str | None:
        """The SHA-256 of a blob, hashed in pieces, or ``None`` when the blob is larger than ``MAX_HASH_BYTES`` or cannot be read completely."""
        if size > MAX_HASH_BYTES:
            return None
        hasher, total = hashlib.sha256(), 0
        process = subprocess.Popen(self._argv(repo, "cat-file", "blob", object_id), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(self._git._FINALIZATION_ENV))
        try:
            assert process.stdout is not None
            while chunk := process.stdout.read(HASH_CHUNK):
                hasher.update(chunk)
                total += len(chunk)
            if process.wait(timeout=GIT_SECONDS) != 0 or total != size:
                return None
        except (OSError, subprocess.SubprocessError):
            return None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            if process.stdout is not None:
                process.stdout.close()
        return hasher.hexdigest()

    def read_blob(self, repo: Path, entry: Entry) -> bytes:
        """The bytes of a ``file`` entry.  The caller has checked ``entry.size`` against ``MAX_FETCH_BYTES``; this still refuses to return more than that."""
        data = self._run(repo, "cat-file", "blob", entry.object_id)
        if len(data) > MAX_FETCH_BYTES or (entry.size is not None and len(data) != entry.size):
            raise OSError("the file is not the size Git recorded for it")
        return data

    @staticmethod
    def name_status(git: Any, repo: Path, base: str, candidate: str) -> dict[str, str]:
        """``{path: ADDED|MODIFIED|DELETED|RENAMED}`` between two controller-recorded commits, from ``git diff --name-status``.  A renamed file is ``RENAMED`` at its new path and its old path is
        ``DELETED``.  Raises when Git cannot compute it; the caller then says ``CHANGED``."""
        if not (safe_commit(base) and safe_commit(candidate)):
            raise ValueError("a commit id is not a full lower-case object id")      # (an option or a revision expression can never reach Git)
        completed = git._run_hardened(repo, "diff", "--name-status", "-M", "-z", "--no-ext-diff", "--no-textconv", base, candidate, "--", timeout=GIT_SECONDS)
        fields = completed.stdout.split(b"\0")
        out: dict[str, str] = {}
        index = 0
        while index < len(fields) and fields[index]:
            code = fields[index].decode("ascii", "replace")[:1]
            if code in {"R", "C"} and index + 2 < len(fields):
                old, new = (item.decode("utf-8", "surrogateescape") for item in fields[index + 1:index + 3])
                out[new] = "RENAMED" if code == "R" else "ADDED"
                if code == "R":
                    out[old] = "DELETED"
                index += 3
            else:
                path = fields[index + 1].decode("utf-8", "surrogateescape") if index + 1 < len(fields) else ""
                out[path] = {"A": "ADDED", "M": "MODIFIED", "D": "DELETED", "T": "MODIFIED"}.get(code, "CHANGED")
                index += 2
        return out
