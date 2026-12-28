"""RC-F2: how a worker writes the shared-folder copies a step was sent, before the step's agent starts.

The ``folders`` input holds one frame per entry of the packet's ``directory_snapshots``, in that order: an 8-byte big-endian manifest length, the canonical manifest,
then each file's bytes in manifest order.  The input is read as a stream, so the whole of it is never held in memory.

Each grant gets a fresh folder, ``<snapshot root>/<job_id>/g<n>``, opened as a descriptor.  Folders are made with ``mkdir`` and files with
``O_CREAT|O_EXCL|O_NOFOLLOW``, always relative to an open directory descriptor and never by a path string.  So a name that already exists, a link
among them, stops the placement, and so does a filesystem that ignores letter case.  Every file is hashed as it is written.  Once a tree is complete, its files
become 0400 and its folders 0500.  The worker then builds the same ``GrantMount`` values the local path builds, so ``OpenedGrants``, ``--ro-bind-fd`` and
``GrantReader`` take them unchanged.  A pod has no bubblewrap, so there only the reader path sees the copy.

A copy goes to the memory root when the worker has one that is still there, is still tmpfs and has room; otherwise it goes to disk.  A grant that requires memory is
never written to disk: when only disk is possible the job fails with ``storage_not_memory`` before any byte is written.  The record entry of each grant is written before
the first byte of its tree, so the drop that follows a failure (``snapshots.drop_snapshots``) finds and removes what was written.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Any, BinaryIO, Mapping, Sequence

from .. import directory_grants, folder_manifest
from ..errors import ConductorError, ConfigurationError
from ..folder_snapshot import MAX_ENTRIES, MAX_FILE_BYTES, MAX_TOTAL_BYTES
from .snapshots import SNAPSHOT_DIRECTORY, SnapshotError, SnapshotRoot

TMPFS_MAGIC = 0x01021994
MEMORY, DISK = "memory", "disk"
MEMORY_TOMBSTONES = "snapshot-tombstones-memory"      # (on disk, beside the disk root's own tombstones: a removal is remembered even after the memory is gone)
CHUNK = 1024 * 1024
ROOM_PER_ENTRY = 4096      # (what each file or folder may cost beyond its bytes, when the room in memory is judged)
STORAGE_NOT_MEMORY = "storage_not_memory"
EXISTS = "exclusive-create"
BAD_SNAPSHOT = "bad-snapshot"
SYSTEM_PATH = "system-path"
WRITE_FAILED = "write-failed"
NO_ROOT = "no-snapshot-root"
_WORDS = {
    STORAGE_NOT_MEMORY: "A shared folder of this step must be kept in memory, and this machine could only have written it to disk, so nothing was written and the step was not run.",
    EXISTS: "A name in the copy of a shared folder was already taken on this machine (by a link, or on a filesystem that ignores letter case), so the step was not run.",
    BAD_SNAPSHOT: "The step's list of shared folders is malformed, so the step was not run.",
    SYSTEM_PATH: "The copy of a shared folder would have been written outside this worker's snapshot folder, so the step was not run.",
    WRITE_FAILED: "A copy of a shared folder could not be written on this machine, so the step was not run.",
    NO_ROOT: "This machine has no folder for copies of shared folders, so the step was not run.",
}
#: RC-F3d: the codes that mean the staged copy did not match its manifest: the manifest's own digest, a file's hash, the file count, a file's length, or the byte count (short
#: or trailing).  These alone send cause ``folders_mismatch``, so the job is staged again.  A write that failed, a missing root, memory the machine cannot give, a path
#: outside the snapshot folder, a malformed listing, a name the manifest itself refuses, a size over the limit or a name already taken stay plain failures.
MISMATCH_CODES = frozenset({folder_manifest.DIGEST_MISMATCH, folder_manifest.FILE_HASH, folder_manifest.FILE_COUNT, folder_manifest.FILE_LENGTH,
                            folder_manifest.TRUNCATED, folder_manifest.TRAILING})
_HEX = re.compile(r"^[0-9a-f]{64}$")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class PlacementError(ConductorError):
    """A refused placement.  ``code`` is a ``folder_manifest`` reason code or one of this module's; the words never hold a name from the folder."""

    def __init__(self, code: str, words: str | None = None) -> None:
        super().__init__(words or _WORDS.get(code) or folder_manifest.REASON_WORDS.get(code, _WORDS[WRITE_FAILED]))
        self.code = code

    @property
    def mismatch(self) -> bool:
        """RC-F3d: whether the staged copy did not match its manifest (``MISMATCH_CODES``), so the copy is staged again."""
        return self.code in MISMATCH_CODES


# ---- the memory folder
def filesystem_type(path: str) -> int:
    """The ``f_type`` that ``statfs(2)`` reports for ``path`` (Python's ``os.statvfs`` does not carry it)."""
    libc = ctypes.CDLL(None, use_errno=True)
    buffer = ctypes.create_string_buffer(256)      # (larger than struct statfs; f_type is its first field)
    if libc.statfs(os.fsencode(path), buffer) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), path)
    return ctypes.c_long.from_buffer(buffer).value & 0xFFFFFFFF


def free_bytes(path: str) -> int:
    info = os.statvfs(path)
    return info.f_bavail * info.f_frsize


def check_memory_dir(directory: str | Path, *, uid: int | None = None) -> Path:
    """The ``snapshot_memory_dir`` setting, checked when the worker starts: a real folder (not a link) on tmpfs, owned by the worker's user, mode 0700."""
    path = Path(directory)
    if not path.is_absolute():
        raise ConfigurationError("snapshot_memory_dir must be an absolute path, so the worker did not start.")
    try:
        info = os.lstat(path)
    except OSError:
        raise ConfigurationError(f"The memory folder for shared-folder copies ({path}) does not exist, so the worker did not start. Create it on tmpfs, or remove snapshot_memory_dir.") from None
    if not stat.S_ISDIR(info.st_mode):
        raise ConfigurationError(f"The memory folder for shared-folder copies ({path}) is a link or not a folder, so the worker did not start.")
    if info.st_uid != (os.geteuid() if uid is None else uid):
        raise ConfigurationError(f"The memory folder for shared-folder copies ({path}) is not owned by the user the worker runs as, so the worker did not start.")
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise ConfigurationError(f"The memory folder for shared-folder copies ({path}) must have mode 0700, so the worker did not start. Run: chmod 0700 {path}")
    try:
        kind = filesystem_type(str(path))
    except OSError:
        kind = None
    if kind != TMPFS_MAGIC:
        raise ConfigurationError(f"The memory folder for shared-folder copies ({path}) is not on tmpfs, so copies there would reach the disk. The worker did not start.")
    return path


def memory_root(config: Any) -> SnapshotRoot | None:
    """The memory root of a worker whose configuration sets ``snapshot_memory_dir`` (checked here; a bad setting stops the worker from starting), else None."""
    setting = getattr(config, "snapshot_memory_dir", None)
    if not setting:
        return None
    folder = check_memory_dir(setting)
    return SnapshotRoot(folder / SNAPSHOT_DIRECTORY, tombstones=Path(config.root) / MEMORY_TOMBSTONES, storage=MEMORY)


def memory_ready(root: SnapshotRoot, need: int) -> bool:
    """True when the memory folder is still there, still tmpfs and has ``need`` bytes free."""
    folder = root.directory.parent
    try:
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            return False
        return filesystem_type(str(folder)) == TMPFS_MAGIC and free_bytes(str(folder)) >= need
    except OSError:
        return False


# ---- the system-path allowance
def refuse_outside_snapshots(path: str, config: Any) -> None:
    """``refuse_system_path`` with one allowance: a path inside this worker's own snapshot root may sit under a system folder such as ``/var``.  The root comes from
    the worker's configuration (``config.root`` and ``snapshot_memory_dir``), never from a packet, an agent or a person."""
    roots = [Path(config.root) / SNAPSHOT_DIRECTORY]
    memory = getattr(config, "snapshot_memory_dir", None)
    if memory:
        roots.append(Path(memory) / SNAPSHOT_DIRECTORY)
    for root in roots:
        if strictly_inside(path, root):
            return
    directory_grants.refuse_system_path(path)


def strictly_inside(path: str, root: str | Path) -> bool:
    """Whether ``path`` lies below ``root``, compared folder by folder.  The filesystem root is never an allowed root."""
    parts = directory_grants.components(path)
    allowed = directory_grants.components(str(root))
    return bool(allowed) and len(parts) > len(allowed) and parts[:len(allowed)] == allowed


def refuse_unless_inside(path: str, root: str | Path) -> None:
    """``refuse_system_path`` for any path that is not below this worker's own snapshot root."""
    if not strictly_inside(path, root):
        directory_grants.refuse_system_path(path)


# ---- placement
def place_snapshots(source: str | Path, snapshots: Sequence[Any], *, job_id: str, roots: Sequence[SnapshotRoot]) -> tuple[directory_grants.GrantMount, ...]:
    """Place every grant of ``snapshots`` from the ``folders`` input at ``source``.  Returns one ``GrantMount`` per grant, in order.  Any refusal raises ``PlacementError``."""
    try:
        listed = [_checked(item, number) for number, item in enumerate(snapshots, start=1)]
        if not listed or len(listed) > directory_grants.MAX_LIVE or len({item["grant_id"] for item in listed}) != len(listed):
            raise PlacementError(BAD_SNAPSHOT)
        if sum(item["bytes"] for item in listed) > MAX_TOTAL_BYTES:
            raise PlacementError(folder_manifest.OVER_LIMIT)
        chosen = _choose(roots, listed)      # (before any byte: a grant that needs memory and cannot have it fails here)
        mounts: list[directory_grants.GrantMount] = []
        with open(source, "rb") as stream:
            for number, (item, root) in enumerate(zip(listed, chosen), start=1):
                mounts.append(_place_one(stream, item, number, root, job_id))
            if stream.read(1):
                raise PlacementError(folder_manifest.TRAILING)
        return tuple(mounts)
    except folder_manifest.FolderManifestError as exc:
        raise PlacementError(exc.code) from None
    except SnapshotError:
        raise PlacementError(BAD_SNAPSHOT) from None
    except directory_grants.DirectoryGrantError:
        raise PlacementError(SYSTEM_PATH) from None
    except OSError:
        raise PlacementError(WRITE_FAILED) from None


def make_fresh_tree(path: Path) -> int:
    """Make ``path`` (it must not exist yet) inside its open parent and return it opened as a descriptor."""
    parent = os.open(path.parent, _DIR_FLAGS)
    try:
        _exclusive(os.mkdir, path.name, 0o700, dir_fd=parent)
        return os.open(path.name, _DIR_FLAGS, dir_fd=parent)
    finally:
        os.close(parent)


def _checked(item: Any, number: int) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise PlacementError(BAD_SNAPSHOT)
    grant, mount, digest = item.get("grant_id"), item.get("mount"), item.get("manifest_digest")
    counts = [item.get("files"), item.get("bytes")]
    memory = item.get("require_memory", False)
    if (not isinstance(grant, str) or not directory_grants.GRANT_ID.fullmatch(grant) or mount != f"{directory_grants.MOUNT_ROOT}/{number}"
            or not isinstance(digest, str) or not _HEX.fullmatch(digest) or not isinstance(memory, bool)
            or any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in counts)):
        raise PlacementError(BAD_SNAPSHOT)
    return {"grant_id": grant, "mount": mount, "manifest_digest": digest, "files": counts[0], "bytes": counts[1], "require_memory": memory}


def _choose(roots: Sequence[SnapshotRoot], listed: Sequence[Mapping[str, Any]]) -> list[SnapshotRoot]:
    planned: dict[int, int] = {}
    chosen: list[SnapshotRoot] = []
    for item in listed:
        need = item["bytes"] + ROOM_PER_ENTRY * (item["files"] + 1)
        pick = None
        for root in roots:
            if root.storage == MEMORY and memory_ready(root, planned.get(id(root), 0) + need):
                pick = root
                break
        if pick is None and item["require_memory"]:
            raise PlacementError(STORAGE_NOT_MEMORY)
        if pick is None:
            pick = next((root for root in roots if root.storage == DISK), None)
        if pick is None:
            raise PlacementError(NO_ROOT)
        planned[id(pick)] = planned.get(id(pick), 0) + need
        chosen.append(pick)
    return chosen


def _place_one(stream: BinaryIO, item: Mapping[str, Any], number: int, root: SnapshotRoot, job_id: str) -> directory_grants.GrantMount:
    limits = folder_manifest.FrameLimits(max_entries=MAX_ENTRIES, max_total_bytes=item["bytes"], max_file_bytes=MAX_FILE_BYTES)
    length = folder_manifest.read_manifest_length(_read_exact(stream, folder_manifest.LENGTH_BYTES))
    manifest = folder_manifest.decode_manifest(_read_exact(stream, length), expected_digest=item["manifest_digest"], limits=limits)
    files = [entry for entry in manifest.entries if entry.kind == folder_manifest.KIND_FILE]
    if len(files) != item["files"]:
        raise PlacementError(folder_manifest.FILE_COUNT)
    if sum(entry.size or 0 for entry in files) != item["bytes"]:
        raise PlacementError(folder_manifest.FILE_LENGTH)
    root.ensure()
    tree = root.tree(job_id, number)
    refuse_unless_inside(str(tree), root.directory)
    root.record_placed(job_id, item["grant_id"], manifest.digest, item["bytes"])      # (before the first byte of the tree)
    descriptor = make_fresh_tree(tree)
    try:
        _write_entries(stream, manifest, descriptor)
        _seal(manifest, descriptor)
        info = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    return directory_grants.GrantMount(item["grant_id"], str(tree), item["mount"], info.st_dev, info.st_ino)


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise PlacementError(folder_manifest.TRUNCATED)
    return data


def _exclusive(call: Any, *args: Any, **kwargs: Any) -> Any:
    try:
        return call(*args, **kwargs)
    except FileExistsError:
        raise PlacementError(EXISTS) from None


def _descend(top: int, chain: list[tuple[str, int]], wanted: Sequence[str]) -> int:
    """The open descriptor of the folder ``wanted`` below ``top``.  ``chain`` keeps the folders opened for the last call, and only what differs is opened again."""
    keep = 0
    while keep < len(chain) and keep < len(wanted) and chain[keep][0] == wanted[keep]:
        keep += 1
    for _name, descriptor in chain[keep:]:
        os.close(descriptor)
    del chain[keep:]
    for name in wanted[keep:]:
        chain.append((name, os.open(name, _DIR_FLAGS, dir_fd=chain[-1][1] if chain else top)))
    return chain[-1][1] if chain else top


def _close_all(chain: list[tuple[str, int]]) -> None:
    for _name, descriptor in chain:
        os.close(descriptor)
    chain.clear()


def _write_entries(stream: BinaryIO, manifest: folder_manifest.Manifest, top: int) -> None:
    chain: list[tuple[str, int]] = []
    try:
        for entry in manifest.entries:
            names = entry.path.split("/")
            parent = _descend(top, chain, names[:-1])
            if entry.kind == folder_manifest.KIND_DIRECTORY:
                _exclusive(os.mkdir, names[-1], 0o700, dir_fd=parent)
            else:
                _write_file(stream, entry, names[-1], parent)
    finally:
        _close_all(chain)


def _write_file(stream: BinaryIO, entry: folder_manifest.FolderEntry, name: str, parent: int) -> None:
    descriptor = _exclusive(os.open, name, _FILE_FLAGS, 0o600, dir_fd=parent)
    try:
        digest = hashlib.sha256()
        left = entry.size or 0
        while left:
            chunk = stream.read(min(CHUNK, left))
            if not chunk:
                raise PlacementError(folder_manifest.TRUNCATED)
            digest.update(chunk)
            left -= len(chunk)
            view = memoryview(chunk)
            while view:
                view = view[os.write(descriptor, view):]
        if digest.hexdigest() != entry.sha256:
            raise PlacementError(folder_manifest.FILE_HASH)
        os.fchmod(descriptor, 0o400)
    finally:
        os.close(descriptor)


def _seal(manifest: folder_manifest.Manifest, top: int) -> None:
    """Folders 0500, deepest first (a child sorts after its parent), then the tree itself."""
    chain: list[tuple[str, int]] = []
    try:
        for entry in reversed(manifest.entries):
            if entry.kind != folder_manifest.KIND_DIRECTORY:
                continue
            names = entry.path.split("/")
            child = os.open(names[-1], _DIR_FLAGS, dir_fd=_descend(top, chain, names[:-1]))
            try:
                os.fchmod(child, 0o500)
            finally:
                os.close(child)
    finally:
        _close_all(chain)
    os.fchmod(top, 0o500)
