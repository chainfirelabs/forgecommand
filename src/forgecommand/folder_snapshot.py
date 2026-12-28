"""RC-F1: the controller's read-only copy of a shared folder for a step on another machine.

``cut`` opens each granted directory with ``directory_grants.open_directory`` and walks it one name at a time by descriptor, never following a link.  Names, paths and kinds are
judged by the shared codec (``folder_manifest``).  Each file is hashed while it is read, and the bytes that were hashed are the bytes written to a private body file, so the
manifest describes the staged bytes even if the live folder changes during the walk.  The staged ``folders`` input is one codec frame per grant, joined in grant order; each
frame carries its own length, so the worker can split them.

``prepare_remote`` is the dispatcher's whole decision for a remote step that carries shared folders: it sends nothing, and stops the step with plain words, unless every
grant allows remote use, the machine receives folders, a grant that needs memory storage goes to a machine that reports memory, and no snapshot is over a limit or left
anything out.  ``record_copy_sent`` and ``record_bytes_served`` write the copy's audit rows (R2-S1).
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import sqlite3
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, Callable, Mapping, Sequence

from . import directory_grants, folder_manifest, worker_protocol
from .errors import ConductorError

MAX_TOTAL_BYTES = 64 * 1024 * 1024       # file bytes of one step's folders input, all grants together
MAX_ENTRIES = 5000                       # files and directories of one step's folders input, all grants together (the worker's FrameLimits.max_entries)
MAX_FILE_BYTES = 8 * 1024 * 1024         # one file
FRAME_OVERHEAD = folder_manifest.LENGTH_BYTES + folder_manifest.MAX_MANIFEST_BYTES      # the most one grant's frame adds to its file bytes
MAX_FOLDERS_INPUT_BYTES = MAX_TOTAL_BYTES + directory_grants.MAX_LIVE * FRAME_OVERHEAD
STAGING_DIRECTORY = "folder-staging"
CHUNK = 1024 * 1024
COPY_SENT = "FOLDER_COPY_SENT"
BYTES_SERVED = "FOLDER_COPY_BYTES_SERVED"
COPY_REMOVED = "FOLDER_COPY_REMOVED"
COPY_UNCONFIRMED = "FOLDER_COPY_UNCONFIRMED"
COPY_WRITTEN_OFF = "FOLDER_COPY_WRITTEN_OFF"
COPY_REMOVED_LATE = "FOLDER_COPY_REMOVED_LATE"
COPY_REPORTED = "FOLDER_COPY_REPORTED"      # (RC-F2e: what a machine's report says it holds; a note on the copy, never a state)
COPY_CLOSED = "FOLDER_COPY_CLOSED"     # a never_placed tombstone: the copy was listed and never written, so the row closes with no copy to remove
COPY_NOT_SENT = "FOLDER_COPY_NOT_SENT"     # (RC-F1d) the job ended before any byte of its folders input was served, so no copy can be on the machine
HEARTBEAT_EXPIRY_SECONDS = worker_protocol.LEASE_SECONDS      # a lease runs this long after the last heartbeat
CONFIRMATION_WINDOW_SECONDS = HEARTBEAT_EXPIRY_SECONDS + worker_protocol.REPORT_INTERVAL_SECONDS      # the job's end, plus one more report, before a copy is called unconfirmed
PARTIAL_OK = False      # (no grant column carries partial_ok yet: every snapshot is frozen with false, so any omission keeps the step on this machine)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_KIND_WORDS = {"link": ("link", "links"), "device": ("device file", "device files"), "fifo": ("named pipe", "named pipes"), "socket": ("socket", "sockets"),
               "mount": ("mounted filesystem", "mounted filesystems"), "name": ("name that breaks the naming rules", "names that break the naming rules"),
               "case": ("name that differs from another only by letter case", "names that differ from another only by letter case")}
_LIMIT_WORDS = {"bytes": f"more than {MAX_TOTAL_BYTES // (1024 * 1024)} MiB of files", "entries": f"more than {MAX_ENTRIES:,} files and folders",
                "file": f"a file larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB"}
SNAPSHOT_KEYS = ("grant_id", "name", "mount", "manifest_digest", "files", "bytes", "omitted", "partial_ok", "require_memory")


class FolderSnapshotError(ConductorError):
    """The folder could not be read for a copy (a file it cannot open, or a folder that changed under the walk); the message names the folder and never a raw entry name."""


@dataclass(frozen=True)
class Snapshot:
    grant_id: str
    name: str
    mount: str
    manifest_digest: str
    files: int
    bytes: int
    omitted: Mapping[str, int]
    require_memory: bool
    over_limit: str | None = None
    shown: tuple[str, ...] = ()
    raw: bytes = field(default=b"", repr=False)

    def packet_entry(self) -> dict[str, Any]:
        return {"grant_id": self.grant_id, "name": self.name, "mount": self.mount, "manifest_digest": self.manifest_digest, "files": self.files, "bytes": self.bytes,
                "omitted": dict(self.omitted), "partial_ok": PARTIAL_OK, "require_memory": self.require_memory}


class _Budget:
    def __init__(self) -> None:
        self.entries = 0
        self.bytes = 0
        self.over: str | None = None


def folder_label(item: Mapping[str, Any]) -> str:
    return str(item.get("name") or item["grant_id"])[:directory_grants.MAX_NAME]


def staging_path(runtime_dir: str | Path, dispatch_id: str) -> Path:
    if not dispatch_id or "/" in dispatch_id or dispatch_id in (".", ".."):
        raise ConductorError("The step has no usable dispatch id, so its shared folders were not copied.")
    return Path(runtime_dir) / STAGING_DIRECTORY / f"{dispatch_id}.folders"


class _Walk:
    def __init__(self, label: str, budget: _Budget, body: BinaryIO) -> None:
        self.label = label
        self.budget = budget
        self.body = body
        self.entries: list[folder_manifest.FolderEntry] = []
        self.written: list[str] = []
        self.omitted = dict.fromkeys(folder_manifest.OMITTED_KINDS, 0)
        self.refused: list[bytes | str] = []

    def changed(self) -> FolderSnapshotError:
        return FolderSnapshotError(f"The shared folder {self.label} changed while the controller was copying it, so the step was not started. Try the step again.")

    def walk(self, descriptor: int, prefix: tuple[str, ...], device: int) -> None:
        with os.scandir(descriptor) as listing:
            raw = [os.fsencode(item.name) for item in listing]
        screened = folder_manifest.screen_names(raw)
        self.omitted["name"] += len(screened.refused)
        self.omitted["case"] += len(screened.collided)
        self.refused.extend(screened.refused)
        self.refused.extend(screened.collided)
        children: list[tuple[bytes, str, os.stat_result]] = []
        for name in screened.accepted:
            try:
                info = os.lstat(name, dir_fd=descriptor)
            except FileNotFoundError:
                continue
            key = name.encode("utf-8") + (b"/" if stat.S_ISDIR(info.st_mode) else b"")
            children.append((key, name, info))
        children.sort(key=lambda child: child[0])      # (a directory sorts as name + "/", so files are read in the manifest's byte order of full paths)
        for _key, name, info in children:
            if self.budget.over:
                return
            parts = (*prefix, name)
            path = "/".join(parts)
            if len(parts) > folder_manifest.MAX_DEPTH or len(path.encode("utf-8")) > folder_manifest.MAX_PATH_BYTES:
                self.omitted["name"] += 1
                self.refused.append(path)
                continue
            mode = info.st_mode
            if stat.S_ISLNK(mode):
                self.omitted["link"] += 1
            elif stat.S_ISDIR(mode):
                if info.st_dev != device:
                    self.omitted["mount"] += 1
                    continue
                self._count_entry()
                if self.budget.over:
                    return
                self._directory(descriptor, name, info, parts, path, device)
            elif stat.S_ISREG(mode):
                self._count_entry()
                if self.budget.over:
                    return
                self._file(descriptor, name, info, path)
            elif stat.S_ISFIFO(mode):
                self.omitted["fifo"] += 1
            elif stat.S_ISSOCK(mode):
                self.omitted["socket"] += 1
            else:
                self.omitted["device"] += 1

    def _count_entry(self) -> None:
        self.budget.entries += 1
        if self.budget.entries > MAX_ENTRIES:
            self.budget.over = "entries"

    def _open(self, descriptor: int, name: str, flags: int, info: os.stat_result) -> int:
        try:
            opened = os.open(name, flags, dir_fd=descriptor)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                raise FolderSnapshotError(f"The shared folder {self.label} has a file or folder the controller cannot read, so the step was not started. "
                                          "Fix its permissions, or run the step on this machine.") from None
            raise self.changed() from None
        now = os.fstat(opened)
        if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino) or stat.S_IFMT(now.st_mode) != stat.S_IFMT(info.st_mode):
            os.close(opened)
            raise self.changed()
        return opened

    def _directory(self, descriptor: int, name: str, info: os.stat_result, parts: tuple[str, ...], path: str, device: int) -> None:
        child = self._open(descriptor, name, _DIR_FLAGS, info)
        try:
            self.entries.append(folder_manifest.dir_entry(path))
            self.walk(child, parts, device)
        finally:
            os.close(child)

    def _file(self, descriptor: int, name: str, info: os.stat_result, path: str) -> None:
        opened = self._open(descriptor, name, _FILE_FLAGS, info)
        digest = hashlib.sha256()
        size = 0
        try:
            while True:
                chunk = os.read(opened, min(CHUNK, MAX_FILE_BYTES + 1 - size))
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_FILE_BYTES:
                    self.budget.over = "file"
                    return
                digest.update(chunk)
                self.body.write(chunk)
        finally:
            os.close(opened)
        self.budget.bytes += size
        if self.budget.bytes > MAX_TOTAL_BYTES:
            self.budget.over = "bytes"
            return
        self.entries.append(folder_manifest.FolderEntry(path, folder_manifest.KIND_FILE, size, digest.hexdigest()))
        self.written.append(path)


def cut(frozen: Sequence[Mapping[str, Any]], target: Path, identities: Mapping[str, tuple[int, int]] | None = None) -> list[Snapshot]:
    """Walk every frozen grant in order and write the joined frames to ``target`` (0600, through a private temporary file and a rename).  A snapshot over a limit stops the
    walk and is returned with ``over_limit`` set and nothing staged.  ``identities`` maps a grant id to the (device, inode) the recheck saw; a folder that is now another one
    raises ``FolderSnapshotError``."""
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    body_path = target.with_name(target.name + ".body")
    staged_path = target.with_name(target.name + ".part")
    for leftover in (body_path, staged_path, target):
        leftover.unlink(missing_ok=True)
    budget = _Budget()
    snapshots: list[Snapshot] = []
    ranges: list[tuple[int, int]] = []
    try:
        with open(os.open(body_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), "wb") as body:
            for item in frozen:
                label = folder_label(item)
                walk = _Walk(label, budget, body)
                start = body.tell()
                try:
                    descriptor = directory_grants.open_directory(str(item["path"]))
                except directory_grants.DirectoryGrantError:
                    raise walk.changed() from None
                try:
                    root = os.fstat(descriptor)
                    if identities is not None and identities.get(str(item["grant_id"])) not in (None, (int(root.st_dev), int(root.st_ino))):
                        raise walk.changed()
                    walk.walk(descriptor, (), root.st_dev)
                finally:
                    os.close(descriptor)
                common = {"grant_id": str(item["grant_id"]), "name": label, "mount": str(item["mount"]), "require_memory": item.get("require_memory") is True}
                if budget.over:
                    snapshots.append(Snapshot(manifest_digest="", files=0, bytes=0, omitted=walk.omitted, over_limit=budget.over, **common))
                    body_path.unlink(missing_ok=True)
                    return snapshots
                raw = folder_manifest.encode_manifest(walk.entries, walk.omitted)
                listed = [entry.path for entry in walk.entries if entry.kind == folder_manifest.KIND_FILE]
                if sorted(listed, key=lambda text: text.encode("utf-8")) != walk.written or listed != walk.written:
                    raise walk.changed()
                files = len(listed)
                total = sum(entry.size or 0 for entry in walk.entries if entry.kind == folder_manifest.KIND_FILE)
                snapshots.append(Snapshot(manifest_digest=folder_manifest.manifest_digest(raw), files=files, bytes=total, omitted=walk.omitted,
                                          shown=folder_manifest.shown_names(walk.refused), raw=raw, **common))
                ranges.append((start, body.tell() - start))
        with open(body_path, "rb") as body, open(os.open(staged_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), "wb") as staged:
            for snapshot, (start, length) in zip(snapshots, ranges):
                staged.write(len(snapshot.raw).to_bytes(folder_manifest.LENGTH_BYTES, "big") + snapshot.raw)
                body.seek(start)
                left = length
                while left:
                    chunk = body.read(min(CHUNK, left))
                    if not chunk:
                        raise FolderSnapshotError("The controller's own staging copy of a shared folder ended early, so the step was not started. Try the step again.")
                    staged.write(chunk)
                    left -= len(chunk)
            staged.flush()
            os.fsync(staged.fileno())
        os.replace(staged_path, target)
        return snapshots
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    finally:
        body_path.unlink(missing_ok=True)
        staged_path.unlink(missing_ok=True)


def _count_words(omitted: Mapping[str, int]) -> str:
    parts = [f"{count} {_KIND_WORDS[kind][0 if count == 1 else 1]}" for kind, count in sorted(omitted.items()) if count]
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def refusal_words(snapshot: Snapshot) -> str | None:
    """The words that keep a step on this machine because of this snapshot, or ``None`` when it may be sent."""
    if snapshot.over_limit:
        return (f"The shared folder {snapshot.name} holds {_LIMIT_WORDS[snapshot.over_limit]}, more than a step can take to another machine, "
                "so this step waits for this machine.")
    if folder_manifest.allows_sending(snapshot.omitted, partial_ok=PARTIAL_OK):
        return None
    words = f"The shared folder {snapshot.name} has {_count_words(snapshot.omitted)}, which can't be copied to another machine, so this step waits for this machine."
    if snapshot.shown:
        words += " Names left out, escaped: " + ", ".join(snapshot.shown) + "."
    return words


def prepare_remote(packet: Mapping[str, Any], *, machine_id: str, machine_name: str | None, receives_folders: Callable[[str], bool] | None,
                   storage_of: Callable[[str], str | None] | None, recheck: Callable[[], Sequence[directory_grants.GrantMount]], target: Path) -> list[dict[str, Any]]:
    """The ``directory_snapshots`` of a remote step (``[]`` when it carries no shared folder), with the joined frames staged at ``target``; or a stop with plain words."""
    frozen = directory_grants.frozen_mounts(packet)
    if not frozen:
        return []
    if not all(item.get("remote_ok") is True for item in frozen) or receives_folders is None or not receives_folders(machine_id):
        directory_grants.refuse_unsupported(packet, "on another machine", machine_name)
    mounts = recheck()
    needs_memory = [item for item in frozen if item.get("require_memory") is True]
    if needs_memory and (storage_of is None or storage_of(machine_id) != "memory"):
        raise directory_grants.DirectoryGrantUnavailable(str(needs_memory[0]["grant_id"]), f"The shared folder {folder_label(needs_memory[0])} may only be copied into memory, and "
                                                         f"{(machine_name or 'the other machine')[:60]} does not say it keeps copies in memory, so this step waits for this machine.",
                                                         kind="runtime")
    snapshots = cut(frozen, target, {mount.grant_id: (int(mount.dev), int(mount.ino)) for mount in mounts})
    for snapshot in snapshots:
        words = refusal_words(snapshot)
        if words:
            target.unlink(missing_ok=True)
            raise directory_grants.DirectoryGrantUnavailable(snapshot.grant_id, words, kind="runtime")
    return [snapshot.packet_entry() for snapshot in snapshots]


def check_staged(path: Path, snapshots: Sequence[Mapping[str, Any]]) -> None:
    """Before the staged file becomes a job's input: one frame per snapshot, in order, each manifest matching its digest and counts, and nothing after the last frame."""
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as staged:
        size = os.fstat(staged.fileno()).st_size
        if size > MAX_FOLDERS_INPUT_BYTES:
            raise ConductorError("The staged copy of the step's shared folders is larger than a machine accepts, so the step was not started.")
        offset = 0
        for snapshot in snapshots:
            staged.seek(offset)
            length = folder_manifest.read_manifest_length(staged.read(folder_manifest.LENGTH_BYTES))
            manifest = folder_manifest.decode_manifest(staged.read(length), expected_digest=str(snapshot["manifest_digest"]))
            files = [entry for entry in manifest.entries if entry.kind == folder_manifest.KIND_FILE]
            total = sum(entry.size or 0 for entry in files)
            if len(files) != snapshot["files"] or total != snapshot["bytes"]:
                raise ConductorError("The staged copy of a shared folder does not match the step, so the step was not started. Try the step again.")
            offset += folder_manifest.LENGTH_BYTES + length + total
        if offset != size:
            raise ConductorError("The staged copy of the step's shared folders does not match the step, so the step was not started. Try the step again.")


def move_staged(source: Path, target: Path, snapshots: Sequence[Mapping[str, Any]]) -> None:
    check_staged(source, snapshots)
    os.replace(source, target)
    os.chmod(target, 0o600)


def drop_staged(runtime_dir: str | Path, dispatch_id: str) -> None:
    with contextlib.suppress(OSError, ConductorError):
        staging_path(runtime_dir, dispatch_id).unlink(missing_ok=True)


# ---- the copy's audit rows (R2-S1)
def _stored_snapshots(connection: sqlite3.Connection, attempt_id: Any) -> list[dict[str, Any]]:
    row = connection.execute("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone() if attempt_id else None
    if row is None or not row[0]:
        return []
    try:
        value = json.loads(row[0]).get("directory_snapshots")
    except (TypeError, ValueError, AttributeError):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def _row_exists(connection: sqlite3.Connection, event: str, key: Mapping[str, str]) -> bool:
    return connection.execute(
        "SELECT 1 FROM audit_events WHERE event_type=? AND dispatch_id=? AND machine_id=? AND json_extract(details_json,'$.grant_id')=? "
        "AND json_extract(details_json,'$.manifest_digest')=? LIMIT 1", (event, key["job_id"], key["machine_id"], key["grant_id"], key["manifest_digest"])).fetchone() is not None


def still_allowed(connection: sqlite3.Connection, snapshots: Sequence[Mapping[str, Any]], roots: Sequence[str] | None) -> bool:
    """The second recheck, at handover: each grant still live, still allowed for remote use, and still under a configured root.  Unknown roots fail closed."""
    if not roots:
        return False
    for snapshot in snapshots:
        row = connection.execute("SELECT * FROM project_path_grants WHERE grant_id=?", (str(snapshot.get("grant_id")),)).fetchone()
        if row is None or row["revoked_at"] or not row["remote_ok"] or directory_grants.root_of(str(row["path"]), roots) is None:
            return False
    return True


def record_copy_sent(db: Any, connection: sqlite3.Connection, job: Mapping[str, Any], machine_id: str, *, roots: Sequence[str] | None, storage_expected: str | None,
                     task_id: str | None = None) -> bool:
    """Inside the transaction that sets the job GRANTED.  Returns False and writes nothing when the second recheck fails, and the caller then releases the job.  The recheck
    also fails when a folder may only be copied into memory and ``storage_expected`` is not ``memory``: the machine may have reported disk after the claim, and saying
    nothing counts as disk.  Otherwise writes one ``FOLDER_COPY_SENT`` row per snapshot of the stored packet, keyed (grant_id, job_id, machine_id, manifest_digest), never twice."""
    snapshots = _stored_snapshots(connection, job["attempt_id"])
    if not snapshots:
        return True
    if not still_allowed(connection, snapshots, roots):
        return False
    if storage_expected != "memory" and any(snapshot.get("require_memory") is True for snapshot in snapshots):
        return False
    from . import __version__
    for snapshot in snapshots:
        key = {"grant_id": str(snapshot["grant_id"]), "job_id": str(job["job_id"]), "machine_id": machine_id, "manifest_digest": str(snapshot["manifest_digest"])}
        if _row_exists(connection, COPY_SENT, key):
            continue
        db.audit(connection, actor="controller", event_type=COPY_SENT, reason="a copy of a shared folder may now be on another machine", controller_version=__version__,
                 policy_version=directory_grants.POLICY, task_id=task_id, attempt_id=str(job["attempt_id"]),
                 details={**key, "files": snapshot.get("files"), "bytes": snapshot.get("bytes"), "storage_expected": storage_expected, "state": "SENT"},
                 correlation={"machine_id": machine_id, "dispatch_id": str(job["job_id"]), "outcome_class": "PENDING"})
    return True


def record_bytes_served(db: Any, job_id: str, machine_id: str) -> int:
    """The first chunk of a job's ``folders`` input is about to be handed to the transport (``emit_input`` calls this before it, RC-F1e): one ``FOLDER_COPY_BYTES_SERVED`` row
    per snapshot, once only.  Returns the served rows written.  In the same transaction, a copy the sweep has already closed as ``FOLDER_COPY_NOT_SENT`` (its job ended first) gets
    one ``FOLDER_COPY_UNCONFIRMED`` row, since bytes may now reach the machine; once that row is written the copy is no longer NOT_SENT, so a second call adds nothing."""
    from . import __version__
    written = 0
    with db.transaction() as connection:
        job = connection.execute("SELECT job_id,attempt_id FROM worker_jobs WHERE job_id=?", (job_id,)).fetchone()
        if job is None:
            return 0
        for snapshot in _stored_snapshots(connection, job["attempt_id"]):
            key = {"grant_id": str(snapshot["grant_id"]), "job_id": job_id, "machine_id": machine_id, "manifest_digest": str(snapshot["manifest_digest"])}
            current = copy_state(connection, key)
            if current is not None and current["state"] == "NOT_SENT":
                _write_row(db, connection, COPY_UNCONFIRMED, key, current, actor="controller",
                           reason="bytes of this copy were sent after its job ended, so the machine may hold it", extra={"cause": "served_after_end"})
            if _row_exists(connection, BYTES_SERVED, key):
                continue
            db.audit(connection, actor="controller", event_type=BYTES_SERVED, reason="the first byte of a shared folder's copy was sent to another machine",
                     controller_version=__version__, policy_version=directory_grants.POLICY, attempt_id=str(job["attempt_id"]), details=key,
                     correlation={"machine_id": machine_id, "dispatch_id": job_id, "outcome_class": "SUCCEEDED"})
            written += 1
    return written


# ---- what the controller keeps once the machine drops the copy (R2-S3, R2-S4, items 7 and 8)
_STATE_OF = {COPY_SENT: "SENT", COPY_REMOVED: "REMOVED", COPY_UNCONFIRMED: "UNCONFIRMED", COPY_WRITTEN_OFF: "WRITTEN_OFF", COPY_REMOVED_LATE: "REMOVED_LATE", COPY_CLOSED: "CLOSED",
             COPY_NOT_SENT: "NOT_SENT"}
_LATER_EVENTS = tuple(event for event in _STATE_OF if event != COPY_SENT)      # (a report note is not in this list, so a reported copy is still marked unconfirmed)
_COPY_EVENTS = (*_STATE_OF, COPY_REPORTED)
_DONE = frozenset({"REMOVED", "REMOVED_LATE", "CLOSED", "NOT_SENT"})      # (nothing more to learn about the copy)
# Every worker_jobs state the schema allows (migration 056's CHECK) except OFFERED, GRANTED and ACCEPTED.  WorkerService.input_file serves an input only in GRANTED or ACCEPTED, and
# the state trigger never moves a job from these back to one of those, so once a job is in one of these no new download of its folders input can start.
_ENDED_JOB_STATES = ("FINISHED", "STOPPED", "WITHDRAWN", "SILENT")
_KEY_FIELDS = ("grant_id", "job_id", "machine_id", "manifest_digest")


def _fold(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One entry per copy, in the order its first row was written.  The latest row sets ``state``; storage, files and bytes keep the latest value any row gave."""
    copies: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in rows:
        details = json.loads(row["details_json"])
        entry = copies.setdefault(tuple(details.get(name) for name in _KEY_FIELDS), {**{name: details.get(name) for name in _KEY_FIELDS},
                                                                                     "state": None, "files": None, "bytes": None, "storage_expected": None, "storage": None,
                                                                                     "present": False, "reported_state": None, "placed_at": None})
        for name in ("files", "bytes", "storage_expected", "storage"):
            if details.get(name) is not None:
                entry[name] = details[name]
        if row["event_type"] == COPY_REPORTED:
            entry.update(present=True, reported_state=details.get("reported_state"), placed_at=details.get("placed_at"))
            continue
        entry["state"] = _STATE_OF[row["event_type"]]
        entry["audit_id"] = row["audit_id"]
    for entry in copies.values():
        entry["storage_differs"] = bool(entry["storage"] and entry["storage_expected"] and entry["storage"] != entry["storage_expected"])
    return list(copies.values())


def copy_state(connection: sqlite3.Connection, key: Mapping[str, str]) -> dict[str, Any] | None:
    """The copy ``key`` (grant_id, job_id, machine_id, manifest_digest) as its latest audit row leaves it, or None when no copy was ever sent under that key."""
    marks = ",".join("?" for _ in _COPY_EVENTS)
    rows = connection.execute(
        f"SELECT audit_id,event_type,details_json FROM audit_events WHERE event_type IN ({marks}) AND dispatch_id=? AND machine_id=? AND json_extract(details_json,'$.grant_id')=? "
        "AND json_extract(details_json,'$.manifest_digest')=? ORDER BY audit_id", (*_COPY_EVENTS, key["job_id"], key["machine_id"], key["grant_id"], key["manifest_digest"])).fetchall()
    found = _fold(rows)
    return found[0] if found else None


def copies_for(connection: sqlite3.Connection, machine_id: str | None = None, grant_id: str | None = None) -> list[dict[str, Any]]:
    """Every copy sent, oldest first, optionally for one machine or one grant.  Each entry has the key, ``state`` (SENT, REMOVED, UNCONFIRMED, WRITTEN_OFF, REMOVED_LATE, CLOSED or NOT_SENT),
    ``storage_expected``, ``storage`` (None until the machine says), ``storage_differs`` (True when both are known and differ), ``files`` and ``bytes``.  ``present`` is True once a machine report has listed the copy, with that report's
    ``reported_state`` (live, held or removing) and ``placed_at``; it stays True after a report stops listing it, since only a tombstone proves a copy gone."""
    marks = ",".join("?" for _ in _COPY_EVENTS)
    where, values = [f"event_type IN ({marks})"], list(_COPY_EVENTS)
    if machine_id is not None:
        where.append("machine_id=?")
        values.append(machine_id)
    if grant_id is not None:
        where.append("json_extract(details_json,'$.grant_id')=?")
        values.append(grant_id)
    return _fold(connection.execute(f"SELECT audit_id,event_type,details_json FROM audit_events WHERE {' AND '.join(where)} ORDER BY audit_id", values).fetchall())


def _write_row(db: Any, connection: sqlite3.Connection, event: str, key: Mapping[str, str], current: Mapping[str, Any], *, actor: str, reason: str,
               extra: Mapping[str, Any] | None = None) -> None:
    from . import __version__
    job = connection.execute("SELECT attempt_id FROM worker_jobs WHERE job_id=?", (key["job_id"],)).fetchone()
    details = {name: key[name] for name in _KEY_FIELDS}
    details.update({"state": _STATE_OF.get(event, current["state"]), "state_before": current["state"], "files": current["files"], "bytes": current["bytes"],
                    "storage_expected": current["storage_expected"], "storage": current["storage"], **(extra or {})})
    details["storage_differs"] = bool(details["storage"] and details["storage_expected"] and details["storage"] != details["storage_expected"])
    db.audit(connection, actor=actor, event_type=event, reason=reason, controller_version=__version__, policy_version=directory_grants.POLICY,
             attempt_id=None if job is None or not job[0] else str(job[0]), details=details,
             correlation={"machine_id": key["machine_id"], "dispatch_id": key["job_id"], "outcome_class": "SUCCEEDED" if event in (COPY_REMOVED, COPY_REMOVED_LATE, COPY_CLOSED, COPY_NOT_SENT) else "PENDING"})


def record_tombstone(db: Any, connection: sqlite3.Connection, machine_id: str, job_id: str, entry: Mapping[str, Any]) -> str | None:
    """Inside the route's transaction, for one tombstone a heartbeat, finish or stopped notice carried.  Each (grant_id, job_id, manifest_digest) is recorded once: ``removed`` writes
    ``FOLDER_COPY_REMOVED`` (``FOLDER_COPY_REMOVED_LATE`` when the row was UNCONFIRMED or WRITTEN_OFF), ``never_placed`` writes ``FOLDER_COPY_CLOSED``, a copy that never existed.
    Returns the event written, or None when the tombstone is a resend, names a copy the controller never sent, or has an outcome it does not know.  The route acks it either way."""
    key = {"grant_id": str(entry["grant_id"]), "job_id": job_id, "machine_id": machine_id, "manifest_digest": str(entry["manifest_digest"])}
    current = copy_state(connection, key)
    if current is None or current["state"] in _DONE:
        return None
    if entry.get("outcome") == "never_placed":
        _write_row(db, connection, COPY_CLOSED, key, current, actor="controller", reason="the machine never placed this copy, so nothing was removed",
                   extra={"outcome": "never_placed", "storage": None, "reported_at": entry.get("at")})
        return COPY_CLOSED
    if entry.get("outcome") != "removed":
        return None
    event = COPY_REMOVED_LATE if current["state"] in ("UNCONFIRMED", "WRITTEN_OFF") else COPY_REMOVED
    _write_row(db, connection, event, key, current, actor="controller", reason="the machine says it removed this copy" + (" after it was marked unconfirmed" if event == COPY_REMOVED_LATE else ""),
               extra={"outcome": "removed", "storage": entry.get("storage"), "reported_at": entry.get("at")})
    return event


def record_reported(db: Any, connection: sqlite3.Connection, machine_id: str, entries: Sequence[Mapping[str, Any]]) -> tuple[int, int]:
    """Inside the report's transaction, note the copies a machine says it holds.  The key uses the machine that authenticated, never one named in the entry.  Returns
    ``(written, dropped)``: an entry that names no copy sent to this machine is dropped and stores nothing; a copy already removed or closed is skipped without being counted.
    A row is written only when the storage or the worker's state differs from the last note, or the copy was never reported.  The copy's state does not change, and a copy
    missing from a report gets no row; only a tombstone removes a copy."""
    written = dropped = 0
    for entry in entries:
        key = {"grant_id": str(entry["grant_id"]), "job_id": str(entry["job_id"]), "machine_id": machine_id, "manifest_digest": str(entry["manifest_digest"])}
        current = copy_state(connection, key)
        if current is None:
            dropped += 1
            continue
        if current["state"] in _DONE:
            continue
        if current["present"] and current["storage"] == entry["storage"] and current["reported_state"] == entry["state"]:
            continue
        _write_row(db, connection, COPY_REPORTED, key, current, actor="controller", reason="the machine's report lists this copy",
                   extra={"storage": entry["storage"], "reported_state": entry["state"], "placed_at": entry["placed_at"], "bytes": entry["bytes"]})
        written += 1
    return written, dropped


def write_off(db: Any, connection: sqlite3.Connection, key: Mapping[str, str], actor: str, reason: str) -> bool:
    """A person accepts that the copy may never be confirmed.  Audited with their name and words.  False (nothing written) for a copy that is unknown, already removed or closed,
    or already written off.  Who may call this is the caller's rule."""
    current = copy_state(connection, key)
    if current is None or current["state"] in _DONE or current["state"] == "WRITTEN_OFF":
        return False
    _write_row(db, connection, COPY_WRITTEN_OFF, key, current, actor=actor, reason=reason)
    return True


def record_pod_deleted(db: Any, connection: sqlite3.Connection, cluster_id: str, job_id: str) -> list[str]:
    """A pod's job ended with no notice and the cluster API now shows its Job and its pod gone.  A memory volume goes with its pod, so each copy of this job that is still open is
    closed as removed, with the proof ``pod_deleted`` (``FOLDER_COPY_REMOVED_LATE`` when it was already unconfirmed or written off).  Call it only after that check.  Returns the events."""
    written: list[str] = []
    for current in copies_for(connection, machine_id=cluster_id):
        if current["job_id"] != job_id or current["state"] in _DONE:
            continue
        event = COPY_REMOVED_LATE if current["state"] in ("UNCONFIRMED", "WRITTEN_OFF") else COPY_REMOVED
        key = {name: str(current[name]) for name in _KEY_FIELDS}
        _write_row(db, connection, event, key, current, actor="controller", reason="the cluster shows the pod gone, and a copy in a pod goes with it",
                   extra={"outcome": "removed", "proof": "pod_deleted"})
        written.append(event)
    return written


def write_off_copy(db: Any, key: Mapping[str, str], *, actor: str, is_admin: bool, reason: str) -> bool:
    """A person accepts that a copy may never be confirmed gone.  Only the person who allowed the shared folder, or an administrator, may; anyone else is refused and nothing is
    written.  The reason is required and is kept with the actor's name in the audit trail.  False for a copy that cannot be written off (unknown, already removed or written off)."""
    words = str(reason or "").strip()
    if not words:
        raise ConductorError("Say why the copy is being written off. Nothing was changed.")
    with db.transaction() as connection:
        owner = connection.execute("SELECT granted_by FROM project_path_grants WHERE grant_id=?", (key["grant_id"],)).fetchone()
        if not is_admin and (owner is None or str(owner[0]) != actor):
            raise ConductorError("Only the person who shared the folder, or an administrator, can write off its copy. Nothing was changed.")
        return write_off(db, connection, key, actor, words[:500])


def _moment(stamp: str | None) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _close_never_served(db: Any, connection: sqlite3.Connection, details: Mapping[str, Any]) -> bool:
    """Inside the sweep's transaction, for a SENT row whose job has ended: write ``FOLDER_COPY_NOT_SENT`` when no byte of the copy was ever served.  True when the row is closed
    (now or before).  False when its first byte was served, or a machine report has listed the copy, and the old path applies: a copy the machine says it holds is never closed
    here."""
    key = {name: str(details[name]) for name in _KEY_FIELDS}
    if _row_exists(connection, BYTES_SERVED, key):
        return False
    current = copy_state(connection, key)
    if current is not None and current["present"]:
        return False
    if current is not None and current["state"] == "SENT":
        _write_row(db, connection, COPY_NOT_SENT, key, current, actor="controller", reason="the job ended before any byte of this copy was sent, so the machine never had it",
                   extra={"cause": "never_served"})
    return True


def mark_unconfirmed(db: Any, now: datetime) -> list[dict[str, str]]:
    """The controller's sweep.  A copy still SENT whose job has ended on the controller, and whose first byte was never served (no ``FOLDER_COPY_BYTES_SERVED`` row), closes at
    once as ``FOLDER_COPY_NOT_SENT``: no copy can be on the machine.  Any other copy still SENT whose job has ended becomes UNCONFIRMED once ``CONFIRMATION_WINDOW_SECONDS`` have
    passed since the end, or at once when the lease was lost (the job is SILENT).  Returns the keys marked UNCONFIRMED.  Each copy gets one such row: any later row for it takes it
    out of the search."""
    marks = ",".join("?" for _ in _LATER_EVENTS)
    states = ",".join("?" for _ in _ENDED_JOB_STATES)
    marked: list[dict[str, str]] = []
    with db.transaction() as connection:
        due = connection.execute(
            f"SELECT a.details_json,j.state,j.finished_at,j.stopped_at,j.silent_at FROM audit_events a JOIN worker_jobs j ON j.job_id=a.dispatch_id AND j.machine_id=a.machine_id "
            f"WHERE a.event_type=? AND j.state IN ({states}) AND NOT EXISTS (SELECT 1 FROM audit_events b WHERE b.dispatch_id=a.dispatch_id AND b.machine_id=a.machine_id "
            f"AND b.event_type IN ({marks}) AND json_extract(b.details_json,'$.grant_id')=json_extract(a.details_json,'$.grant_id') "
            "AND json_extract(b.details_json,'$.manifest_digest')=json_extract(a.details_json,'$.manifest_digest')) ORDER BY a.audit_id",
            (COPY_SENT, *_ENDED_JOB_STATES, *_LATER_EVENTS)).fetchall()
        for row in due:
            if _close_never_served(db, connection, json.loads(row["details_json"])):
                continue
            ended = max((moment for moment in (_moment(row[name]) for name in ("finished_at", "stopped_at", "silent_at") if row[name]) if moment is not None), default=None)
            lost = row["state"] == "SILENT"
            if not lost and (ended is None or now < ended + timedelta(seconds=CONFIRMATION_WINDOW_SECONDS)):
                continue
            details = json.loads(row["details_json"])
            key = {name: str(details[name]) for name in _KEY_FIELDS}
            current = copy_state(connection, key)
            if current is None or current["state"] != "SENT":
                continue
            _write_row(db, connection, COPY_UNCONFIRMED, key, current, actor="controller",
                       reason="the machine lost its lease on the job and has not said it removed the copy" if lost else "the job ended and the machine has not said it removed the copy",
                       extra={"cause": "lease_lost" if lost else "no_confirmation"})
            marked.append(key)
    return marked


def release_job(connection: sqlite3.Connection, job_id: str, stamp: str, state: str) -> None:
    """Release a job whose folder is no longer allowed at handover, through the access-removal stop record (never charged, its input refused with AccessRemoved)."""
    from .project_cache import ACCESS_RELEASE_PREFIX
    target = "WITHDRAWN" if state == "OFFERED" else "STOPPED"
    connection.execute(f"UPDATE worker_jobs SET state='{target}',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state=?",
                       (stamp, ACCESS_RELEASE_PREFIX + "a shared folder of the step was revoked or is no longer allowed on another machine", job_id, state))


__all__ = ["MAX_TOTAL_BYTES", "MAX_ENTRIES", "MAX_FILE_BYTES", "MAX_FOLDERS_INPUT_BYTES", "Snapshot", "FolderSnapshotError", "cut", "prepare_remote", "refusal_words",
           "staging_path", "check_staged", "move_staged", "drop_staged", "record_copy_sent", "record_bytes_served", "still_allowed", "release_job",
           "COPY_SENT", "COPY_REMOVED", "COPY_UNCONFIRMED", "COPY_WRITTEN_OFF", "COPY_REMOVED_LATE", "COPY_CLOSED", "COPY_NOT_SENT", "CONFIRMATION_WINDOW_SECONDS", "copy_state", "copies_for",
           "record_tombstone", "write_off", "mark_unconfirmed"]
