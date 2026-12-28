"""Remote result transfer primitives: manifest, bounded streaming, bundle checks.

Everything a remote machine reports is untrusted evidence.  This module has no
authority of its own: it normalizes the adapter's ResultManifest, streams bytes
into a controller-opened file under a hard cap, parses a bundle header with a
fixed bound, and imports a verified bundle into a create-only quarantine ref
through the hardened Git environment.  Acceptance, integration and publication
remain with the controller's normal gates.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from .environment_contracts import canonical_json_bytes
from .errors import ConductorError
from .scope import scope_matches
from .gitops import GitCoordinator, RepositoryConfigurationRefused, is_full_commit_sha

MANIFEST_SCHEMA_VERSION = "1.0"
MAX_PACKET_BYTES = 1_048_576
MAX_BUNDLE_BYTES = 134_217_728
MAX_BUNDLE_HEADER_BYTES = 16_384
QUARANTINE_REF_PREFIX = "refs/forgecommand/quarantine/"
MAX_SYMLINK_TARGET_BYTES = 4096


def _is_git_metadata_name(part: str) -> bool:
    """A path component that names (or, on case-folding or 8.3 filesystems, can alias) Git's own metadata directory."""
    folded = part.casefold().rstrip(" .")
    return folded in {".git", "git~1"}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_REFNAME = re.compile(r"refs/[A-Za-z0-9._/-]{1,200}")
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")
_FORMAT_LENGTH = {"sha1": 40, "sha256": 64}

# Stable, plain-language rejection codes (also the contract for result show).
REJECTION_MESSAGES = {
    "DIGEST_MISMATCH": "the bytes received do not match the digest the remote machine declared",
    "TRUNCATED": "fewer bytes arrived than the remote machine declared",
    "OVERSIZE": "more bytes arrived than the remote machine declared or than the controller allows",
    "BUNDLE_HEADER": "the bundle header is not the single-ref, single-prerequisite form the controller accepts",
    "BUNDLE_VERIFY": "git could not verify the bundle against the recorded base commit",
    "IMPORT_FAILED": "git refused to import the bundle objects",
    "QUARANTINE_REF_CONFLICT": "the quarantine ref already points at different content",
    "ANCESTRY": "the candidate is not exactly one non-merge commit directly on the recorded base",
    "TREE_MISMATCH": "the candidate tree does not equal the tree the remote machine declared",
    "SCOPE_MISMATCH": "the files the candidate changed are not exactly the files the result packet lists",
    "OUT_OF_SCOPE": "the candidate changes a path outside the task's write scope",
    "GITLINK": "the candidate adds or changes a submodule link, which is never accepted",
    "UNSAFE_SYMLINK": "the candidate adds a symlink whose target escapes the repository",
    "PACKET_INVALID": "the result packet is not valid for this attempt",
    "PACKET_MANIFEST_MISMATCH": "the result packet and the artifact manifest disagree about whether code changed",
    "LOCAL_TREE_MISMATCH": "the controller could not reproduce the exact remote tree locally",
    "CONFLICTING_DIGEST": "the remote machine described a different result than the one already recorded",
    "GIT_TIMEOUT": "a local Git step did not finish within its time limit",
    "LOCAL_IO": "a local file or process operation failed while checking the artifact",
}


class TransferRejected(ConductorError):
    """Artifact failed a deterministic check; the row is REJECTED with this code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{REJECTION_MESSAGES.get(code, code)}{': ' + detail if detail else ''}")


class TransferOversize(TransferRejected):
    def __init__(self, detail: str = "") -> None:
        super().__init__("OVERSIZE", detail)


def _safe_text(value: object) -> str | None:
    if isinstance(value, str) and _SAFE_ID.fullmatch(value):
        return value
    return None


def _bounded_int(value: object, low: int, high: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None
    return value


@dataclass(frozen=True)
class ResultManifest:
    """What a remote machine says it holds for one finished runner.

    ``bundle_*``, ``candidate_sha`` and ``tree_sha`` are all present for a
    changed result and all absent for a packet-only result (no code change).
    """

    dispatch_id: str
    source_runner_id: str
    source_worktree_id: str
    packet_sha256: str
    packet_bytes: int
    base_sha: str
    object_format: str = "sha1"
    bundle_sha256: str | None = None
    bundle_bytes: int | None = None
    candidate_sha: str | None = None
    tree_sha: str | None = None
    schema_version: str = MANIFEST_SCHEMA_VERSION

    @property
    def has_bundle(self) -> bool:
        return self.bundle_sha256 is not None

    @property
    def artifact_sha256(self) -> str:
        """Identity of the transferred artifact: the bundle, else the packet."""
        return self.bundle_sha256 or self.packet_sha256

    @property
    def artifact_bytes(self) -> int:
        return int(self.bundle_bytes) if self.has_bundle else self.packet_bytes

    def canonical(self) -> dict[str, Any]:
        return {
            "kind": "ResultManifest", "schema_version": self.schema_version, "dispatch_id": self.dispatch_id,
            "source_runner_id": self.source_runner_id, "source_worktree_id": self.source_worktree_id,
            "packet_sha256": self.packet_sha256, "packet_bytes": self.packet_bytes, "base_sha": self.base_sha,
            "object_format": self.object_format, "bundle_sha256": self.bundle_sha256,
            "bundle_bytes": self.bundle_bytes, "candidate_sha": self.candidate_sha, "tree_sha": self.tree_sha,
        }

    @property
    def digest(self) -> str:
        """The EXITED evidence digest: sha256 of the canonical ResultManifest."""
        return hashlib.sha256(canonical_json_bytes(self.canonical())).hexdigest()

    def normalized(self) -> "ResultManifest | None":
        """Adapter output is untrusted: anything not exactly shaped is UNKNOWN (None)."""
        return normalize_result_manifest(self)


def normalize_result_manifest(value: object) -> ResultManifest | None:
    if not isinstance(value, ResultManifest):
        return None
    try:
        dispatch_id, runner_id, worktree_id = _safe_text(value.dispatch_id), _safe_text(value.source_runner_id), _safe_text(value.source_worktree_id)
        packet_bytes = _bounded_int(value.packet_bytes, 1, MAX_PACKET_BYTES)
        fmt = value.object_format
        if None in (dispatch_id, runner_id, worktree_id, packet_bytes) or fmt not in _FORMAT_LENGTH:
            return None
        if value.schema_version != MANIFEST_SCHEMA_VERSION:
            return None
        if not isinstance(value.packet_sha256, str) or not _SHA256.fullmatch(value.packet_sha256):
            return None
        length = _FORMAT_LENGTH[fmt]
        if not is_full_commit_sha(value.base_sha) or len(value.base_sha) != length:
            return None
        present = [value.bundle_sha256, value.bundle_bytes, value.candidate_sha, value.tree_sha]
        if all(item is None for item in present):
            return ResultManifest(
                str(dispatch_id), str(runner_id), str(worktree_id), value.packet_sha256, int(packet_bytes or 0),
                value.base_sha, fmt,
            )
        if any(item is None for item in present):
            return None
        bundle_bytes = _bounded_int(value.bundle_bytes, 1, 1 << 40)  # the controller cap is applied at request time
        if (
            bundle_bytes is None or not isinstance(value.bundle_sha256, str) or not _SHA256.fullmatch(value.bundle_sha256)
            or not is_full_commit_sha(value.candidate_sha) or len(str(value.candidate_sha)) != length
            or not is_full_commit_sha(value.tree_sha) or len(str(value.tree_sha)) != length
            or value.candidate_sha == value.base_sha
        ):
            return None
        return ResultManifest(
            str(dispatch_id), str(runner_id), str(worktree_id), value.packet_sha256, int(packet_bytes or 0),
            value.base_sha, fmt, value.bundle_sha256, bundle_bytes, value.candidate_sha, value.tree_sha,
        )
    except (AttributeError, TypeError, ValueError):
        return None


class CappedSink:
    """File-like sink that refuses to accept more than ``cap`` bytes in total."""

    def __init__(self, handle: BinaryIO, cap: int) -> None:
        self._handle, self._cap, self.written = handle, cap, 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        chunk = bytes(data)
        if self.written + len(chunk) > self._cap:
            raise TransferOversize(f"the stream exceeded {self._cap} bytes")
        self._handle.write(chunk)
        self.written += len(chunk)
        return len(chunk)

    def flush(self) -> None:
        self._handle.flush()


def transfer_directory(runtime_dir: Path, transfer_id: str) -> Path:
    """The controller-owned directory for one transfer (0700, no symlinks)."""
    base = runtime_dir / "result-transfers"
    if base.is_symlink():
        raise ConductorError("result transfer storage is a symlink; refusing to use it")
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(base, 0o700)
    return base / transfer_id


def open_transfer_dir(runtime_dir: Path, transfer_id: str) -> int:
    """Create (if needed) and open the transfer directory without following symlinks."""
    path = transfer_directory(runtime_dir, transfer_id)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ConductorError("result transfer directory is unsafe (symlink or not a directory)") from exc
    os.fchmod(fd, 0o700)
    return fd


def discard_partials(directory_fd: int) -> list[str]:
    removed: list[str] = []
    for name in os.listdir(directory_fd):
        if name.endswith(".partial"):
            os.unlink(name, dir_fd=directory_fd)
            removed.append(name)
    return removed


def stream_artifact(
    directory_fd: int, name: str, fetch, *, expected_bytes: int, expected_sha256: str,
) -> None:
    """Stream into ``<name>.partial`` (O_EXCL|O_NOFOLLOW), verify, fsync, atomically rename.

    ``fetch(sink)`` writes the artifact through a byte-capped sink.  The cap is
    the declared size, so a stream that is too long is OVERSIZE and one that is
    too short is TRUNCATED; neither is ever renamed into place.
    """
    partial = f"{name}.partial"
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
    keep = False
    try:
        with os.fdopen(fd, "wb") as handle:
            sink = CappedSink(handle, expected_bytes)
            fetch(sink)
            handle.flush()
            os.fsync(handle.fileno())
            received = sink.written
        if received < expected_bytes:
            raise TransferRejected("TRUNCATED", f"received {received} of {expected_bytes} bytes")
        digest = _file_sha256(directory_fd, partial)
        if digest != expected_sha256:
            raise TransferRejected("DIGEST_MISMATCH", f"received sha256 {digest}")
        os.replace(partial, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
        keep = True
    finally:
        if not keep:
            try:
                os.unlink(partial, dir_fd=directory_fd)
            except FileNotFoundError:
                pass


def _file_sha256(directory_fd: int, name: str) -> str:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ConductorError("result transfer artifact is not a regular file")
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verified_artifact_path(directory_fd: int, directory: Path, name: str, *, expected_bytes: int, expected_sha256: str) -> Path | None:
    """Return the artifact path only if it is present, regular, and still matches its digest."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != expected_bytes:
            return None
    try:
        if _file_sha256(directory_fd, name) != expected_sha256:
            return None
    except OSError:
        return None
    return directory / name


@dataclass(frozen=True)
class BundleHeader:
    version: int
    object_format: str
    prerequisites: tuple[str, ...]
    refs: tuple[tuple[str, str], ...]


def parse_bundle_header(path: Path) -> BundleHeader:
    """Bounded parse of a git bundle header (v2/v3); anything unusual is rejected."""
    with open(path, "rb") as handle:
        head = handle.read(MAX_BUNDLE_HEADER_BYTES + 1)
    if len(head) > MAX_BUNDLE_HEADER_BYTES and b"\n\n" not in head[:MAX_BUNDLE_HEADER_BYTES]:
        raise TransferRejected("BUNDLE_HEADER", "header exceeds the controller bound")
    marker = head.find(b"\n\n")
    if marker < 0:
        raise TransferRejected("BUNDLE_HEADER", "header is not terminated")
    try:
        lines = head[:marker].decode("ascii").split("\n")
    except UnicodeDecodeError as exc:
        raise TransferRejected("BUNDLE_HEADER", "header is not ASCII") from exc
    if not lines or any(not line or "\x00" in line or "\r" in line for line in lines) or len(lines) > 16:
        raise TransferRejected("BUNDLE_HEADER", "header has an unexpected shape")
    version = {"# v2 git bundle": 2, "# v3 git bundle": 3}.get(lines[0])
    if version is None:
        raise TransferRejected("BUNDLE_HEADER", "unsupported bundle version")
    object_format, prerequisites, refs = "sha1", [], []
    for line in lines[1:]:
        if line.startswith("@"):
            if version != 3:
                raise TransferRejected("BUNDLE_HEADER", "capabilities require a v3 bundle")
            name, _, value = line[1:].partition("=")
            if name == "object-format" and value in _FORMAT_LENGTH:
                object_format = value
            else:  # includes @filter=... (partial bundles) and every unknown capability
                raise TransferRejected("BUNDLE_HEADER", f"unsupported bundle capability {name!r}")
        elif line.startswith("-"):
            prerequisites.append(line[1:].split(" ", 1)[0])
        else:
            sha, _, ref = line.partition(" ")
            if not _REFNAME.fullmatch(ref) or ".." in ref or ref.endswith(("/", ".lock")):
                raise TransferRejected("BUNDLE_HEADER", "bundle reference name is not accepted")
            refs.append((sha, ref))
    length = _FORMAT_LENGTH[object_format]
    if any(not is_full_commit_sha(item) or len(item) != length for item in (*prerequisites, *(sha for sha, _ in refs))):
        raise TransferRejected("BUNDLE_HEADER", "bundle object ids do not match its object format")
    return BundleHeader(version, object_format, tuple(prerequisites), tuple(refs))


def safe_quarantine_ref(attempt_id: str) -> str:
    candidate = attempt_id
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", candidate):
        candidate = "h-" + hashlib.sha256(attempt_id.encode("utf-8")).hexdigest()[:40]
    return QUARANTINE_REF_PREFIX + candidate


@dataclass(frozen=True)
class QuarantineEvidence:
    quarantine_ref: str
    candidate_sha: str
    tree_sha: str
    changed_files: tuple[str, ...]


class QuarantineImporter:
    """All Git work on untrusted remote objects; every call is hardened (F-019)."""

    IMPORT_CONFIG = ("transfer.fsckObjects=true", "fetch.fsckObjects=true", "receive.fsckObjects=true")

    def __init__(self, git: GitCoordinator) -> None:
        self.git = git

    def _run(self, repo: Path, *args: str, check: bool = False, config: tuple[str, ...] = ()) -> "subprocess.CompletedProcess[bytes]":
        try:
            return self.git._run_hardened(repo, *args, check=check, extra_config=config, timeout=300)
        except RepositoryConfigurationRefused as exc:
            # Recorded as a refused transfer (FR-17), with the finalization words: the remote result is never checked out here.
            raise TransferRejected(
                "LOCAL_TREE_MISMATCH", "candidate finalization refuses repository executable Git configuration: " + ", ".join(exc.names),
            ) from exc

    def object_format(self, repo: Path) -> str:
        completed = self._run(repo, "rev-parse", "--show-object-format")
        return completed.stdout.decode("ascii", errors="replace").strip() if completed.returncode == 0 else "sha1"

    def verify_bundle(self, repo: Path, bundle: Path) -> None:
        completed = self._run(repo, "bundle", "verify", "-q", "--", str(bundle))
        if completed.returncode != 0:
            raise TransferRejected("BUNDLE_VERIFY", completed.stderr.decode("utf-8", errors="replace")[-300:].strip())

    def _ref_value(self, repo: Path, ref: str) -> str | None:
        completed = self._run(repo, "rev-parse", "--verify", "-q", f"{ref}^{{commit}}")
        return completed.stdout.decode().strip() if completed.returncode == 0 else None

    def import_to_quarantine(self, repo: Path, bundle: Path, *, source_ref: str, quarantine_ref: str, candidate_sha: str) -> None:
        """Create-only import: never touches branches, HEAD, or the index."""
        existing = self._ref_value(repo, quarantine_ref)
        if existing is not None and existing != candidate_sha:
            raise TransferRejected("QUARANTINE_REF_CONFLICT", quarantine_ref)
        completed = self._run(
            repo, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--no-auto-gc", "--",
            str(bundle), f"{source_ref}:{quarantine_ref}", config=self.IMPORT_CONFIG,
        )
        if completed.returncode != 0:
            raise TransferRejected("IMPORT_FAILED", completed.stderr.decode("utf-8", errors="replace")[-300:].strip())
        if self._ref_value(repo, quarantine_ref) != candidate_sha:
            raise TransferRejected("IMPORT_FAILED", "imported ref does not equal the declared candidate")

    def check_candidate(
        self, repo: Path, *, base_sha: str, candidate_sha: str, tree_sha: str, packet_files: list[str],
        allowed_scope: list[str], quarantine_ref: str,
    ) -> QuarantineEvidence:
        """Ancestry, tree, scope, gitlink and symlink checks on quarantined objects."""
        lineage = self._run(repo, "rev-list", "--parents", f"{base_sha}..{candidate_sha}")
        if lineage.returncode != 0:
            raise TransferRejected("ANCESTRY", "candidate history is unreadable")
        rows = [line.split() for line in lineage.stdout.decode().splitlines() if line.strip()]
        if len(rows) != 1 or rows[0] != [candidate_sha, base_sha]:
            raise TransferRejected("ANCESTRY", f"{len(rows)} commits between base and candidate")
        tree = self._run(repo, "rev-parse", "--verify", f"{candidate_sha}^{{tree}}")
        if tree.returncode != 0 or tree.stdout.decode().strip() != tree_sha:
            raise TransferRejected("TREE_MISMATCH")
        raw = self._run(repo, "diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-abbrev", "--no-ext-diff", base_sha, candidate_sha)
        if raw.returncode != 0:
            raise TransferRejected("ANCESTRY", "candidate diff is unreadable")
        entries = raw.stdout.split(b"\0")
        if entries and entries[-1] == b"":
            entries.pop()
        if len(entries) % 2:
            raise TransferRejected("SCOPE_MISMATCH", "diff output is malformed")
        changed: list[str] = []
        for header, path_bytes in zip(entries[0::2], entries[1::2]):
            fields = header.decode("ascii", errors="replace").lstrip(":").split()
            if len(fields) != 5:
                raise TransferRejected("SCOPE_MISMATCH", "diff output is malformed")
            old_mode, new_mode, _, new_sha, _ = fields
            try:
                path = path_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise TransferRejected("SCOPE_MISMATCH", "path is not UTF-8") from exc
            parts = Path(path).parts
            if (
                not path or path.startswith("/") or ".." in parts or any(part.lower() == ".git" for part in parts)
                or "\x00" in path
            ):
                raise TransferRejected("OUT_OF_SCOPE", path)
            if "160000" in (old_mode, new_mode):
                raise TransferRejected("GITLINK", path)
            if new_mode == "120000":
                # Size first: a symlink blob is a path, so anything over 4096 bytes is refused without reading it (FR-17).
                size = self._run(repo, "cat-file", "-s", new_sha)
                try:
                    blob_size = int(size.stdout.decode("ascii").strip()) if size.returncode == 0 else -1
                except ValueError:
                    blob_size = -1
                if not 0 <= blob_size <= MAX_SYMLINK_TARGET_BYTES:
                    raise TransferRejected("UNSAFE_SYMLINK", path)
                blob = self._run(repo, "cat-file", "blob", new_sha)
                target = blob.stdout.decode("utf-8", errors="replace")
                target_parts = Path(target).parts
                if (blob.returncode != 0 or not target or target.startswith("/") or ".." in target_parts or len(target) > MAX_SYMLINK_TARGET_BYTES
                        or "\x00" in target or any(_is_git_metadata_name(part) for part in target_parts)):
                    raise TransferRejected("UNSAFE_SYMLINK", path)
            changed.append(path)
        outside = [path for path in changed if not any(scope_matches(path, pattern) for pattern in allowed_scope)]
        if outside:
            raise TransferRejected("OUT_OF_SCOPE", ", ".join(sorted(outside)[:5]))
        if sorted(changed) != sorted(packet_files):
            raise TransferRejected("SCOPE_MISMATCH", "candidate files differ from the packet's changed_files")
        return QuarantineEvidence(quarantine_ref, candidate_sha, tree_sha, tuple(changed))


# --- read-only projection (CLI) ---------------------------------------------

def read_transfer_rows(connection: sqlite3.Connection, attempt_id: str) -> list[dict[str, Any]]:
    connection.row_factory = sqlite3.Row
    rows = connection.execute("SELECT * FROM result_transfers WHERE attempt_id=? ORDER BY requested_at,transfer_id", (attempt_id,)).fetchall()
    result: list[dict[str, Any]] = []
    for row in rows:
        events = connection.execute(
            "SELECT sequence_id,event_type,state,detail_json,actor,recorded_at FROM result_transfer_events WHERE transfer_id=? ORDER BY sequence_id",
            (row["transfer_id"],),
        ).fetchall()
        item = dict(row)
        item["events"] = [dict(event) for event in events]
        if item.get("rejection_code"):
            item["rejection_explanation"] = REJECTION_MESSAGES.get(item["rejection_code"], item["rejection_code"])
        result.append(item)
    return result
