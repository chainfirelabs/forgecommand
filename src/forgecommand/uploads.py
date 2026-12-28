"""One file upload carried by an intent (FC-UPLOAD-INTENT W1).

A few state-changing actions read a file the person holds (a settings export, a manifest, a git bundle).  An intent request is small, so the file is sent first (``POST /api/v1/uploads``) and
staged here; the intent then names it (``upload_id`` and ``upload_sha256``).  This module is the one place that stages, resolves, consumes and sweeps those files.  The rules:

* **Staging is private and short-lived.**  A 0700 directory ``<runtime>/uploads/``; a file is written as ``<id>.part`` (created exclusively, never following a link, 0600, a running SHA-256, never more
  than one megabyte in memory), judged by its purpose's content check, then renamed to ``<id>`` with a 0600 sidecar ``<id>.json`` {account, session, purpose, size, sha256, name, created, expires}.
  The id is 128 random bits chosen here; the client's name is display text and never a path.  There is no database table: a restart sweeps everything and the person uploads again.
* **An upload is usable once, by its own account and session, for its declared purpose, before it expires.**  ``resolve`` re-reads the file and recomputes its SHA-256; a file that is missing,
  changed, linked, not ours or not private fails closed with one plain sentence that says nothing about which of those it was.
* **Spent by one successful confirm.**  ``consume`` deletes it; a refused confirm leaves it until it expires.
* **Bounded.**  Per person, per controller and by free disk; judged before any body byte is read (``admit``).
* **Content is never logged**; sizes and digests are.  Uploaded bytes are untrusted data: nothing here executes or imports them.

No provider, model or product name appears here.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import environment_contracts as contracts

LOG = logging.getLogger("forgecommand")

UPLOAD_DIRECTORY = "uploads"
EXPIRY_SECONDS = 3600                      # (D5) an upload that is not confirmed within an hour is removed
MAX_PER_PERSON = 8                         # staged uploads one person may hold
PERSON_BYTES_FACTOR = 2                    # a person may hold 2 x the largest limit of a purpose they may use
MAX_CONTROLLER_UPLOADS = 64
MAX_CONTROLLER_BYTES = 1024 ** 3           # all staged uploads of ordinary size, together
LARGE_UPLOAD_BYTES = 1024 * 1024           # above this an upload is "large" (a bundle): one at a time, controller-wide, beside the ordinary bytes
FREE_SPACE_RESERVE = 512 * 1024 ** 2       # free disk that must remain after an upload
SWEEP_PER_TICK = 200                       # entries one maintenance tick may remove
MAX_MEMORY_BYTES = 1024 * 1024             # the most a check or a consumer ever holds of one upload in memory
CHUNK_BYTES = 64 * 1024
NAME_CHARS = 200
SECONDS_PER_BYTE_FLOOR = 64 * 1024         # the slowest sender a body deadline allows: 64 KiB a second
DEADLINE_BASE_SECONDS = 10.0
DEADLINE_CAP_SECONDS = 3600.0
ID = re.compile(r"[0-9a-f]{32}")
SHA256 = re.compile(r"[0-9a-f]{64}")
_PART = re.compile(r"[0-9a-f]{32}\.part")
_DATA = re.compile(r"[0-9a-f]{32}")
_SIDECAR = re.compile(r"([0-9a-f]{32})\.json")
_SIDECAR_PART = re.compile(r"[0-9a-f]{32}\.json\.part")
SIDECAR_MAX_BYTES = 4096

UNAVAILABLE = "This upload is not available (expired, used, or not yours). Upload the file again."
NOT_ACCEPTED = ("This kind of upload is not accepted. Nothing was received. Use the page or command that needs the file, or the command line for this action.")
FULL_WORDS = ("The controller cannot keep another uploaded file right now (too many are waiting, or the disk is nearly full), so nothing was received. "
              "Wait a few minutes for the earlier ones to be used or to expire, then upload the file again.")


class UploadRefused(Exception):
    """A refusal in plain words.  ``kind`` is one of ``forbidden``, ``too_large``, ``invalid``, ``unavailable``; the route maps it to the matching answer.  Nothing is staged."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


class UploadUnavailable(Exception):
    """An upload that cannot be used (missing, expired, used, someone else's, a different purpose, changed or unsafe).  One sentence, always the same."""

    def __init__(self) -> None:
        super().__init__(UNAVAILABLE)


@dataclass(frozen=True)
class Purpose:
    """One registered use of an upload (the intent type that takes it), its size limit and the content check run on the staged bytes."""
    name: str
    limit: int
    check: Callable[[Path, int], None] | None = None


@dataclass
class Ticket:
    """A place reserved for one upload, taken before the body is read and given back when staging ends (either way)."""
    upload_id: str
    account: str
    session: str
    purpose: Purpose
    length: int
    released: bool = field(default=False, repr=False)


@dataclass(frozen=True)
class Resolved:
    """An upload the caller may use.  The bytes are read again (and re-checked) by ``read`` or ``open_verified``; this record is facts only."""
    upload_id: str
    purpose: str
    size: int
    sha256: str
    name: str
    account: str
    session: str
    path: Path


# ---------------------------------------------------------------------------------------------- content checks
def _read_staged(path: Path, limit: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit or info.st_size > MAX_MEMORY_BYTES:
            raise UploadRefused("too_large", "The file is larger than this kind of upload allows, so it was not kept. Send a smaller file.")
        return handle.read(MAX_MEMORY_BYTES + 1)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _value in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _refuse_constant(_name: str) -> None:
    raise ValueError("not a JSON number")


def json_object_check(*, bounded: bool) -> Callable[[Path, int], None]:
    """A strict JSON content check: UTF-8, one object, no duplicate keys, not nested deeper than the environment contracts allow.  ``bounded`` also applies the contract bounds on text length and
    list/object size (the manifests); settings and policy files keep their own, larger, shapes and are held to the depth rule only."""
    def check(path: Path, limit: int) -> None:
        words = "The file is not a single JSON object (valid UTF-8, no repeated names, not nested too deeply), so it was not kept. Check the file and upload it again."
        raw = _read_staged(path, limit)
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys, parse_constant=_refuse_constant)
            if not isinstance(value, dict):
                raise ValueError("not an object")
            if bounded:
                contracts._json_safe(value)  # noqa: SLF001 - same-package private reuse by the upload store (part 57 join)
            else:
                contracts._json_safe(value, max_text=limit, max_items=limit)  # noqa: SLF001 - same-package private reuse by the upload store (part 57 join)
        except (ValueError, UnicodeDecodeError, RecursionError, contracts.ConfigurationError):
            raise UploadRefused("invalid", words) from None
    return check


def text_file_check(path: Path, limit: int) -> None:
    """A content check for one plain-text file (``skills.add``): valid UTF-8, not empty, no NUL byte.  Whether it is a good skill is judged by the skill store's own checks at preview."""
    raw = _read_staged(path, limit)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise UploadRefused("invalid", "The file is not UTF-8 text, so it was not kept. A skill's SKILL.md is a plain text file: save it as UTF-8 and upload it again.") from None
    if not text.strip():
        raise UploadRefused("invalid", "The file is empty, so it was not kept. Choose the SKILL.md file that holds the skill's instructions and upload it again.")
    if "\x00" in text:
        raise UploadRefused("invalid", "The file holds binary data (a NUL byte), so it was not kept. A skill's SKILL.md is a plain text file: choose that file and upload it again.")


_MANIFEST_LIMIT = contracts.MAX_BYTES            # 256 KiB
_BOUNDED_JSON = json_object_check(bounded=True)
_FREE_JSON = json_object_check(bounded=False)

PURPOSES: dict[str, Purpose] = {item.name: item for item in (
    *(Purpose(name, _MANIFEST_LIMIT, _BOUNDED_JSON) for name in ("fleet.import", "machine.import", "endpoint.import", "qualification.record", "qualification.supersede",
                                                                   "benchmark.target.import", "adapter.register")),
    Purpose("settings.import", 1024 * 1024, _FREE_JSON),
    Purpose("skills.add", 256 * 1024, text_file_check),      # PX-1e: ONE SKILL.md; the skill store's own package checks run at preview
)}

_TEST_PURPOSES: dict[str, Purpose] = {}


def register_test_purpose(purpose: Purpose) -> None:
    """TEST ONLY: add a purpose so a test can prove the whole path before any consumer exists.  A purpose is still refused at stage unless an intent of that name exists and the person could submit it."""
    _TEST_PURPOSES[purpose.name] = purpose


def unregister_test_purpose(name: str) -> None:
    _TEST_PURPOSES.pop(name, None)


def purpose_named(name: Any) -> Purpose | None:
    """The registered purpose of that name, or ``None``."""
    if not isinstance(name, str):
        return None
    return PURPOSES.get(name) or _TEST_PURPOSES.get(name)


def deadline_seconds(length: int, limit: int | None = None) -> float:
    """How long a body of the DECLARED ``length`` may take: a short fixed floor plus the time at the slowest sender allowed (64 KiB a second), never more than the purpose's own
    maximum (the time its full limit would take) and never more than an hour.  A tiny declared body that stops sending therefore holds its place only briefly."""
    most = DEADLINE_CAP_SECONDS if limit is None else min(DEADLINE_CAP_SECONDS, DEADLINE_BASE_SECONDS + limit / SECONDS_PER_BYTE_FLOOR)
    return min(most, DEADLINE_BASE_SECONDS + max(0, length) / SECONDS_PER_BYTE_FLOOR)


def is_large(purpose_name: Any, size: int) -> bool:
    """Whether a staged upload counts as large (one at a time, controller-wide): by its recorded purpose's registered limit, never by how many bytes it happens to hold.
    A purpose that is no longer registered falls back to the size, so an upload is never left uncounted."""
    purpose = purpose_named(purpose_name)
    return purpose.limit > LARGE_UPLOAD_BYTES if purpose is not None else size > LARGE_UPLOAD_BYTES


def envelope_digest(intent: str, target: str, upload_id: str, upload_sha256: str, size: int, params: Mapping[str, Any], base: Mapping[str, Any]) -> str:
    """The one plan digest of an intent that carries a file: SHA-256 of a canonical envelope that binds the intent type, the target, the upload's id, digest and size, every parameter that is applied
    and the base state (versions and digests) the change was computed against.  Change any one of them between preview and confirm and the digest differs."""
    body = {"envelope": 1, "intent": intent, "target": target, "upload_id": upload_id, "upload_sha256": upload_sha256, "size": int(size), "params": dict(params), "base": dict(base)}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()


def clean_name(raw: str | None) -> str:
    """A display name: printable text of at most 200 characters; anything else becomes an empty name.  It is never used as a path."""
    if not isinstance(raw, str):
        return ""
    text = "".join(ch for ch in raw if ch.isprintable() and ch not in "/\\")[:NAME_CHARS].strip()
    return text


def _iso(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


# ---------------------------------------------------------------------------------------------- the store
class Uploads:
    """The staging store under one runtime directory.  Use ``for_runtime`` so every request and the maintenance sweep share one instance (and one quota ledger)."""

    def __init__(self, runtime_dir: str | Path, *, clock: Callable[[], float] = time.time, disk_free: Callable[[str], int] | None = None) -> None:
        self._runtime = Path(runtime_dir)
        self._clock = clock
        self._disk_free = disk_free or (lambda path: shutil.disk_usage(path).free)
        self._lock = threading.Lock()
        self._tickets: dict[str, Ticket] = {}
        self._uid = os.geteuid()

    # ---- the directory
    @property
    def directory(self) -> Path:
        return self._runtime / UPLOAD_DIRECTORY

    def _ensure_directory(self) -> Path:
        """The private directory, created with its mode set (not left to the umask) and checked every time: a link, a non-directory or a directory of another user is refused."""
        path = self.directory
        self._runtime.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(path, 0o700)
            os.chmod(path, 0o700)
        except FileExistsError:
            pass
        info = os.lstat(path)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self._uid:
            raise UploadRefused("unavailable", "The controller's upload folder is not safe to use, so nothing was received. Ask whoever looks after this machine to check it.")
        if info.st_mode & 0o077:
            os.chmod(path, 0o700)
        return path

    # ---- quota and admission
    def admit(self, *, account: str, session: str, purpose: Purpose, length: int, largest_for_person: int | None = None) -> Ticket:
        """Judged before any body byte is read: how much, the person's and the controller's staging quota, and free disk.  Reserves the place; give it back with ``release``.

        ``largest_for_person`` is the largest limit among the purposes this person may use (the person's byte quota is twice that); it defaults to this purpose's own limit."""
        if length < 1:
            raise UploadRefused("invalid", "The file is empty, so there is nothing to upload. Choose a file that has content.")
        if length > purpose.limit:
            raise UploadRefused("too_large", f"The file is {length} bytes, more than the {purpose.limit} bytes this kind of upload accepts, so nothing was received. Send a smaller file.")
        directory = self._ensure_directory()
        large = purpose.limit > LARGE_UPLOAD_BYTES
        person_bytes = PERSON_BYTES_FACTOR * max(largest_for_person or 0, purpose.limit)
        with self._lock:
            staged = self._staged(directory)
            pending = list(self._tickets.values())
            mine = [item for item in staged if item["account"] == account]
            count_mine = len(mine) + sum(1 for t in pending if t.account == account)
            bytes_mine = sum(item["size"] for item in mine) + sum(t.length for t in pending if t.account == account)
            everything = len(staged) + len(pending)
            ordinary = sum(item["size"] for item in staged if not is_large(item["purpose"], item["size"])) + sum(t.length for t in pending if t.purpose.limit <= LARGE_UPLOAD_BYTES)
            large_now = sum(1 for item in staged if is_large(item["purpose"], item["size"])) + sum(1 for t in pending if t.purpose.limit > LARGE_UPLOAD_BYTES)
            held = sum(item["size"] for item in staged) + sum(t.length for t in pending)
            if (count_mine >= MAX_PER_PERSON or bytes_mine + length > person_bytes or everything >= MAX_CONTROLLER_UPLOADS
                    or (not large and ordinary + length > MAX_CONTROLLER_BYTES) or (large and large_now >= 1)):
                raise UploadRefused("unavailable", FULL_WORDS)
            try:
                free = self._disk_free(str(directory))
            except OSError:
                raise UploadRefused("unavailable", FULL_WORDS) from None
            if free - held < length + FREE_SPACE_RESERVE:
                raise UploadRefused("unavailable", FULL_WORDS)
            ticket = Ticket(secrets.token_hex(16), account, session, purpose, length)
            self._tickets[ticket.upload_id] = ticket
        return ticket

    def release(self, ticket: Ticket) -> None:
        """Give the reserved place back.  Safe to call twice."""
        with self._lock:
            ticket.released = True
            self._tickets.pop(ticket.upload_id, None)

    # ---- stage
    def stage(self, ticket: Ticket, name: str | None, chunks: Iterable[bytes]) -> dict[str, Any]:
        """Write the body to ``<id>.part`` with a running SHA-256, run the purpose's content check, then rename and write the sidecar.  Any failure (short body, overrun, a sender that stops, a failed
        check) removes the partial file and raises; the reserved place is always given back."""
        directory = self._ensure_directory()
        part = directory / f"{ticket.upload_id}.part"
        final = directory / ticket.upload_id
        sidecar = directory / f"{ticket.upload_id}.json"
        sidecar_part = directory / f"{ticket.upload_id}.json.part"
        done = False
        try:
            digest = hashlib.sha256()
            total = 0
            descriptor = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.fchmod(descriptor, 0o600)      # (the umask can only remove bits; this makes the mode exact)
                for chunk in chunks:
                    total += len(chunk)
                    if total > ticket.length:
                        raise UploadRefused("invalid", "The body was longer than its Content-Length, so nothing was kept. Send exactly the file.")
                    digest.update(chunk)
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(descriptor, view):]
                if total != ticket.length:
                    raise UploadRefused("invalid", "The body ended before its Content-Length, so nothing was kept. Send the whole file.")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            if ticket.purpose.check is not None:
                ticket.purpose.check(part, ticket.purpose.limit)
            now = self._clock()
            record = {"upload_id": ticket.upload_id, "account": ticket.account, "session": ticket.session, "purpose": ticket.purpose.name, "size": total,
                      "sha256": digest.hexdigest(), "name": clean_name(name), "created": _iso(now), "expires": _iso(now + EXPIRY_SECONDS), "expires_epoch": int(now + EXPIRY_SECONDS)}
            os.rename(part, final)
            self._write_private(sidecar_part, json.dumps(record, sort_keys=True).encode("utf-8"))
            os.rename(sidecar_part, sidecar)
            self._sync_directory(directory)
            done = True
        finally:
            if not done:
                for leftover in (part, final, sidecar_part, sidecar):
                    self._unlink(leftover)
            self.release(ticket)
        return {"upload_id": record["upload_id"], "sha256": record["sha256"], "size": record["size"], "purpose": record["purpose"], "name": record["name"], "expires_at": record["expires"]}

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(descriptor, 0o600)
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _sync_directory(directory: Path) -> None:
        try:
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    @staticmethod
    def _unlink(path: Path) -> None:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError:
            LOG.warning("a staged upload file could not be removed")

    # ---- sidecars
    def _sidecar(self, directory: Path, upload_id: str) -> dict[str, Any] | None:
        """The sidecar record, or ``None`` when it is missing, linked, not ours, not private, oversized or not the record it should be."""
        try:
            descriptor = os.open(directory / f"{upload_id}.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return None
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self._uid or info.st_mode & 0o077 or info.st_size > SIDECAR_MAX_BYTES:
                return None
            try:
                record = json.loads(handle.read(SIDECAR_MAX_BYTES + 1).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return None
        if not isinstance(record, dict) or record.get("upload_id") != upload_id:
            return None
        if not all(isinstance(record.get(key), str) for key in ("account", "session", "purpose", "sha256", "name")) or not SHA256.fullmatch(record["sha256"]):
            return None
        size, expires = record.get("size"), record.get("expires_epoch")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0 or not isinstance(expires, int) or isinstance(expires, bool):
            return None
        return record

    def _staged(self, directory: Path) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        try:
            names = os.listdir(directory)
        except OSError:
            return out
        for name in names:
            match = _SIDECAR.fullmatch(name)
            if match:
                record = self._sidecar(directory, match.group(1))
                if record is not None:
                    out.append(record)
        return out

    # ---- resolve and consume
    def resolve(self, *, account: str, session: str, purpose: str, upload_id: Any, sha256: Any) -> Resolved:
        """The upload, only when it exists, has not expired, belongs to this account AND session, is for this purpose, and its bytes (read now) hash to both the sidecar's digest and ``sha256``.
        Anything else raises ``UploadUnavailable`` (one sentence).  The file must be a regular, private, unlinked file of this user."""
        if not isinstance(upload_id, str) or not ID.fullmatch(upload_id) or not isinstance(sha256, str) or not SHA256.fullmatch(sha256):
            raise UploadUnavailable()
        directory = self.directory
        record = self._sidecar(directory, upload_id)
        if record is None or record["expires_epoch"] <= self._clock():
            raise UploadUnavailable()
        if record["account"] != account or record["session"] != session or record["purpose"] != purpose or not account or not session:
            raise UploadUnavailable()
        if not (secrets.compare_digest(record["sha256"], sha256)):
            raise UploadUnavailable()
        path = directory / upload_id
        with self._open_checked(path, record["size"]) as handle:
            actual = self._hash(handle)
        if not secrets.compare_digest(actual, record["sha256"]):
            raise UploadUnavailable()
        return Resolved(upload_id, record["purpose"], record["size"], record["sha256"], record["name"], record["account"], record["session"], path)

    def describe(self, *, account: str, session: str, upload_id: Any) -> dict[str, Any] | None:
        """The recorded facts of one staged upload (id, purpose, size, SHA-256, display name) for the audit record of an intent, only for the account and session that staged it.  Reads the small sidecar
        only (no content, no hashing); ``None`` when it is not there or not theirs."""
        if not isinstance(upload_id, str) or not ID.fullmatch(upload_id):
            return None
        record = self._sidecar(self.directory, upload_id)
        if record is None or record["account"] != account or record["session"] != session:
            return None
        return {"upload_id": upload_id, "purpose": record["purpose"], "size": record["size"], "sha256": record["sha256"], "name": record["name"]}

    def _open_checked(self, path: Path, size: int) -> Any:
        """Open the staged file for reading after checking, on the open descriptor, that it is a regular, private, unlinked file of this user with the recorded size."""
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            raise UploadUnavailable() from None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self._uid or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size != size:
                raise UploadUnavailable()
        except BaseException:
            os.close(descriptor)
            raise
        return os.fdopen(descriptor, "rb")

    @staticmethod
    def _hash(handle: Any) -> str:
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(CHUNK_BYTES), b""):
            digest.update(chunk)
        return digest.hexdigest()

    def read(self, resolved: Resolved) -> bytes:
        """The staged bytes of an upload of at most one megabyte, re-checked against the recorded SHA-256 as they are read (a file that changed since ``resolve`` fails closed)."""
        if resolved.size > MAX_MEMORY_BYTES:
            raise UploadUnavailable()
        with self._open_checked(resolved.path, resolved.size) as handle:
            data = handle.read(MAX_MEMORY_BYTES + 1)
        if len(data) != resolved.size or not secrets.compare_digest(hashlib.sha256(data).hexdigest(), resolved.sha256):
            raise UploadUnavailable()
        return data

    def open_verified(self, resolved: Resolved) -> Any:
        """A binary file object over a staged upload of any size, opened only after a fresh pass proves its SHA-256 (for a consumer that streams, such as a bundle import).  The caller closes it."""
        handle = self._open_checked(resolved.path, resolved.size)
        try:
            if not secrets.compare_digest(self._hash(handle), resolved.sha256):
                raise UploadUnavailable()
            handle.seek(0)
        except BaseException:
            handle.close()
            raise
        return handle

    def consume(self, resolved: Resolved) -> bool:
        """Spend the upload after ONE successful confirm: delete the sidecar first (so it cannot be resolved again), then the file.  ``True`` when this call spent it."""
        directory = self.directory
        sidecar = directory / f"{resolved.upload_id}.json"
        try:
            os.unlink(sidecar)
        except FileNotFoundError:
            return False
        self._unlink(directory / resolved.upload_id)
        return True

    # ---- sweep
    def sweep_start(self) -> int:
        """At controller start (nothing is using the directory yet): every staged upload, partial file, orphan and expired one (D2: staging does not survive a restart; the person uploads again).  Returns how many uploads were removed."""
        return self._sweep(everything=True)

    def sweep_tick(self, *, live_session: Callable[[str], bool] | None = None) -> int:
        """In the maintenance tick: expired uploads, and those of a session that has ended (when ``live_session`` says so), at most ``SWEEP_PER_TICK`` entries per call."""
        return self._sweep(everything=False, live_session=live_session, limit=SWEEP_PER_TICK)

    def drop_session(self, session: str) -> int:
        """When a session ends: delete that session's uploads."""
        removed = 0
        directory = self.directory
        with self._lock:
            for record in self._staged(directory):
                if record["session"] == session:
                    removed += self._remove(directory, record["upload_id"])
        return removed

    def _remove(self, directory: Path, upload_id: str) -> int:
        removed = 0
        for path in (directory / f"{upload_id}.json", directory / upload_id, directory / f"{upload_id}.json.part", directory / f"{upload_id}.part"):
            try:
                os.unlink(path)
                removed += 1
            except FileNotFoundError:
                pass
            except OSError:
                LOG.warning("a staged upload file could not be removed")
        return removed

    def _sweep(self, *, everything: bool, live_session: Callable[[str], bool] | None = None, limit: int | None = None) -> int:
        directory = self.directory
        try:
            info = os.lstat(directory)
            names = sorted(os.listdir(directory))
        except OSError:
            return 0
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self._uid:
            return 0      # (never touch a directory that is not ours: nothing outside the staging folder is ever removed)
        removed = 0
        now = self._clock()
        with self._lock:
            held = set(self._tickets)
            names_set = set(names)
            for name in names:
                if limit is not None and removed >= limit:
                    break
                path = directory / name
                if _PART.fullmatch(name) or _SIDECAR_PART.fullmatch(name):
                    if everything or name.split(".")[0] not in held:
                        removed += self._remove_one(path)
                    continue
                side = _SIDECAR.fullmatch(name)
                if side:
                    upload_id = side.group(1)
                    record = self._sidecar(directory, upload_id)
                    if upload_id in held:
                        continue      # (still being staged)
                    unusable = everything or record is None or record["expires_epoch"] <= now or upload_id not in names_set      # (unreadable, expired, or its file is missing)
                    ended = record is not None and live_session is not None and not live_session(record["session"])
                    if unusable or ended:
                        removed += 1 if self._remove(directory, upload_id) else 0
                    continue
                if _DATA.fullmatch(name) and f"{name}.json" not in names_set and name not in held:
                    removed += self._remove_one(path)      # (a staged file with no sidecar: an orphan)
        return removed

    def _remove_one(self, path: Path) -> int:
        try:
            os.unlink(path)
            return 1
        except FileNotFoundError:
            return 0
        except OSError:
            LOG.warning("a staged upload file could not be removed")
            return 0

    def count(self) -> int:
        """How many uploads are staged (for tests and the sweep's report)."""
        return len(self._staged(self.directory))


_STORES: dict[str, Uploads] = {}
_STORES_LOCK = threading.Lock()


def for_runtime(runtime_dir: str | Path) -> Uploads:
    """The one store of a runtime directory, shared by the route, the intents and the maintenance sweep."""
    key = str(Path(runtime_dir).resolve())
    with _STORES_LOCK:
        store = _STORES.get(key)
        if store is None:
            store = _STORES[key] = Uploads(runtime_dir)
        return store


def forget_stores() -> None:
    """TEST ONLY: drop the shared stores (a test that makes a scratch runtime directory starts clean)."""
    with _STORES_LOCK:
        _STORES.clear()


def audit_details(account: str, purpose: str, size: int | None, sha256: str | None, outcome: str, upload_id: str | None = None) -> Mapping[str, Any]:
    """The facts one audit line holds about an upload: who, what for, how big, its digest, its id and what happened.  Never the content, and never the file's name."""
    return {"account_id": account, "purpose": purpose, "size": size, "sha256": sha256, "outcome": outcome, **({"upload_id": upload_id} if upload_id else {})}
