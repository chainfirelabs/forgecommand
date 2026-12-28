"""Lossy, local-only desktop presentation for durable audit signals.

This module deliberately has no Controller import and never changes SQLite.
Controller transactions create the signal; this reader may drop it.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import secrets
import signal
import sqlite3
import stat
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from .database import CURRENT_SCHEMA_VERSION

SCHEMA = "1.0"
EVENT_TYPE = "OPERATOR_PRESENTATION_EVENT"
REASON = "operator presentation condition"
MAX_DETAILS_BYTES = 2048
MAX_CURSOR_BYTES = 24 * 1024
MAX_RECENT = 256
BUCKET_CAPACITY = 10  # notifications delivered per window
BUCKET_WINDOW_SECONDS = 60.0
NOTIFY_SEND = "/usr/bin/notify-send"
MAX_IDENTITY_FIRST_CHARS = 262_144
_LOG = logging.getLogger("forgecommand")

_PAIRS = {
    ("APPROVAL", "WAITING_FOR_APPROVAL"),
    ("BLOCKED", "BLOCKED"),
    ("FAILURE", "FAILED_CHECK"),
    ("CAPABILITY_UNAVAILABLE", "SERVICE_OR_MODEL_UNAVAILABLE"),
    ("LOCAL_COMPLETION", "COMPLETED_NO_CHANGE"),
    ("LOCAL_COMPLETION", "READY_FOR_MANUAL_PUBLICATION"),
}
_KINDS = {"TASK_STATE", "ENVIRONMENT_EVENT", "CAPABILITY_AVAILABILITY", "PUBLICATION_STATE"}
_MESSAGES = {
    "WAITING_FOR_APPROVAL": ("ForgeCommand needs your approval", "Local work is waiting for a decision. Open ForgeCommand Needs attention for evidence and the next action."),
    "BLOCKED": ("ForgeCommand work is blocked", "Local work cannot continue. Open ForgeCommand Needs attention to see the reason and available action."),
    "FAILED_CHECK": ("ForgeCommand work needs attention", "A controller check or bounded repair stopped local work. Open ForgeCommand Needs attention for details."),
    "SERVICE_OR_MODEL_UNAVAILABLE": ("ForgeCommand capability is unavailable", "A configured local service or model cannot be used. Run forgecommand doctor or open Fleet and readiness."),
    "COMPLETED_NO_CHANGE": ("ForgeCommand work completed locally", "Checks completed with no accepted change to publish. Review the local result in ForgeCommand."),
    "READY_FOR_MANUAL_PUBLICATION": ("ForgeCommand change is ready locally", "The local change passed its gates and is not published. Open ForgeCommand for the manual publication steps."),
}


def canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def source_event_key(source_kind: str, source_id: str) -> str:
    if source_kind not in _KINDS or not isinstance(source_id, str) or not source_id:
        raise ValueError("invalid presentation source")
    return hashlib.sha256(canonical_bytes({"schema_version": SCHEMA, "source_kind": source_kind, "source_id": source_id})).hexdigest()


def presentation_details(category: str, condition: str, source_kind: str, source_id: str) -> dict[str, str]:
    if (category, condition) not in _PAIRS:
        raise ValueError("invalid presentation condition")
    return {"schema_version": SCHEMA, "category": category, "condition": condition,
            "source_kind": source_kind, "source_event_key": source_event_key(source_kind, source_id)}


def validate_event(details_json: str | bytes) -> dict[str, str] | None:
    # Bound text before UTF-8 materialization; malformed audit rows must not
    # force an unbounded allocation in the lossy presentation reader.
    if isinstance(details_json, str) and len(details_json) > MAX_DETAILS_BYTES:
        return None
    raw = details_json.encode("utf-8") if isinstance(details_json, str) else details_json
    if not isinstance(raw, bytes) or len(raw) > MAX_DETAILS_BYTES:
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(value, dict) or set(value) != {"schema_version", "category", "condition", "source_kind", "source_event_key"}:
        return None
    if value.get("schema_version") != SCHEMA or (value.get("category"), value.get("condition")) not in _PAIRS:
        return None
    key = value.get("source_event_key")
    if value.get("source_kind") not in _KINDS or not isinstance(key, str) or len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
        return None
    if canonical_bytes(value) != raw:
        return None
    return value


def render(details_json: str | bytes) -> tuple[str, str] | None:
    event = validate_event(details_json)
    if event is None:
        return None
    title, body = _MESSAGES[event["condition"]]
    if len(title.encode()) > 64 or len(body.encode()) > 240:
        return None
    return title, body


def _identity(path: Path, info: os.stat_result, version: int, first_digest: str) -> str:
    return hashlib.sha256(canonical_bytes({
        "database_path_digest": hashlib.sha256(str(path).encode("utf-8")).hexdigest(),
        "st_dev": info.st_dev, "st_ino": info.st_ino,
        "schema_version": version, "first_audit_digest": first_digest,
    })).hexdigest()


def _first_audit_digest(connection: sqlite3.Connection, first: tuple[Any, Any] | None) -> str:
    """Hash the first detail field in small SQL slices, never materializing it."""
    if first is None:
        return "EMPTY"
    audit_id, length = int(first[0]), first[1]
    if not isinstance(length, int) or length < 0 or length > MAX_IDENTITY_FIRST_CHARS:
        raise ValueError("presentation identity first audit is over bound")
    digest = hashlib.sha256()
    # Blob handles stream the stored UTF-8 bytes without subjecting the whole
    # value to SQLITE_LIMIT_LENGTH.  The stored audit value remains bounded
    # before we open it, and each read is at most 2KiB.
    try:
        blob = connection.blobopen("audit_events", "details_json", audit_id, readonly=True)
    except (AttributeError, sqlite3.Error) as exc:
        raise ValueError("presentation identity first audit is unreadable") from exc
    try:
        if len(blob) > MAX_IDENTITY_FIRST_CHARS * 4:
            raise ValueError("presentation identity first audit is over bound")
        while chunk := blob.read(2048):
            digest.update(chunk)
    finally:
        blob.close()
    return digest.hexdigest()


def _bounded_details(connection: sqlite3.Connection, audit_id: int) -> str | None:
    """Read a displayable detail through SQLite's blob API, never a row value."""
    try:
        blob = connection.blobopen("audit_events", "details_json", audit_id, readonly=True)
    except (AttributeError, sqlite3.Error) as exc:
        raise ValueError("presentation audit details are unreadable") from exc
    try:
        # SQLite length(text) is characters; Blob length is bytes, which is
        # the contract bound and remains safe for a later UTF-8 decode.
        if len(blob) > MAX_DETAILS_BYTES:
            return None
        raw = blob.read(MAX_DETAILS_BYTES + 1)
    finally:
        blob.close()
    if len(raw) > MAX_DETAILS_BYTES:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _snapshot(database_path: str | Path, after_audit_id: int, *, limit: int = 33) -> tuple[str, str, int, list[tuple[int, str, str | None]]]:
    """Return identity and the bounded audit page from one read-only snapshot."""
    if not isinstance(after_audit_id, int) or after_audit_id < 0 or not 1 <= limit <= 33:
        raise ValueError("invalid presentation audit bounds")
    path = Path(database_path).resolve()
    info = path.stat()
    uri = path.as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=3)
    try:
        connection.execute("PRAGMA query_only=1")
        connection.execute("BEGIN")
        # The pathname can be replaced after the pre-open stat (including by
        # an empty database).  The connection may then be reading a different
        # inode than the identity we are about to persist.  Reject rather
        # than treating either database as the other one's cursor authority.
        opened_info = path.stat()
        if (opened_info.st_dev, opened_info.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("presentation database changed while opening")
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version != CURRENT_SCHEMA_VERSION:
            raise ValueError("unsupported presentation database")
        maximum = int(connection.execute("SELECT COALESCE(MAX(audit_id),0) FROM audit_events").fetchone()[0])
        # `length()` does not materialize the text value.  Obtain this tiny
        # projection before enabling the strict per-value read limit.
        first = connection.execute(
            "SELECT audit_id,length(details_json) FROM audit_events ORDER BY audit_id LIMIT 1"
        ).fetchone()
        if hasattr(connection, "setlimit") and hasattr(sqlite3, "SQLITE_LIMIT_LENGTH"):
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4096)
        first_digest = _first_audit_digest(connection, first)
        # Do not project details_json into SQLite's row materializer: a
        # malicious historical audit value can exceed the strict connection
        # length limit before a CASE expression gets to discard it.  Read the
        # small values later through an explicitly bounded Blob handle.
        rows = list(connection.execute(
            "SELECT audit_id,event_type "
            "FROM audit_events WHERE audit_id>? ORDER BY audit_id LIMIT ?",
            (after_audit_id, limit),
        ))
        result_rows = [
            (int(row[0]), str(row[1]), _bounded_details(connection, int(row[0])))
            for row in rows
        ]
        connection.commit()
        return (_identity(path, info, version, first_digest), _identity(path, info, version, "EMPTY"),
                maximum, result_rows)
    finally:
        connection.close()


def read_events(database_path: str | Path, after_audit_id: int, *, limit: int = 33) -> tuple[int, list[tuple[int, str, str | None]]]:
    """Compatibility reader retaining the public bounded-result shape."""
    _identity_digest, _empty_identity, maximum, rows = _snapshot(database_path, after_audit_id, limit=limit)
    return maximum, rows


def database_identity_digest(database_path: str | Path) -> str:
    identity_digest, _empty_identity, _maximum, _rows = _snapshot(database_path, 0, limit=1)
    return identity_digest


class NotifySendBackend:
    def __init__(self, *, popen: Callable[..., Any] = subprocess.Popen): self.popen = popen
    @staticmethod
    def _open_verified() -> int | None:
        try:
            fd = os.open(NOTIFY_SEND, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if not (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_IXUSR and not info.st_mode & 0o022):
                os.close(fd); return None
            return fd
        except OSError:
            os.close(fd); return None
    def available(self) -> bool:
        fd = self._open_verified()
        if fd is None: return False
        os.close(fd); return True
    def send(self, title: str, body: str) -> bool:
        executable_fd = self._open_verified()
        if executable_fd is None: return False
        env = {key: value for key in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "LANG", "LC_ALL") if isinstance((value := os.environ.get(key)), str) and value and len(value) <= 1024}
        if not any(key in env for key in ("DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY")):
            os.close(executable_fd); return False
        try:
            child = self.popen([NOTIFY_SEND, "--app-name=ForgeCommand", "--urgency=normal", "--expire-time=10000", title, body],
                               executable=f"/proc/self/fd/{executable_fd}", pass_fds=(executable_fd,),
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               env=env, start_new_session=True)
            try: return child.wait(timeout=2) == 0
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGTERM)
                try: child.wait(timeout=.25)
                except subprocess.TimeoutExpired: os.killpg(child.pid, signal.SIGKILL); child.wait(timeout=.25)
                return False
        except (OSError, subprocess.SubprocessError): return False
        finally:
            os.close(executable_fd)


class DesktopNotificationPump:
    def __init__(self, database_path: str | Path, state_root: str | Path, *, backend: Any | None = None,
                 clock: Callable[[], float] = time.monotonic, logger: Any = _LOG):
        self.database_path, self.state_root = Path(database_path), Path(state_root)
        self.backend = backend or NotifySendBackend(); self.cursor_path = self.state_root / "notifications" / "desktop-v1.json"
        self._lock: int | None = None; self._directory: int | None = None
        self._clock, self._logger = clock, logger
        self._cursor_missing = False; self._failures = 0; self._next_poll_at = 0.0; self._last_warning_at = float("-inf")
        # FR-41: a token bucket bounds delivery over a window (not only per poll), so a burst of events cannot flood the desktop.
        self._tokens = float(BUCKET_CAPACITY); self._tokens_at = clock()

    def _take_token(self) -> bool:
        now = self._clock()
        self._tokens = min(float(BUCKET_CAPACITY), self._tokens + max(0.0, now - self._tokens_at) * BUCKET_CAPACITY / BUCKET_WINDOW_SECONDS)
        self._tokens_at = now
        if self._tokens < 1.0:
            return False
        self._tokens -= 1.0
        return True

    def _backoff(self) -> None:
        self._failures = min(self._failures + 1, 6)
        now = self._clock()
        self._next_poll_at = now + min(60.0, 2.0 ** self._failures)
        if now - self._last_warning_at >= 60.0:
            self._logger.warning("desktop presentation pump unavailable")
            self._last_warning_at = now

    @staticmethod
    def _open_directory(path: Path, *, create: bool) -> int:
        if not path.is_absolute(): raise ValueError("notification state root must be absolute")
        # O_PATH is sufficient for secure component-by-component traversal and
        # remains available inside systemd's ProtectSystem/ProtectHome mount
        # namespace. Opening the namespace root O_RDONLY is denied there even
        # though the explicitly writable state directory is accessible.
        flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        fd = os.open(path.anchor, flags)
        try:
            for part in path.parts[1:]:
                try:
                    child = os.open(part, flags, dir_fd=fd)
                except FileNotFoundError:
                    if not create: raise
                    os.mkdir(part, 0o700, dir_fd=fd)
                    child = os.open(part, flags, dir_fd=fd)
                os.close(fd); fd = child
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("notification directory is unsafe")
            return fd
        except Exception:
            os.close(fd); raise

    def initialize(self) -> bool:
        try:
            state_fd = self._open_directory(self.state_root, create=True)
            try:
                try: os.mkdir("notifications", 0o700, dir_fd=state_fd)
                except FileExistsError: pass
                self._directory = os.open("notifications", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=state_fd)
            finally:
                os.close(state_fd)
            info = os.fstat(self._directory)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077: self.close(); return False
            self._lock = os.open(".desktop-v1.lock", os.O_RDWR | os.O_NONBLOCK | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=self._directory)
            lock_info = os.fstat(self._lock)
            if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.getuid() or lock_info.st_mode & 0o077: self.close(); return False
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            digest, _empty_digest, maximum, _rows = _snapshot(self.database_path, 0, limit=1)
            cursor = self._cursor()
            if cursor is None and not self._cursor_missing:
                self.close(); return False
            if cursor is not None and cursor["database_identity_digest"] == digest and maximum >= cursor["last_audit_id"]:
                return True
            self._write_cursor({"schema_version": SCHEMA, "database_identity_digest": digest, "last_audit_id": maximum, "recent_source_event_keys": [], "updated_at": datetime.now(UTC).isoformat()}); return True
        except (OSError, ValueError, sqlite3.Error):
            self.close(); return False
    def _cursor(self) -> dict[str, Any] | None:
        self._cursor_missing = False
        if self._directory is None: return None
        try:
            fd = os.open("desktop-v1.json", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=self._directory)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > MAX_CURSOR_BYTES: return None
                raw = os.read(fd, MAX_CURSOR_BYTES + 1)
            finally: os.close(fd)
            if len(raw) > MAX_CURSOR_BYTES: return None
            value = json.loads(raw.decode())
            if set(value) != {"schema_version", "database_identity_digest", "last_audit_id", "recent_source_event_keys", "updated_at"}: return None
            if (value.get("schema_version") != SCHEMA or not isinstance(value.get("database_identity_digest"), str)
                    or len(value["database_identity_digest"]) != 64 or not isinstance(value.get("last_audit_id"), int)
                    or value["last_audit_id"] < 0 or not isinstance(value.get("recent_source_event_keys"), list)
                    or len(value["recent_source_event_keys"]) > MAX_RECENT
                    or len(set(value["recent_source_event_keys"])) != len(value["recent_source_event_keys"])
                    or any(not isinstance(key, str) or len(key) != 64 or any(c not in "0123456789abcdef" for c in key) for key in value["recent_source_event_keys"])
                    or not isinstance(value.get("updated_at"), str)):
                return None
            datetime.fromisoformat(value["updated_at"].replace("Z", "+00:00"))
            return value
        except FileNotFoundError:
            self._cursor_missing = True; return None
        except (OSError, ValueError, UnicodeDecodeError): return None
    def _write_cursor(self, value: dict[str, Any]) -> None:
        if self._directory is None: raise OSError("notification directory is unavailable")
        raw = canonical_bytes(value)
        if len(raw) > MAX_CURSOR_BYTES: raise ValueError("cursor exceeds bound")
        temporary = ".desktop-v1.tmp-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=self._directory)
        try:
            offset = 0
            while offset < len(raw):
                count = os.write(fd, raw[offset:])
                if count <= 0: raise OSError("short notification cursor write")
                offset += count
            os.fsync(fd)
        finally: os.close(fd)
        os.replace(temporary, "desktop-v1.json", src_dir_fd=self._directory, dst_dir_fd=self._directory)
        os.fsync(self._directory)
    def poll(self) -> None:
        if self._clock() < self._next_poll_at:
            return
        try:
            cursor = self._cursor()
            if cursor is None:
                return
            current_digest, empty_digest, maximum, rows = _snapshot(self.database_path, int(cursor["last_audit_id"]))
            if cursor.get("database_identity_digest") != current_digest:
                # Only the exact identity written for an empty, same inode
                # snapshot may advance into its first committed audit row.
                if (cursor["last_audit_id"] == 0 and not cursor["recent_source_event_keys"]
                        and cursor["database_identity_digest"] == empty_digest):
                    cursor["database_identity_digest"] = current_digest
                    self._write_cursor(cursor)
                else:
                    self._write_cursor({"schema_version": SCHEMA, "database_identity_digest": current_digest,
                                        "last_audit_id": maximum, "recent_source_event_keys": [],
                                        "updated_at": datetime.now(UTC).isoformat()})
                    return
            if maximum < cursor["last_audit_id"]:
                self._write_cursor({"schema_version": SCHEMA, "database_identity_digest": current_digest,
                                    "last_audit_id": maximum, "recent_source_event_keys": [],
                                    "updated_at": datetime.now(UTC).isoformat()})
                return
            recent = list(cursor["recent_source_event_keys"]); messages: list[tuple[str, str]] = []
            acknowledged_failure = False
            page = rows[:32]
            for audit_id, event_type, details in page:
                parsed = validate_event(details) if event_type == EVENT_TYPE and details is not None else None
                cursor["last_audit_id"] = audit_id
                if parsed is not None and parsed["source_event_key"] not in recent:
                    recent.append(parsed["source_event_key"]); message = render(details)
                    if message is not None:
                        messages.append(message)
                    else:
                        acknowledged_failure = True
                elif event_type == EVENT_TYPE and parsed is None:
                    # The immutable audit row remains acknowledged (cursor is
                    # written below) but an invalid presentation row is still
                    # observable as a lossy local-reader failure.
                    acknowledged_failure = True
            if page:
                # FR-41: the cursor is written (and fsynced) once per page, before any delivery, instead of once per row.
                # Delivery stays at-most-once: a crash after this write can lose a notification, never repeat one.
                cursor["recent_source_event_keys"] = recent[-MAX_RECENT:]; cursor["updated_at"] = datetime.now(UTC).isoformat(); self._write_cursor(cursor)
            delivered = 0
            for title, body in messages[:8]:
                if not self._take_token():
                    break
                delivered += 1
                if self.backend.send(title, body) is not True:
                    acknowledged_failure = True
            if len(messages) > delivered and self._take_token() and self.backend.send("ForgeCommand has more items needing attention", "Open the local ForgeCommand dashboard.") is not True:
                acknowledged_failure = True
            if acknowledged_failure:
                # The cursor was durably advanced before each attempted
                # delivery.  Back off once for this page but never replay an
                # event that a transient desktop backend declined.
                self._backoff()
            else:
                self._failures = 0; self._next_poll_at = 0.0
        except (OSError, ValueError, sqlite3.Error):
            # Presentation is explicitly lossy; a hostile cursor or an
            # unavailable read snapshot cannot affect controller work.
            self._backoff()
            return
        except Exception:
            # Backends and test seams are presentation-only.  Do not leak
            # their details or allow a surprise implementation error to reach
            # controller maintenance.
            self._backoff()
            return
    def close(self) -> None:
        if self._lock is not None:
            try: fcntl.flock(self._lock, fcntl.LOCK_UN)
            finally: os.close(self._lock); self._lock = None
        if self._directory is not None:
            os.close(self._directory); self._directory = None
