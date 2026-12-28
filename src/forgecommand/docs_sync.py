"""The documents-directory sync (FC-40.1c2) and the single-document upload (FC-40.1d1): the folder a person puts Markdown files in, or one uploaded text, becomes a document, safely and append-only.

One call, :func:`sync`, reads the documents folder and records what it found in the tables migration 085 made.  Nothing here draws a page, parses a command line or checks a token; the caller
says who is syncing and whether that person is an administrator.

Reading the folder (the files are untrusted)
--------------------------------------------
The folder is opened once (``O_DIRECTORY | O_NOFOLLOW``).  Every entry is then reached from a directory descriptor, never from a path string: ``O_NOFOLLOW`` on each component, ``O_DIRECTORY``
on a subdirectory, and the file is read through that chain after ``fstat`` says it is a regular file.  Only ``.md`` files directly in the folder or one level below are read; links, devices and
anything deeper are ignored with a log line.  A subdirectory that was swapped for a link after the listing is refused (its files are not read and its documents are not withdrawn).  More than 200
``.md`` files refuses the whole sync; a file over 512 KB is refused after reading no more than one byte past the limit.  Every file is read before anything is written.

Recording (one transaction)
---------------------------
* The path stored is ``docs/`` plus the path inside the folder.  A shipped document's path is that shipped document; any other file becomes ``local-<path>`` (lowercase, every run outside
  ``a-z0-9`` one hyphen) and must be a valid document id and unused.
* The text is linted by ``user_docs.lint_bytes``.  A file with findings is refused and not shown; the last good version stays.  For a document that exists, the refusal is a ``content`` row with
  ``accepted=0`` that never holds the text (``body`` NULL, ``body_pruned_at`` set).  A file whose digest equals the document's latest version writes nothing.
* The author of a document is the actor whose sync first created it.  Changing or withdrawing someone else's document needs an administrator, and the author is read from the stored row inside
  the transaction, never from the file.  A file gone from the folder withdraws a ``synced`` document (never an uploaded or shipped one); a file that comes back is a new version.
* At the start of every sync each shipped document gets its row and a ``shipped`` version when its digest is new; if an administrator's version was current, it is superseded and the log says so.
* An optional second source (FC-40.1e2) is a read-only folder the administrator mounts into the controller pod (``FORGECOMMAND_DOCS_EXTRA_DIR``).  It is read exactly like the documents folder and
  behaves like a second shipped set: each file becomes a document with origin and author ``mounted`` (id ``local-<path>``, path ``docs/<path>``), refreshed at the start of every sync when its digest is
  new (a file with findings is not shown and the last good version stays), and withdrawn when its file is gone, but only while its current version came from the mount.  A shipped document wins a path
  clash.  A member's synced file or upload at a mounted document's path is refused for that file alone; an administrator's version is accepted, and the next changed mounted version supersedes it.
  A folder that is set but cannot be read changes no mounted document, and no folder set changes none either.  The versions are stored with ``via='mounted'`` and actor ``mounted`` (schema 86, FC-40.1e4; before it they were stored
  ``via='shipped'`` and the migration rewrites those); ``via`` tells a mounted version from a shipped one.
* An upload (FC-40.1d1, :func:`upload`) is one text for one path under the same rules: ``via='upload'``, origin ``uploaded`` for a new document, no disk owner, one run row with ``via='upload'``.  A sync never
  withdraws a document whose current version was uploaded.
* Bounds: 20 versions per document keep their text (the current version and the last accepted text always do), 200 live documents per author, 1,000 sync runs, and no sync below 5% or 512 MB
  free.  A run row is always written, also for a refused sync.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import stat
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import user_docs
from .database import Database, utc_now

MAX_FILES = 200
MAX_KEPT_TEXTS = 20
MAX_DOCUMENTS_PER_AUTHOR = 200
MAX_RUNS = 1000
MIN_FREE_FRACTION = 0.05
MIN_FREE_BYTES = 512 * 1024 * 1024
LOG_LIMIT_BYTES = 900_000
STORED_PREFIX = "docs/"
LOCAL_PREFIX = "local-"
SHIPPED_AUTHOR = "shipped"
MOUNTED_AUTHOR = "mounted"
MOUNTED_ENV = "FORGECOMMAND_DOCS_EXTRA_DIR"      # the folder of the optional administrator-provisioned second source; absent or empty means there is none
RESERVED_AUTHORS = frozenset({"shipped", "mounted"})
MAX_PATH = 400
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_NOT_ALNUM = re.compile(r"[^a-z0-9]+")


def _checkpoint(stage: str, directory: str | os.PathLike[str]) -> None:  # noqa: ARG001 - a test replaces this to change the folder between two steps of the read
    """Called after the folder's top level is listed ("listed") and after every file is counted ("counted"); it does nothing."""


@dataclass
class _Log:
    items: list[dict[str, Any]] = field(default_factory=list)

    def add(self, file: str, rule: str, message: str, line: int = 0) -> None:
        self.items.append({"file": _clean(file)[:200], "line": line, "rule": rule, "message": " ".join(message.split())[:600]})

    def findings(self, findings: list[dict[str, Any]]) -> None:
        self.items.extend(findings)

    def capped(self) -> list[dict[str, Any]]:
        kept: list[dict[str, Any]] = []
        size = 2
        for item in self.items:
            size += len(json.dumps(item)) + 2
            if size > LOG_LIMIT_BYTES:
                kept.append({"file": "", "line": 0, "rule": "log-truncated", "message": f"The log is too long to keep whole; {len(self.items) - len(kept)} later lines were dropped."})
                break
            kept.append(item)
        return kept


@dataclass
class _FileRead:
    rel: str
    path: str
    data: bytes | None
    uid: int
    problem: dict[str, Any] | None = None


@dataclass
class _Scan:
    files: list[_FileRead] = field(default_factory=list)
    present: set[str] = field(default_factory=set)
    uncertain: list[str] = field(default_factory=list)
    refusal: str | None = None


def _clean(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def _stamp(now: str | datetime | None) -> str:
    if now is None:
        return utc_now()
    return now.isoformat(timespec="seconds") if isinstance(now, datetime) else now


def local_id(rel: str) -> str:
    """The document id of a file that is not a shipped document: ``local-`` and its path inside the folder, lowercase, every run outside ``a-z0-9`` one hyphen."""
    stem = rel[:-3] if rel.endswith(".md") else rel
    return LOCAL_PREFIX + _NOT_ALNUM.sub("-", stem.lower())


# ====================================================================================================== reading the folder
def _finding(path: str, rule: str, message: str) -> dict[str, Any]:
    return {"file": path[:200], "line": 1, "rule": rule, "message": message}


def _list(fd: int, prefix: str, log: _Log, scan: _Scan, *, nested: bool) -> tuple[list[str], list[str]]:
    """(.md files, subdirectories) of an open directory.  Every other entry is looked at without following links; links and special files are ignored with a log line."""
    files: list[str] = []
    directories: list[str] = []
    for name in sorted(os.listdir(fd)):
        shown = prefix + name
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:
            log.add(shown, "ignored", "The file name is not valid text, so the entry was ignored. Rename it.")
            continue
        if not name.isprintable():
            log.add(shown, "ignored", "The file name holds a control character, so the entry was ignored. Rename it.")
            if name.endswith(".md"):
                scan.present.add(STORED_PREFIX + shown)
            continue
        try:
            mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
        except OSError as exc:
            log.add(shown, "ignored", f"The entry could not be examined ({exc.strerror}), so it was ignored.")
            if name.endswith(".md"):
                scan.present.add(STORED_PREFIX + shown)
            continue
        markdown = name.endswith(".md")
        if stat.S_ISLNK(mode):
            log.add(shown, "ignored", "This is a link, and links are never followed, so it was ignored. Put the file itself in the documents folder.")
            if markdown:
                scan.present.add(STORED_PREFIX + shown)
        elif stat.S_ISDIR(mode):
            if nested:
                log.add(shown, "ignored", "This folder is more than one level below the documents folder, so it was ignored.")
            else:
                directories.append(name)
        elif stat.S_ISREG(mode):
            if markdown:
                files.append(name)
        else:
            log.add(shown, "ignored", "This is not a regular file, so it was ignored.")
            if markdown:
                scan.present.add(STORED_PREFIX + shown)
    return files, directories


def _read_one(fd: int, prefix: str, name: str) -> _FileRead:
    """Open one entry from its directory descriptor (never following a link) and read it, never more than one byte past the size limit."""
    rel = prefix + name
    path = STORED_PREFIX + rel
    try:
        file_fd = os.open(name, _FILE_FLAGS, dir_fd=fd)
    except OSError as exc:
        return _FileRead(rel, path, None, 0, _finding(path, "path", f"The file changed while it was being read, or could not be opened ({exc.strerror}), so it was refused. Sync again."))
    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            return _FileRead(rel, path, None, info.st_uid, _finding(path, "path", "This is not a regular file, so it was refused."))
        too_big = _finding(path, user_docs.RULE_SIZE, f"The file is larger than {user_docs.MAX_BYTES // 1024} KB. Split it into smaller documents.")
        if info.st_size > user_docs.MAX_BYTES:
            return _FileRead(rel, path, None, info.st_uid, too_big)
        chunks: list[bytes] = []
        remaining = user_docs.MAX_BYTES + 1
        while remaining:
            chunk = os.read(file_fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > user_docs.MAX_BYTES:
            return _FileRead(rel, path, None, info.st_uid, too_big)
        return _FileRead(rel, path, data, info.st_uid)
    except OSError as exc:
        return _FileRead(rel, path, None, 0, _finding(path, "path", f"The file could not be read ({exc.strerror}), so it was refused."))
    finally:
        os.close(file_fd)


FOLDER_NAME = "docs"


def ensure_folder(state_dir: str | os.PathLike[str]) -> bool:
    """Make the documents folder (``<state dir>/docs``, mode 0700, owned by the user that runs the controller) when the state directory does not have it yet, so a new install can sync at once.
    Returns whether it was made.  Anything already at that path (a folder with documents, a link, a file) is left exactly as it is: sync reads or refuses it as before.  A folder that cannot be
    made is not an error here (the controller must still start); the sync then says that the folder does not exist."""
    folder = os.path.join(state_dir, FOLDER_NAME)
    try:
        os.mkdir(folder, 0o700)
    except OSError:
        return False
    return True


def _scan_directory(directory: str | os.PathLike[str], log: _Log) -> _Scan:
    scan = _Scan()
    try:
        top = os.open(directory, _DIRECTORY_FLAGS)
    except FileNotFoundError:
        scan.refusal = "The documents folder does not exist, so nothing was loaded and no document was changed. Create the folder, put Markdown files in it, and sync again."
        return scan
    except OSError as exc:
        scan.refusal = f"The documents folder cannot be opened ({exc.strerror}); it must be a real folder, not a link. Nothing was loaded and no document was changed."
        return scan
    with contextlib.ExitStack() as stack:
        stack.callback(os.close, top)
        top_files, top_directories = _list(top, "", log, scan, nested=False)
        _checkpoint("listed", directory)
        sources: list[tuple[int, str, list[str]]] = [(top, "", top_files)]
        for name in top_directories:
            try:
                sub = os.open(name, _DIRECTORY_FLAGS, dir_fd=top)
            except OSError as exc:
                log.add(name, "refused", f"The folder changed while it was being read ({exc.strerror}), so none of its files were read. Sync again.")
                scan.uncertain.append(f"{STORED_PREFIX}{name}/")
                continue
            stack.callback(os.close, sub)
            sub_files, _unused = _list(sub, name + "/", log, scan, nested=True)
            sources.append((sub, name + "/", sub_files))
        total = sum(len(names) for _fd, _prefix, names in sources)
        if total > MAX_FILES:
            scan.refusal = (f"The documents folder holds {total} Markdown files and the limit is {MAX_FILES}, so nothing was loaded and no document was changed. "
                            "Move some files out of the folder, then sync again.")
            return scan
        _checkpoint("counted", directory)
        for fd, prefix, names in sources:
            for name in names:
                read = _read_one(fd, prefix, name)
                scan.present.add(read.path)
                scan.files.append(read)
    scan.files.sort(key=lambda r: r.rel)
    return scan


def read_folder(directory: str | os.PathLike[str]) -> tuple[list[tuple[str, bytes]], list[dict[str, str]]]:
    """(files, excluded) of the documents folder, read exactly as sync reads it, for a backup: ``files`` is ``(path inside the folder, bytes)``; ``excluded`` is ``{"path", "reason"}``
    for each entry that was skipped.  A folder that does not exist holds no documents and is not an error."""
    try:
        os.lstat(directory)
    except FileNotFoundError:
        return [], []
    log = _Log()
    scan = _scan_directory(directory, log)
    excluded = [{"path": item["file"], "reason": item["message"]} for item in log.items]
    if scan.refusal:
        return [], [*excluded, {"path": "", "reason": scan.refusal}]
    excluded += [{"path": item.rel, "reason": str(item.problem["message"])} for item in scan.files if item.problem]
    excluded += [{"path": name, "reason": "the folder changed while it was being read"} for name in scan.uncertain]
    return [(item.rel, item.data) for item in scan.files if item.data is not None and not item.problem], excluded


# ====================================================================================================== the shipped set
def load_shipped() -> dict[str, Any]:
    """The documents shipped with the package: ``{"index": <index.json>, "texts": {path: bytes}}``.  Always the package copy, never a checkout."""
    root = Path(user_docs.__file__).resolve().parent / user_docs.SHIPPED_DIR
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    texts: dict[str, bytes] = {}
    for entry in index.get("documents", []):
        file = root / entry["path"]
        if not file.is_symlink() and file.is_file() and file.resolve().is_relative_to(root.resolve()):
            texts[entry["path"]] = file.read_bytes()
    return {"index": index, "texts": texts}


def _shipped_entries(shipped: dict[str, Any] | None, log: _Log) -> list[tuple[str, str, bytes]]:
    """(id, path, bytes) of each shipped document whose text is present and matches the digest the index states."""
    try:
        source = load_shipped() if shipped is None else shipped
        documents = source["index"].get("documents", [])
        texts = source["texts"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        log.add("", "shipped", f"The documents shipped with this install could not be read ({type(exc).__name__}), so they were not refreshed.")
        return []
    out: list[tuple[str, str, bytes]] = []
    for entry in documents:
        document_id, path = entry.get("id"), entry.get("path")
        text = texts.get(path) if isinstance(path, str) else None
        data = text.encode("utf-8") if isinstance(text, str) else text
        if not isinstance(document_id, str) or not isinstance(path, str) or not isinstance(data, bytes):
            log.add(str(path), "shipped", "A shipped document has no text or no name, so it was skipped.")
        elif entry.get("sha256") not in (None, hashlib.sha256(data).hexdigest()):
            log.add(path, "shipped", "A shipped document's text does not match its recorded digest, so it was skipped.")
        else:
            out.append((document_id, path, data))
    return out


# ====================================================================================================== records
def _latest(conn: sqlite3.Connection, document_id: str, where: str = "", args: tuple[Any, ...] = ()) -> sqlite3.Row | None:
    return conn.execute(f"SELECT version,kind,digest,accepted,via,actor FROM user_document_versions WHERE document_id=? {where} ORDER BY version DESC LIMIT 1", (document_id, *args)).fetchone()  # noqa: S608 - fixed fragments only


def _insert_version(conn: sqlite3.Connection, document_id: str, number: int, *, kind: str, digest: str | None, size: int | None, body: str | None, now: str, disk_uid: int | None,
                    actor: str, via: str, findings: list[dict[str, Any]], accepted: bool, run_id: str | None) -> None:
    pruned = now if kind == "content" and body is None else None
    conn.execute(
        "INSERT INTO user_document_versions(document_id,version,kind,digest,size,body,body_pruned_at,disk_uid,actor,via,lint_version,findings_json,accepted,run_id,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (document_id, number, kind, digest, size, body, pruned, disk_uid, actor, via, user_docs.LINT_VERSION, json.dumps(findings), int(accepted), run_id, now))


def _live_documents(conn: sqlite3.Connection, author: str) -> int:
    return int(conn.execute(
        "SELECT COUNT(*) FROM user_documents d WHERE d.author=? AND (SELECT v.kind FROM user_document_versions v WHERE v.document_id=d.document_id AND v.accepted=1 "
        "ORDER BY v.version DESC LIMIT 1) IS NOT 'withdrawn'", (author,)).fetchone()[0])


def _prune_texts(conn: sqlite3.Connection, document_id: str, now: str) -> None:
    """Keep the text of the 20 newest versions that have one, and always the last accepted text; older ones lose their text (digest, size and history stay)."""
    protected = conn.execute("SELECT version FROM user_document_versions WHERE document_id=? AND accepted=1 AND kind='content' ORDER BY version DESC LIMIT 1", (document_id,)).fetchone()
    rows = conn.execute("SELECT version_id,version FROM user_document_versions WHERE document_id=? AND body IS NOT NULL ORDER BY version DESC", (document_id,)).fetchall()
    for row in rows[MAX_KEPT_TEXTS:]:
        if protected is None or row["version"] != protected["version"]:
            conn.execute("UPDATE user_document_versions SET body=NULL, body_pruned_at=? WHERE version_id=?", (now, row["version_id"]))


def _write_run(conn: sqlite3.Connection, run_id: str, intent_id: str | None, actor: str, via: str, started: str, finished: str, counts: dict[str, int], log: _Log) -> list[dict[str, Any]]:
    items = log.capped()
    conn.execute("INSERT INTO docs_sync_runs(run_id,intent_id,actor,via,started_at,finished_at,loaded,refused,withdrawn,unchanged,log_json) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                 (run_id, intent_id, actor, via, started, max(started, finished), counts["loaded"], counts["refused"], counts["withdrawn"], counts["unchanged"], json.dumps(items)))
    conn.execute("DELETE FROM docs_sync_runs WHERE run_id IN (SELECT run_id FROM docs_sync_runs ORDER BY started_at DESC, rowid DESC LIMIT -1 OFFSET ?)", (MAX_RUNS,))
    return items


def last_run(db: Database) -> dict[str, Any] | None:
    """FC-40.1c4b: the newest run's counts and log for the Docs page (read only), or None when no run was ever recorded."""
    rows = db.query("SELECT run_id,via,actor,started_at,finished_at,loaded,refused,withdrawn,unchanged,log_json FROM docs_sync_runs ORDER BY started_at DESC, rowid DESC LIMIT 1")
    if not rows:
        return None
    row = rows[0]
    try:
        stored = json.loads(row["log_json"])
    except ValueError:
        stored = []
    items = [{"file": str(i.get("file", "")), "line": i.get("line") if isinstance(i.get("line"), int) else 0, "rule": str(i.get("rule", "")), "message": str(i.get("message", ""))}
             for i in stored if isinstance(i, dict)] if isinstance(stored, list) else []
    return {"run_id": row["run_id"], "via": row["via"], "actor": row["actor"], "started_at": row["started_at"], "finished_at": row["finished_at"], "loaded": row["loaded"],
            "refused": row["refused"], "withdrawn": row["withdrawn"], "unchanged": row["unchanged"], "items": items}


def _free_space_refusal(db: Database, free_space: Callable[[], tuple[int, int]] | tuple[int, int] | None, what: str = "sync") -> str | None:
    if free_space is None:
        info = os.statvfs(db.path)
        free, total = info.f_bavail * info.f_frsize, info.f_blocks * info.f_frsize
    else:
        free, total = free_space() if callable(free_space) else free_space
    if free < MIN_FREE_BYTES or (total > 0 and free < total * MIN_FREE_FRACTION):
        return (f"Only {free // (1024 * 1024)} MB of disk space is free for the controller's state, and {'a sync' if what == 'sync' else 'an upload'} needs at least 5% and 512 MB so it can never fill the disk. "
                f"Nothing was loaded and no document was changed. Free some space, then {what} again.")
    return None


# ====================================================================================================== the sync
def sync(db: Database, directory: str | os.PathLike[str], *, actor: str, is_admin: bool, via: str = "sync", intent_id: str | None = None, shipped: dict[str, Any] | None = None,
         now: str | datetime | None = None, free_space: Callable[[], tuple[int, int]] | tuple[int, int] | None = None,
         mounted_directory: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load the documents folder.  Returns ``{run_id, status ("done" or "refused"), message, loaded, refused, withdrawn, unchanged, log}``.

    ``shipped`` is ``{"index": <docs_shipped/index.json>, "texts": {path: bytes}}`` (default: the package copy).  ``free_space`` is ``(free_bytes, total_bytes)`` or a function returning it (default:
    the file system of the controller database).  ``now`` is an ISO timestamp for every time written (default: the clock).  ``mounted_directory`` is the optional second source (None or empty: none)."""
    if via != "sync":
        raise ValueError("this engine records a folder sync only (via='sync'); upload and remove are other slices")
    if not isinstance(actor, str) or not 1 <= len(actor) <= 200 or actor in RESERVED_AUTHORS:
        raise ValueError("actor must be the name of a principal (1 to 200 characters, not 'shipped' or 'mounted')")
    started = _stamp(now)
    run_id = f"docsync-{uuid.uuid4()}"
    log = _Log()
    counts = dict.fromkeys(("loaded", "refused", "withdrawn", "unchanged"), 0)
    log.add("", "run", f"Folder sync by {actor} ({'administrator' if is_admin else 'member'}); the run is {run_id}.")
    scan: _Scan | None = None
    refusal = _free_space_refusal(db, free_space)
    if refusal is None:
        scan = _scan_directory(directory, log)
        refusal = scan.refusal
    if refusal is not None or scan is None:
        log.add("", "refused", refusal or "The sync did not run.")
        with db.transaction() as conn:
            items = _write_run(conn, run_id, intent_id, actor, via, started, _stamp(now), counts, log)
        return {"run_id": run_id, "status": "refused", "message": refusal, "folder": os.fspath(directory), **counts, "log": items}
    entries = _shipped_entries(shipped, log)
    mounted = _scan_mounted(mounted_directory, log)
    mounted_counts = dict.fromkeys(("loaded", "unchanged"), 0)
    with db.transaction() as conn:
        shipped_paths = {path: document_id for document_id, path, _data in entries}
        _supersede_shipped(conn, entries, started, log)
        if mounted is not None:
            mounted_counts = _refresh_mounted(conn, mounted, scan, entries, started, log)
        _apply_files(conn, scan, shipped_paths, entries, actor, is_admin, started, run_id, counts, log, mounted)
        _withdraw_gone(conn, scan, actor, is_admin, started, run_id, counts, log)
        if mounted is not None:
            _withdraw_mounted(conn, mounted, started, log)
        items = _write_run(conn, run_id, intent_id, actor, via, started, _stamp(now), counts, log)
    return {"run_id": run_id, "status": "done", "message": "The sync finished.", **counts, "mounted_loaded": mounted_counts["loaded"], "mounted_unchanged": mounted_counts["unchanged"],
            "log": items}


def check_upload_path(rel: object) -> str | None:
    """Plain words for why ``rel`` cannot be the path of an uploaded document, or None when it can.  The rules a sync applies to a file: a relative ``.md`` path directly in the documents
    folder or one folder below it, printable characters, no ``..``, and short enough that ``docs/`` plus the path is at most 400 characters."""
    limit = MAX_PATH - len(STORED_PREFIX)
    if not isinstance(rel, str) or not rel:
        return "The document path is missing. Give a relative path ending in .md, such as notes/setup.md."
    if len(rel) > limit:
        return f"The document path is {len(rel)} characters and the limit is {limit}. Use a shorter path."
    if not rel.isprintable() or "\\" in rel:
        return "The document path holds a control character or a backslash. Use letters, digits, hyphens, dots and slashes."
    if rel.startswith("/") or ".." in rel:
        return "The document path must be relative, with no leading slash and no '..'. Give a path such as notes/setup.md."
    parts = rel.split("/")
    if len(parts) > 2 or any(not part or part == "." for part in parts):
        return "The document path may name a file directly in the documents folder or one folder below it, with no empty parts. Give a path such as notes/setup.md."
    if not rel.endswith(".md") or parts[-1] == ".md":
        return "The document path must end in .md and have a name before it, such as setup.md."
    return None


def upload(db: Database, path: str, data: bytes, *, actor: str, is_admin: bool, intent_id: str | None = None, now: str | datetime | None = None,
           free_space: Callable[[], tuple[int, int]] | tuple[int, int] | None = None, shipped: dict[str, Any] | None = None) -> dict[str, Any]:
    """Record one uploaded Markdown document (FC-40.1d1) under the rules a sync applies to a file.  ``path`` is relative to the documents folder (stored as ``docs/`` plus the path).

    Returns what :func:`sync` returns: ``{run_id, status ("done" or "refused"), message, loaded, refused, withdrawn, unchanged, log}``; ``status`` is "refused" when the document was not recorded
    because of a rule, and a document that has not changed is "done" with ``unchanged`` 1.  One run row (``via='upload'``) is always written."""
    if not isinstance(actor, str) or not 1 <= len(actor) <= 200 or actor in RESERVED_AUTHORS:
        raise ValueError("actor must be the name of a principal (1 to 200 characters, not 'shipped' or 'mounted')")
    started = _stamp(now)
    run_id = f"docsync-{uuid.uuid4()}"
    log = _Log()
    counts = dict.fromkeys(("loaded", "refused", "withdrawn", "unchanged"), 0)
    stored = STORED_PREFIX + path if isinstance(path, str) else ""
    log.add(stored, "run", f"Upload by {actor} ({'administrator' if is_admin else 'member'}); the run is {run_id}.")
    refusal = _free_space_refusal(db, free_space, "upload") or check_upload_path(path)
    if refusal is None and len(data) > user_docs.MAX_BYTES:
        refusal = f"The document is larger than {user_docs.MAX_BYTES // 1024} KB. Split it into smaller documents."
    if refusal is not None:
        _refuse(log, counts, stored, refusal)
        with db.transaction() as conn:
            items = _write_run(conn, run_id, intent_id, actor, "upload", started, _stamp(now), counts, log)
        return {"run_id": run_id, "status": "refused", "message": refusal, **counts, "log": items}
    read = _FileRead(path, stored, data, 0)
    entries = _shipped_entries(shipped, log)
    with db.transaction() as conn:
        shipped_paths = {entry_path: document_id for document_id, entry_path, _data in entries}
        _supersede_shipped(conn, entries, started, log)
        document_id = shipped_paths.get(stored) or local_id(path)
        if not user_docs.is_document_id(document_id):
            _refuse(log, counts, stored, f"The document path cannot become a document name ({document_id[:40]}): use letters, digits and hyphens, and keep the name short. The document was refused.")
        else:
            known = {row["path"]: row["document_id"] for row in conn.execute("SELECT document_id,path FROM user_documents").fetchall()}
            known.update({entry_path: entry_id for entry_id, entry_path, _data in entries})
            known[stored] = document_id
            row = _existing(conn, read, document_id, shipped_paths, counts, log)
            if row is not _CLASH:
                _apply_one(conn, read, data, document_id, row, actor, is_admin, started, run_id, counts, log, known, via="upload")
        items = _write_run(conn, run_id, intent_id, actor, "upload", started, _stamp(now), counts, log)
    refused = counts["refused"] > 0
    message = next((i["message"] for i in reversed(items) if i["rule"] in {"refused", "loaded", "unchanged"}), "The upload finished.")
    return {"run_id": run_id, "status": "refused" if refused else "done", "message": message, **counts, "log": items}


def _mounted_refusal(document_id: str, path: str, is_admin: bool, mounted_directory: str | os.PathLike[str] | None) -> str | None:
    """Why a mounted document may not be removed now, or None when it may (FC-40.1e2a): only an administrator, and only when its file is in no configured mount.  Unreadable or uncertain fails closed."""
    if not is_admin:
        return f"{document_id} is a mounted document, which cannot be removed here, so nothing was removed. Removing it needs an administrator in the admin session, and only once its file is gone from the mounted folder."
    if not mounted_directory:
        return None
    scan = _scan_mounted(mounted_directory, _Log())
    if scan is None:
        return (f"{document_id} was not removed: the mounted documents folder could not be read, so it is not known whether the file is still there. "
                "Ask the administrator to check the mount, then remove the document again.")
    if path in scan.present:
        return (f"{document_id} was not removed: its file is still in the mounted folder. Remove the file from the mount (the next sync withdraws the document) "
                "or turn the mounted source off first, then remove it again.")
    if any(path.startswith(prefix) for prefix in scan.uncertain):
        return (f"{document_id} was not removed: part of the mounted folder could not be read safely, so it is not known whether the file is still there. "
                "Ask the administrator to check the mount, then remove the document again.")
    return None


def remove(db: Database, document_id: str, *, actor: str, is_admin: bool, intent_id: str | None = None, now: str | datetime | None = None,
           mounted_directory: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Remove one document from the Docs page (FC-40.1d2) by recording a ``withdrawn`` version (``via='remove'``) under the authorship rule: its author or an administrator.  History and earlier texts stay.

    Returns what :func:`upload` returns.  ``status`` is "refused" (and nothing at all is written) for an unknown id, a shipped document, a mounted document whose file is still in the configured mount (or when the mount cannot be read) or a member removing a mounted document, a document that is already removed, or a member
    removing another person's document; on success one version and one run row (``via='remove'``, ``withdrawn`` 1) are written.  A later sync does not undo the removal while the folder file is unchanged.  An administrator may remove a mounted document only when its file is in no configured mount."""
    if not isinstance(actor, str) or not 1 <= len(actor) <= 200 or actor in RESERVED_AUTHORS:
        raise ValueError("actor must be the name of a principal (1 to 200 characters, not 'shipped' or 'mounted')")
    started = _stamp(now)
    run_id = f"docsync-{uuid.uuid4()}"
    log = _Log()
    counts = dict.fromkeys(("loaded", "refused", "withdrawn", "unchanged"), 0)
    shown = document_id if isinstance(document_id, str) and user_docs.is_document_id(document_id) else "that document"
    with db.transaction() as conn:
        row = conn.execute("SELECT path,author,origin FROM user_documents WHERE document_id=?", (document_id,)).fetchone() if shown == document_id else None
        current = _latest(conn, document_id, "AND accepted=1") if row is not None else None
        if row is None:
            refusal = f"There is no document named {str(document_id)[:80]!r}, so nothing was removed. Check the name on the Docs page."
        elif row["origin"] == "shipped" or row["author"] == SHIPPED_AUTHOR:
            refusal = f"{document_id} is a shipped document, which cannot be removed here, so nothing was removed."
        elif row["origin"] == "mounted" or row["author"] == MOUNTED_AUTHOR:
            refusal = _mounted_refusal(document_id, row["path"], is_admin, mounted_directory)
            if refusal is None and (current is None or current["kind"] == "withdrawn"):
                refusal = f"{document_id} is already removed, so nothing was changed."
        elif current is None or current["kind"] == "withdrawn":
            refusal = f"{document_id} is already removed, so nothing was changed."
        elif not (is_admin or row["author"] == actor):
            refusal = _not_author(document_id, row["author"]) + ", so nothing was removed"
        else:
            refusal = None
        if refusal is not None:
            return {"run_id": None, "status": "refused", "message": refusal, **dict(counts, refused=1), "log": [{"file": row["path"] if row is not None else "", "line": 0, "rule": "refused", "message": refusal}]}
        log.add(row["path"], "run", f"Removal by {actor} ({'administrator' if is_admin else 'member'}); the run is {run_id}.")
        number = (_latest(conn, document_id) or {"version": 0})["version"] + 1
        _insert_version(conn, document_id, number, kind="withdrawn", digest=None, size=None, body=None, now=started, disk_uid=None, actor=actor, via="remove", findings=[], accepted=True, run_id=run_id)
        counts["withdrawn"] = 1
        message = f"{document_id} is removed (version {number}); its history is kept. A sync does not show it again while the file is unchanged."
        log.add(row["path"], "withdrawn", message)
        items = _write_run(conn, run_id, intent_id, actor, "remove", started, _stamp(now), counts, log)
    return {"run_id": run_id, "status": "done", "message": message, **counts, "log": items}


def _known(entries: list[tuple[str, str, bytes]], scan: _Scan, mounted: _Scan | None = None) -> dict[str, str]:
    known = {path: document_id for document_id, path, _data in entries}
    for read in [*scan.files, *(mounted.files if mounted is not None else [])]:
        identifier = local_id(read.rel)
        if read.path not in known and user_docs.is_document_id(identifier):
            known[read.path] = identifier
    return known


# ====================================================================================================== the mounted set (FC-40.1e2)
def _scan_mounted(directory: str | os.PathLike[str] | None, log: _Log) -> _Scan | None:
    """The optional mounted folder read like the documents folder, or None when there is none or it cannot be read (one log line, and no mounted document is changed)."""
    if not directory:
        return None
    scratch = _Log()
    scan = _scan_directory(directory, scratch)
    log.items.extend({**item, "file": f"mounted: {item['file']}"[:200]} for item in scratch.items)
    if scan.refusal is not None:
        log.add("", "refused", "The mounted documents folder could not be read (it is missing, is not a real folder, is unreadable, or holds more than "
                f"{MAX_FILES} Markdown files), so no mounted document was changed. Ask the administrator to check the mount.")
        return None
    return scan


def _mounted_version(conn: sqlite3.Connection, document_id: str, digest: str | None, size: int | None, body: bytes | None, now: str, findings: list[dict[str, Any]], *, accepted: bool,
                     withdrawn: bool = False) -> int:
    number = (_latest(conn, document_id) or {"version": 0})["version"] + 1
    _insert_version(conn, document_id, number, kind="withdrawn" if withdrawn else "content", digest=digest, size=size, body=body.decode("utf-8") if body is not None and accepted else None, now=now,
                    disk_uid=None, actor=MOUNTED_AUTHOR, via="mounted", findings=findings, accepted=accepted, run_id=None)
    return number


def _refresh_mounted(conn: sqlite3.Connection, mounted: _Scan, scan: _Scan, entries: list[tuple[str, str, bytes]], now: str, log: _Log) -> dict[str, int]:
    """Give each mounted file its document and a version when its digest is new.  The run row's numbers stay the folder's (like the shipped set); the mounted documents loaded and
    unchanged are returned separately (FC-M2-POLISH P1) so the result can report them."""
    shipped_paths = {path: document_id for document_id, path, _data in entries}
    shipped_ids = set(shipped_paths.values())
    known = _known(entries, scan, mounted)
    claimed: dict[str, str] = {}
    counts = dict.fromkeys(("loaded", "unchanged"), 0)
    for read in mounted.files:
        if read.problem is not None or read.data is None:
            log.findings([read.problem] if read.problem else [])
            log.add(read.path, "refused", "The mounted file could not be read, so its document was not changed.")
            continue
        document_id = local_id(read.rel)
        if read.path in shipped_paths or document_id in shipped_ids:
            log.add(read.path, "mounted", "The mounted file was skipped: its path belongs to a document shipped with this install, and the shipped document wins.")
            continue
        if not user_docs.is_document_id(document_id) or len(read.path) > MAX_PATH:
            log.add(read.path, "refused", f"The mounted file name cannot become a document name ({document_id[:40]}), so it was skipped. Ask the administrator to rename it.")
            continue
        if document_id in claimed:
            log.add(read.path, "refused", f"The mounted file maps to the document name {document_id}, which {claimed[document_id]} already uses, so it was skipped. Ask the administrator to rename one.")
            continue
        claimed[document_id] = read.rel
        row = conn.execute("SELECT path,origin FROM user_documents WHERE document_id=?", (document_id,)).fetchone()
        if row is None:
            other = conn.execute("SELECT document_id FROM user_documents WHERE path=?", (read.path,)).fetchone()
            if other is not None:
                log.add(read.path, "refused", f"The mounted file was skipped: its path is already used by the document {other['document_id']}.")
                continue
            conn.execute("INSERT INTO user_documents(document_id,path,origin,author,created_at) VALUES(?,?,?,?,?)", (document_id, read.path, "mounted", MOUNTED_AUTHOR, now))
        elif row["origin"] != "mounted" or row["path"] != read.path:
            log.add(read.path, "refused", f"The mounted file was skipped: the name {document_id} belongs to a document that is not a mounted one.")
            continue
        digest = hashlib.sha256(read.data).hexdigest()
        last = _latest(conn, document_id, "AND via='mounted'")
        if last is not None and last["digest"] == digest and last["accepted"]:
            counts["unchanged"] += 1
            continue
        current = _latest(conn, document_id, "AND accepted=1")
        _document, findings = user_docs.lint_bytes(read.path, read.data, known, user_docs.current_image_names())
        if findings:
            log.findings(findings)
            if last is None or last["digest"] != digest:
                _mounted_version(conn, document_id, digest, len(read.data), None, now, findings, accepted=False)
            log.add(read.path, "refused", f"The mounted version of {document_id} has {len(findings)} findings, so it is not shown; the last good version stays. Ask the administrator to fix the file.")
            continue
        number = _mounted_version(conn, document_id, digest, len(read.data), read.data, now, [], accepted=True)
        counts["loaded"] += 1
        _prune_texts(conn, document_id, now)
        if current is not None and current["via"] != "mounted":
            log.add(read.path, "superseded", f"The version of {document_id} from {'a synced file' if current['via'] == 'sync' else 'an upload'} was superseded by the changed mounted version.")
        else:
            log.add(read.path, "mounted", f"The mounted version of {document_id} is version {number}.")
    return counts


def _withdraw_mounted(conn: sqlite3.Connection, mounted: _Scan, now: str, log: _Log) -> None:
    """A mounted file gone from the mount withdraws its document, but only while the document's current version came from the mount."""
    for row in conn.execute("SELECT document_id,path FROM user_documents WHERE origin='mounted' ORDER BY path").fetchall():
        if row["path"] in mounted.present:
            continue
        current = _latest(conn, row["document_id"], "AND accepted=1")
        if current is None or current["kind"] != "content":
            continue
        if current["via"] != "mounted":
            log.add(row["path"], "kept", f"{row['document_id']} was not withdrawn: its file is gone from the mount, but its current version was put there by a person and only a changed mounted version replaces it.")
        elif any(row["path"].startswith(prefix) for prefix in mounted.uncertain):
            log.add(row["path"], "refused", f"{row['document_id']} was not withdrawn: its mounted folder could not be read safely this time.")
        else:
            number = _mounted_version(conn, row["document_id"], None, None, None, now, [], accepted=True, withdrawn=True)
            log.add(row["path"], "withdrawn", f"The mounted file is gone, so {row['document_id']} is withdrawn (version {number}); its history is kept.")


def _supersede_shipped(conn: sqlite3.Connection, entries: list[tuple[str, str, bytes]], now: str, log: _Log) -> None:
    known = {path: document_id for document_id, path, _data in entries}
    for document_id, path, data in entries:
        row = conn.execute("SELECT path,origin FROM user_documents WHERE document_id=?", (document_id,)).fetchone()
        if row is None:
            clash = conn.execute("SELECT document_id FROM user_documents WHERE path=?", (path,)).fetchone()
            if clash is not None:
                log.add(path, "shipped", f"The shipped document {document_id} was not added: its path is already used by the document {clash['document_id']}.")
                continue
            conn.execute("INSERT INTO user_documents(document_id,path,origin,author,created_at) VALUES(?,?,?,?,?)", (document_id, path, "shipped", SHIPPED_AUTHOR, now))
        elif row["origin"] != "shipped" or row["path"] != path:
            log.add(path, "shipped", f"The shipped document {document_id} was not refreshed: that name belongs to a document that is not the shipped one.")
            continue
        digest = hashlib.sha256(data).hexdigest()
        last_shipped = _latest(conn, document_id, "AND via='shipped'")
        if last_shipped is not None and last_shipped["digest"] == digest:
            continue
        current = _latest(conn, document_id, "AND accepted=1")
        _document, findings = user_docs.lint_bytes(path, data, known, user_docs.current_image_names())
        number = (_latest(conn, document_id) or {"version": 0})["version"] + 1
        _insert_version(conn, document_id, number, kind="content", digest=digest, size=len(data), body=None if findings else data.decode("utf-8"), now=now, disk_uid=None,
                        actor=SHIPPED_AUTHOR, via="shipped", findings=findings, accepted=not findings, run_id=None)
        if findings:
            log.add(path, "shipped", f"The shipped version of {document_id} has {len(findings)} findings, so it is not shown.")
        elif current is not None and current["via"] != "shipped":
            log.add(path, "superseded", f"The version of {document_id} from {'a synced file' if current['via'] == 'sync' else 'an upload'} was superseded by the shipped version.")
        else:
            log.add(path, "shipped", f"The shipped version of {document_id} is version {number}.")


def _refuse(log: _Log, counts: dict[str, int], path: str, message: str) -> None:
    counts["refused"] += 1
    log.add(path, "refused", message)


def _not_author(document_id: str, author: str) -> str:
    if author == MOUNTED_AUTHOR:
        return f"{document_id} is a mounted document, provisioned by the administrator; only an administrator can put a version of it here"
    return f"{document_id} was created by {author}; only its author or an administrator can update it"


def _apply_files(conn: sqlite3.Connection, scan: _Scan, shipped_paths: dict[str, str], entries: list[tuple[str, str, bytes]], actor: str, is_admin: bool, now: str, run_id: str,
                 counts: dict[str, int], log: _Log, mounted: _Scan | None = None) -> None:
    known = _known(entries, scan, mounted)
    claimed: dict[str, str] = {}
    for read in scan.files:
        if read.problem is not None or read.data is None:
            log.findings([read.problem] if read.problem else [])
            _refuse(log, counts, read.path, "The file was refused and nothing was recorded.")
            continue
        document_id = shipped_paths.get(read.path)
        if document_id is None:
            document_id = local_id(read.rel)
            if not user_docs.is_document_id(document_id) or len(read.path) > MAX_PATH:
                _refuse(log, counts, read.path, f"The file name cannot become a document name ({document_id[:40]}): use letters, digits and hyphens, and keep the name short. The file was refused.")
                continue
            if document_id in claimed:
                _refuse(log, counts, read.path, f"The file maps to the document name {document_id}, which {claimed[document_id]} already uses in this sync. Rename one of them. The file was refused.")
                continue
        claimed[document_id] = read.rel
        row = _existing(conn, read, document_id, shipped_paths, counts, log)
        if row is _CLASH:
            continue
        _apply_one(conn, read, read.data, document_id, row, actor, is_admin, now, run_id, counts, log, known)


_CLASH: Any = object()      # (what _existing answers when the document name or the path belongs to a different document)


def _existing(conn: sqlite3.Connection, read: _FileRead, document_id: str, shipped_paths: dict[str, str], counts: dict[str, int], log: _Log) -> sqlite3.Row | None:
    """The stored row of ``document_id`` (None when there is none), or ``_CLASH`` after refusing a file whose name or path a different document already uses."""
    row = conn.execute("SELECT path,author,origin FROM user_documents WHERE document_id=?", (document_id,)).fetchone()
    other = conn.execute("SELECT document_id FROM user_documents WHERE path=?", (read.path,)).fetchone()
    if (row is not None and row["path"] != read.path) or (row is None and other is not None) or (row is None and read.path in shipped_paths):
        _refuse(log, counts, read.path, f"The document name {document_id} or this path is already used by a different document. Rename the file. The file was refused.")
        return _CLASH
    return row


def _apply_one(conn: sqlite3.Connection, read: _FileRead, data: bytes, document_id: str, row: sqlite3.Row | None, actor: str, is_admin: bool, now: str, run_id: str, counts: dict[str, int],
               log: _Log, known: dict[str, str], via: str = "sync") -> None:
    """Judge and record one text for ``document_id`` as a sync (``via="sync"``) or an upload (``via="upload"``); the rules are the same, an upload has no disk owner and starts an ``uploaded`` document."""
    noun = "file" if via == "sync" else "document"
    digest = hashlib.sha256(data).hexdigest()
    latest = _latest(conn, document_id) if row is not None else None
    if latest is not None:
        last_sync = _latest(conn, document_id, "AND via='sync' AND kind='content'") if via == "sync" else None
        seen_before = latest["digest"] == digest or (latest["via"] in ("shipped", "mounted") and last_sync is not None and last_sync["digest"] == digest)
        if seen_before:
            counts["unchanged"] += 1
            log.add(read.path, "unchanged", f"The {noun} has not changed since the last version, so nothing was recorded.")
            return
        if via == "sync" and latest["kind"] == "withdrawn" and latest["via"] == "remove":
            before = _latest(conn, document_id, "AND accepted=1 AND kind='content'")
            if before is not None and before["digest"] == digest:
                counts["unchanged"] += 1
                log.add(read.path, "unchanged", f"{document_id} stays removed (removed by {latest['actor']}); change the file or add it again to show it.")
                return
    if row is not None and not (is_admin or row["author"] == actor):
        _refuse(log, counts, read.path, _not_author(document_id, row["author"]))
        return
    _document, findings = user_docs.lint_bytes(read.path, data, known, user_docs.current_image_names())
    if findings:
        log.findings(findings)
        if row is not None:
            number = (latest["version"] if latest is not None else 0) + 1
            _insert_version(conn, document_id, number, kind="content", digest=digest, size=len(data), body=None, now=now, disk_uid=read.uid if via == "sync" else None, actor=actor, via=via,
                            findings=findings, accepted=False, run_id=run_id)
            _refuse(log, counts, read.path, f"The {noun} has {len(findings)} findings, so it is not shown; version {(latest or {'version': 0})['version']} stays. Its text was not kept.")
        else:
            _refuse(log, counts, read.path, f"The {noun} has {len(findings)} findings, so it was not loaded.")
        return
    revived = latest is not None and latest["kind"] == "withdrawn"
    if (row is None or revived) and _live_documents(conn, row["author"] if row is not None else actor) >= MAX_DOCUMENTS_PER_AUTHOR:
        _refuse(log, counts, read.path, f"{row['author'] if row is not None else actor} already has {MAX_DOCUMENTS_PER_AUTHOR} documents, which is the limit, so this one was refused. Remove one first.")
        return
    if row is None:
        conn.execute("INSERT INTO user_documents(document_id,path,origin,author,created_at) VALUES(?,?,?,?,?)", (document_id, read.path, "synced" if via == "sync" else "uploaded", actor, now))
    number = (latest["version"] if latest is not None else 0) + 1
    _insert_version(conn, document_id, number, kind="content", digest=digest, size=len(data), body=data.decode("utf-8"), now=now, disk_uid=read.uid if via == "sync" else None, actor=actor, via=via,
                    findings=[], accepted=True, run_id=run_id)
    _prune_texts(conn, document_id, now)
    counts["loaded"] += 1
    log.add(read.path, "loaded", f"Loaded as {document_id}, version {number}.")


def _withdraw_gone(conn: sqlite3.Connection, scan: _Scan, actor: str, is_admin: bool, now: str, run_id: str, counts: dict[str, int], log: _Log) -> None:
    for row in conn.execute("SELECT document_id,path,author FROM user_documents WHERE origin='synced' ORDER BY path").fetchall():
        if row["path"] in scan.present:
            continue
        current = _latest(conn, row["document_id"], "AND accepted=1")
        if current is None or current["kind"] != "content":
            continue
        if current["via"] == "upload":
            log.add(row["path"], "kept", f"{row['document_id']} was not withdrawn: its current version was uploaded, and only an upload or a removal changes that.")
            continue
        if any(row["path"].startswith(prefix) for prefix in scan.uncertain):
            log.add(row["path"], "refused", f"{row['document_id']} was not withdrawn: its folder could not be read safely this time.")
            continue
        if not (is_admin or row["author"] == actor):
            _refuse(log, counts, row["path"], _not_author(row["document_id"], row["author"]))
            continue
        number = (_latest(conn, row["document_id"]) or {"version": 0})["version"] + 1
        _insert_version(conn, row["document_id"], number, kind="withdrawn", digest=None, size=None, body=None, now=now, disk_uid=None, actor=actor, via="sync", findings=[], accepted=True,
                        run_id=run_id)
        counts["withdrawn"] += 1
        log.add(row["path"], "withdrawn", f"The file is gone, so {row['document_id']} is withdrawn (version {number}); its history is kept.")
