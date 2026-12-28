"""FC-40.1b2: the user documents as data, for the Docs page.  Read only: the index and one document's blocks, from ``user_docs.docs_source()`` and (FC-40.1c5) the documents
loaded by docs sync, which the controller database records.  A document's current version is its newest accepted version; a withdrawn document, a refused version and a version whose text
was not kept are never served.  A shipped document is served from the stored text only while that text came from a sync or an upload of the shipped text that is still current.

The set is parsed once per digest of its manifest and files and kept in memory (at most ``MAX_CACHED`` entries); a changed file has a new digest and is parsed again.  The documents in
``user_docs.LINT_ALLOWANCE`` are not listed or served until their content work (FC-40.2).  Nothing is written and no HTML is produced."""
from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import user_docs

if TYPE_CHECKING:
    from .database import Database

MAX_CACHED = 400
_CACHE: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()      # the handler serves requests on several threads


def _digest(source: str, root: Path, paths: list[str], manifest: bytes) -> str:
    h = hashlib.sha256(f"{source}\0{root}\0".encode())      # the same text from the other source is another entry
    h.update(manifest)
    h.update(("\0images\0" + "\0".join(sorted(user_docs.image_names(root)))).encode("utf-8"))   # an image added or removed changes which documents read clean
    record = user_docs.alias_file(root)      # a changed alias record changes which old links work
    try:
        h.update(b"\0aliases\0" + (record.read_bytes() if record is not None else b"none"))
    except OSError:
        h.update(b"\0aliases\0unreadable")
    for path in paths:
        full = root / path
        h.update(b"\0" + path.encode("utf-8") + b"\0")
        try:
            h.update(full.read_bytes() if full.is_file() and not full.is_symlink() else b"missing")
        except OSError:
            h.update(b"unreadable")
    return h.hexdigest()


def _file_sha(full: Path) -> str | None:
    try:
        return hashlib.sha256(full.read_bytes()).hexdigest() if full.is_file() and not full.is_symlink() else None
    except OSError:
        return None


def _loaded() -> dict[str, Any]:
    source, root, note = user_docs.docs_source()
    manifest_file = root / (user_docs.MANIFEST_PATH if source == "checkout" else "USER-DOCS.txt")
    manifest = manifest_file.read_bytes() if manifest_file.is_file() else b""
    paths = [p for p in user_docs.read_manifest(manifest.decode("utf-8", "replace")) if p not in user_docs.LINT_ALLOWANCE]
    key = _digest(source, root, paths, manifest)
    with _LOCK:
        hit = _CACHE.get(key)
    if hit is not None:
        return hit
    parsed, findings = user_docs.lint_manifest(root, paths)
    entries = [{"id": user_docs.document_id(p), "path": p, "document": parsed[p], "findings": len(findings[p]), "sha": _file_sha(root / p)} for p in paths]
    value = {"source": source, "note": note, "entries": entries}
    with _LOCK:
        _put(key, value)
    return value


def _put(key: str, value: dict[str, Any]) -> None:
    """Add one entry under the lock the caller holds, dropping the oldest ones past ``MAX_CACHED``."""
    while len(_CACHE) >= MAX_CACHED:
        _CACHE.pop(next(iter(_CACHE)))
    _CACHE[key] = value


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def cached_count() -> int:
    return len(_CACHE)


_CURRENT_SQL = (
    "SELECT d.document_id,d.path,d.origin,d.author,v.version,v.kind,v.digest,v.body,v.actor,v.via,"
    "(SELECT s.digest FROM user_document_versions s WHERE s.document_id=d.document_id AND s.via='shipped' ORDER BY s.version DESC LIMIT 1) AS shipped_digest "
    "FROM user_documents d JOIN user_document_versions v ON v.version_id="
    "(SELECT c.version_id FROM user_document_versions c WHERE c.document_id=d.document_id AND c.accepted=1 ORDER BY c.version DESC LIMIT 1) "
    "ORDER BY d.path")


def _parse_stored(row: Any, known: dict[str, str], known_key: str) -> dict[str, Any] | None:
    """The parsed text of a stored version (cached by its digest and the set of served names), or None when it does not read clean."""
    images = user_docs.current_image_names()
    key = f"stored\0{row['digest']}\0{row['path']}\0{known_key}\0{','.join(sorted(images))}"   # relative links resolve from the path, so the same text at two paths is two entries
    with _LOCK:
        hit = _CACHE.get(key)
    if hit is None:
        document, findings = user_docs.lint_bytes(row["path"], row["body"].encode("utf-8"), known, images)
        hit = {"document": document if not findings else None}
        with _LOCK:
            _put(key, hit)
    return hit["document"]


def _served(db: Database) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """(the shipped source, every served document in listing order).  A database error propagates."""
    loaded = _loaded()
    rows = [r for r in db.query(_CURRENT_SQL) if r["kind"] == "content" and r["body"] is not None]
    by_id = {r["document_id"]: r for r in rows}
    stored = [r for r in rows if r["origin"] in ("synced", "uploaded", "mounted")]
    shipped_ids = {e["id"] for e in loaded["entries"]}
    stored = [r for r in stored if r["document_id"] not in shipped_ids]
    known = {e["path"]: e["id"] for e in loaded["entries"]}
    known.update({r["path"]: r["document_id"] for r in stored})
    known_key = hashlib.sha256("\0".join(f"{p}\0{i}" for p, i in sorted(known.items())).encode()).hexdigest()
    out: list[dict[str, Any]] = []
    for e in loaded["entries"]:
        row = by_id.get(e["id"])
        item = {"id": e["id"], "path": e["path"], "title": (e["document"] or {}).get("title") or e["path"], "origin": "shipped", "author": None,
                "lint": "clean" if e["findings"] == 0 else "findings", "findings": e["findings"], "version": None, "document": e["document"]}
        if row is not None and row["via"] in ("sync", "upload") and e["sha"] is not None and row["shipped_digest"] == e["sha"]:
            document = _parse_stored({**dict(row), "path": e["path"]}, known, known_key)
            if document is not None:
                item.update(title=document.get("title") or e["path"], author=row["actor"], lint="clean", findings=0, version=row["version"], document=document)
        out.append(item)
    for r in stored:
        document = _parse_stored(r, known, known_key)
        if document is not None:
            out.append({"id": r["document_id"], "path": r["path"], "title": document.get("title") or r["path"], "origin": r["origin"], "author": r["author"], "lint": "clean",
                        "findings": 0, "version": r["version"], "document": document})
    return loaded, out


def index(db: Database) -> dict[str, Any]:
    """GET /api/v1/docs: where the shipped documents come from and each served document in index order (the shipped set as listed, then the loaded ones by path; the Docs page lists titles A to Z, issue row 88)."""
    loaded, items = _served(db)
    return {"schema_version": "1.0", "source": loaded["source"], "note": loaded["note"],
            "documents": [{k: v for k, v in i.items() if k != "document"} for i in items]}


def document(db: Database, doc_id: str) -> dict[str, Any] | None:
    """GET /api/v1/docs/<id>: the document's blocks, or None when no listed document has this id (a path is never looked up)."""
    if not user_docs.is_document_id(doc_id):
        return None
    for i in _served(db)[1]:
        if i["id"] == doc_id and i["document"] is not None:
            body = i["document"]
            # FC-40.1g: the listed id (a stored document's parsed body names a path id); a copy only when it differs, so the cached parse is never changed
            return body if body.get("id") == i["id"] else {**body, "id": i["id"]}
    return None
