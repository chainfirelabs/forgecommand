"""Controller behavior for the policy, retry and capacity documents it holds (Stage 17b.3a, D-041).

``Controller.policy_body``, ``policy``, ``retry_policy_body`` and ``retry_policy`` used to be read from the files once, when the controller started.  They are now the controller's
own current versions (see ``policy_store``): each access looks at which version is newest, and re-reads only when that moved, so a change made at the Admin page or at the
workstation is seen by new work at once, with no restart.  ``registry`` is the repository registry with each repository's newest profile assignment applied (the registry file
is never rewritten).

The newest version numbers are read through one small read-only connection, because they are asked for very often; the documents themselves are read, verified against their
digest and parsed once per version.
"""
from __future__ import annotations

import sqlite3
import threading
import weakref
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .errors import ConfigurationError
from .failures import RetryPolicy
from .policy import PolicyEngine
from .policy_store import CAPACITY, COLUMNS, POLICIES, RETRY, Current, PolicyStore, PolicyStoreError, _row_current, digest_of, file_document
from .repositories import RepositoryRegistry


class PolicyDocumentsMixin:
    def _init_policy_documents(self) -> None:
        """Called once the database is open: import the files as version 1 on the first start (never from a read-only view), and prepare the per-version caches."""
        self._policy_lock = threading.RLock()
        self._policy_cache: dict[str, tuple[int, Any]] = {}
        self._policy_derived: dict[str, tuple[int, Any]] = {}
        self._policy_reader: sqlite3.Connection | None = None
        self._registry_cache: tuple[tuple[int, int], RepositoryRegistry] | None = None
        if not self.read_only:
            PolicyStore(self.db).import_first_start(self.settings)

    # ---- the cheap "what is newest" question
    def _policy_heads(self) -> tuple[dict[str, int], int]:
        """The newest version of each stored document and the newest profile assignment, read through one read-only connection kept for this controller."""
        with self._policy_lock:
            if self._policy_reader is None:
                path = Path(self.db.path)
                reader = sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True, timeout=30, check_same_thread=False)
                reader.row_factory = sqlite3.Row
                weakref.finalize(self, reader.close)
                self._policy_reader = reader
            heads = {str(row[0]): int(row[1]) for row in self._policy_reader.execute("SELECT doc_key,MAX(version) FROM policy_document_versions GROUP BY doc_key")}
            assignment = self._policy_reader.execute("SELECT COALESCE(MAX(assignment_id),0) FROM repository_profile_assignments").fetchone()[0]
            return heads, int(assignment)

    def _policy_document(self, key: str) -> Current:
        """The newest stored version of a document (parsed once per version, verified against its digest).  A document that was never stored is read from its file, as a version
        0 (a read-only view of a database that has not been started yet); a stored version that cannot be trusted raises."""
        heads, _assignment = self._policy_heads()
        version = heads.get(key, 0)
        with self._policy_lock:
            cached = self._policy_cache.get(key)
            if cached is not None and cached[0] == version:
                return cached[1]
            if version == 0:
                document = file_document(self.settings, key)
                found = Current(key, 0, document, digest_of(document), "first-start", "", "controller", "not imported yet")
            else:
                rows = self.db.query(f"SELECT {COLUMNS} FROM policy_document_versions WHERE doc_key=? AND version=?", (key, version))
                if not rows:
                    raise PolicyStoreError("A stored policy document could not be read, so no new work is started under it.")
                found = _row_current(rows[0])
            self._policy_cache[key] = (version, found)
            self._policy_derived.pop(key, None)
            return found

    def _policy_object(self, key: str, build: Any) -> Any:
        found = self._policy_document(key)
        with self._policy_lock:
            derived = self._policy_derived.get(key)
            if derived is not None and derived[0] == found.version and derived[2] is found:
                return derived[1]
            value = build(found.document)
            self._policy_derived[key] = (found.version, value, found)
            return value

    @property
    def policy_body(self) -> dict[str, Any]:
        return self._policy_document(POLICIES).document

    @property
    def policy(self) -> PolicyEngine:
        return self._policy_object(POLICIES, PolicyEngine)

    @property
    def retry_policy_body(self) -> dict[str, Any]:
        return self._policy_document(RETRY).document

    @property
    def retry_policy(self) -> RetryPolicy:
        return self._policy_object(RETRY, RetryPolicy)

    def current_policy_versions(self) -> dict[str, int]:
        """The newest stored version of each document (0: not imported yet)."""
        heads, _assignment = self._policy_heads()
        return {key: heads.get(key, 0) for key in (POLICIES, RETRY, CAPACITY)}

    # ---- the registry with the controller's profile assignments applied
    @property
    def registry(self) -> RepositoryRegistry:
        base = self._registry_base
        try:
            _heads, assignment = self._policy_heads()
        except AttributeError:
            return base          # (only while the controller is still being built and has no database yet; a database error must not be answered with the registry file's profiles)
        if assignment == 0:
            return base
        with self._policy_lock:
            cached = self._registry_cache
            if cached is not None and cached[0] == (id(base), assignment):
                return cached[1]
            rows = self.db.query("""SELECT a.repository_id,a.profile FROM repository_profile_assignments a
                                    WHERE a.assignment_id=(SELECT MAX(assignment_id) FROM repository_profile_assignments WHERE repository_id=a.repository_id)""")
            chosen = {str(row["repository_id"]): str(row["profile"]) for row in rows}
            overlay = base.with_profiles(chosen)
            self._registry_cache = ((id(base), assignment), overlay)
            return overlay

    @registry.setter
    def registry(self, value: RepositoryRegistry) -> None:
        self._registry_base = value
        self._registry_cache = None

    def repository_policy_profile(self, repository_id: str) -> str:
        """The policy profile a repository uses now (its newest assignment, else the registry's)."""
        return self.registry.get(repository_id).policy_profile

