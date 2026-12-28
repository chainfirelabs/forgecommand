"""What this machine shows about the model server behind each endpoint it serves (FC-43g).

The worker observes its own endpoint with the shared ``model_change.observe`` (declared sources only) and sends names and digests, never file contents.  The catalog is always read through the
endpoint's URL and the worker's network policy.  A file's digest is reused while the file's (inode, size, mtime) is unchanged, for at most ``CACHE_SECONDS``.  A failed observation never
raises: it is reported as the names of the sources that could not be read.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from ..model_change import Seams, observe
from .config import WorkerConfig, WorkerEndpoint

CACHE_SECONDS = 600.0
_KEYS = ("served_model_id", "catalog_digest", "harness_digest", "config_digest", "build")
_ALL_SOURCES = ("catalog", "harness", "configuration")
_MAX_LENGTH = {"served_model_id": 200, "build": 512}     # the protocol schema's bounds: a longer value is left out rather than making the whole report invalid


@dataclass(frozen=True)
class _Target:
    """The two facts ``observe`` reads from an endpoint."""

    url: str
    provider: str = "worker"


class IdentityObserver:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic, seams: Seams | None = None) -> None:
        self._clock = clock
        self._seams = seams if seams is not None else Seams()
        self._cache: dict[str, tuple[tuple[int, int, int], str, float]] = {}
        self._lock = threading.Lock()

    def _hash_file(self, path: str, limit: int) -> str:
        try:
            info = os.stat(path)
            key = (info.st_ino, info.st_size, info.st_mtime_ns)
        except OSError:
            return self._seams.hash_file(path, limit)       # raises the plain reason
        now = self._clock()
        with self._lock:
            hit = self._cache.get(path)
        if hit is not None and hit[0] == key and now - hit[2] <= CACHE_SECONDS:
            return hit[1]
        digest = self._seams.hash_file(path, limit)
        with self._lock:
            self._cache[path] = (key, digest, now)
        return digest

    def observe(self, config: WorkerConfig, endpoint: WorkerEndpoint) -> dict[str, Any]:
        """The identity body for one endpoint: digests and names only.  Never raises."""
        try:
            policy = config.policy()
            seams = Seams(fetch=self._seams.fetch, run=self._seams.run, hash_file=self._hash_file)
            result = observe(_Target(url=endpoint.url), endpoint.identity_sources or {}, seams, model=endpoint.served_model_id, policy=policy, declared_only=True)  # type: ignore[arg-type]
        except Exception:  # noqa: BLE001 - an observation failure is only "could not read"
            return {"could_not_read": list(_ALL_SOURCES)}
        if result.identity is None:
            names = sorted({str(item.get("source")) for item in result.problems if item.get("source") in _ALL_SOURCES}, key=_ALL_SOURCES.index)
            return {"could_not_read": names or list(_ALL_SOURCES)}
        return {key: result.identity[key] for key in _KEYS
                if isinstance(result.identity.get(key), str) and 0 < len(result.identity[key]) <= _MAX_LENGTH.get(key, 64)}


_DEFAULT = IdentityObserver()


def default_observer() -> IdentityObserver:
    return _DEFAULT
