"""Small stat-keyed caches for operator files that are re-read on hot paths (FR-39).

A value built from a file is reused until the file's identity or content-bearing metadata changes.  The key is
``(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)``: size and modification time as asked, plus the inode and
the change time, which user code cannot set backwards, so replacing or rewriting the file always changes the key.

Two guards keep the cache from ever serving stale content:

* A value is stored only when the file was unchanged between the stat taken before reading and the stat taken
  after, so a torn read is never cached.
* A file whose modification or change time is within the last two seconds is not cached at all.  Timestamps have a
  coarse granularity, so a second same-size rewrite inside one tick could otherwise be invisible.

A missing or unreadable file is never cached: the loader runs and raises its own plain error.
"""
from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict
from typing import Any, Callable

_RECENT_NS = 2_000_000_000


def file_key(path: str | os.PathLike[str]) -> tuple[int, int, int, int, int] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class StatKeyedCache:
    def __init__(self, limit: int = 32) -> None:
        self._limit = limit
        self._entries: "OrderedDict[Any, tuple[tuple[int, int, int, int, int], Any]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, path: str | os.PathLike[str], build: Callable[[], Any], *, scope: Any = None) -> Any:
        """The value ``build()`` produced for the file's current state; ``scope`` distinguishes builds from one path."""
        key = file_key(path)
        if key is None:
            return build()
        slot = (os.fspath(path), scope)
        with self._lock:
            hit = self._entries.get(slot)
            if hit is not None and hit[0] == key:
                self._entries.move_to_end(slot)
                return hit[1]
        value = build()
        if file_key(path) == key and time.time_ns() - max(key[3], key[4]) > _RECENT_NS:
            with self._lock:
                self._entries[slot] = (key, value)
                self._entries.move_to_end(slot)
                while len(self._entries) > self._limit:
                    self._entries.popitem(last=False)
        return value

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
