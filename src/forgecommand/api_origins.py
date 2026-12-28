"""FC-41.4 NF3e2b: the one in-memory holder of the browser origins the authenticated listener accepts.

The origins are the ``--api-allow-origin`` flags (fixed when the controller starts) together with the saved ``api_allow_origins`` (which a save changes while the controller
runs).  Each request takes ONE immutable snapshot at its start and uses it for every origin decision of that request, so a save that lands mid-request never mixes two
generations.  The ``api-listener.json`` record is only a diagnostic projection of the holder, rewritten after each change; the holder, not the record, decides.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Iterable


class OriginHolder:
    """Flag origins (never removed by a save) plus the current saved list; ``current()`` is the request's snapshot."""

    def __init__(self, flags: Iterable[str] = (), saved: Iterable[str] = ()) -> None:
        self._lock = threading.Lock()
        self._flags: tuple[str, ...] = tuple(dict.fromkeys(flags))
        self._saved: tuple[str, ...] = tuple(dict.fromkeys(saved))
        self._snapshot: tuple[str, ...] = self._merge()
        self._request = threading.local()

    def _merge(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self._flags, *self._saved)))

    @property
    def flags(self) -> tuple[str, ...]:
        return self._flags

    def snapshot(self) -> tuple[str, ...]:
        """The origins accepted now: an immutable tuple, replaced whole (never edited) when the saved list changes."""
        return self._snapshot

    def set_saved(self, saved: Iterable[str]) -> bool:
        """Make ``saved`` the current saved list; the flag origins stay.  True when the accepted origins changed."""
        with self._lock:
            self._saved = tuple(dict.fromkeys(saved))
            merged = self._merge()
            changed = merged != self._snapshot
            self._snapshot = merged
            return changed

    def begin_request(self) -> tuple[str, ...]:
        shot = self._snapshot
        self._request.shot = shot
        return shot

    def end_request(self) -> None:
        self._request.shot = None

    def current(self) -> tuple[str, ...]:
        """The snapshot of the request this thread is handling, or the live one outside a request."""
        shot = getattr(self._request, "shot", None)
        return self._snapshot if shot is None else shot


Projector = Callable[[tuple[str, ...]], None]
