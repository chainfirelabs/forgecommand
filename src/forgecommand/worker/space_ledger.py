"""FC-PX-11 S2 (ECO-D-121): the worker-wide free-space reservations of jobs that are being taken up.

Before a job downloads its inputs, and again once its packet names the repository, it reserves its granted input bytes plus an estimate of its workspace against the free space of the jobs
folder less the floor (the project cache's own floor: max(2 GiB, 10 % of the filesystem)) less what the other jobs already hold.  One lock serialises every reservation of the worker, so
concurrent accepts can never together RESERVE below the floor (admission is a hard reservation bound; what a running job writes past its estimate is the runtime space guard's, P2,
``worker/space_guard.py``: a polling guard with a bounded detection-and-stop time, not a quota).  A reservation is released when the job's folder is cleaned or its thread ends (a crash
included), or when the space guard stops the job.

The workspace estimate is twice the repository's last measured checkout size (the logical bytes the FC-PX-11 workspace evidence measured, kept here per repository) when one is known,
else the grant's ``workspace_estimate_default_bytes`` (the controller's Admin setting), else 2 GiB (a controller that does not send it).
"""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Any, Callable

from .project_cache import FLOOR_BYTES, FLOOR_FRACTION, _read_json, _write_json_atomic

LOG = logging.getLogger("forgecommand.worker")
DEFAULT_WORKSPACE_ESTIMATE_BYTES = 2 << 30      # a grant without workspace_estimate_default_bytes (an older controller)
SIZES_NAME = "workspace-sizes.json"      # under the worker's root: the last measured checkout size of each repository
MAX_REPOSITORIES = 256      # the sizes record keeps the most recently measured repositories only


def _whole(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 1 else None


def on_disk_bytes(directory: Path) -> int:
    """The allocated bytes under ``directory`` (S2-FIX: a resumed job's re-reservation); 0 for a folder that is gone, unreadable entries are skipped."""
    total = 0
    for top, _dirs, names in os.walk(directory):
        for name in names:
            try:
                total += os.lstat(os.path.join(top, name)).st_blocks * 512
            except OSError:
                continue
    return total


class SpaceLedger:
    def __init__(self, root: Path, *, statvfs: Callable[[str], Any] | None = None) -> None:
        self.sizes_path = Path(root) / SIZES_NAME
        self.statvfs = statvfs or os.statvfs      # (a test replaces it to hold the free space to a number)
        self._lock = threading.Lock()
        self._held: dict[str, int] = {}
        self._usage: dict[str, tuple[int | None, bool]] = {}      # (P2: the space guard's last measurement of each running job's workspace, and whether it was complete)
        self._pressure: str | None = None      # (P2, ECO-D-133: set by the space guard while free space less the projected growth is below the floor; every reservation is refused)
        self._degraded: str | None = None      # (P3, ECO-D-138: set by the space guard while a stopped agent's processes outlive SIGKILL, the DEGRADED state; every reservation is refused)
        self.gate: Callable[[], None] | None = None      # (P4 S1, ECO-D-142: the space guard's reconciliation, run before any reservation; until it succeeds the ledger is DEGRADED)

    # ---- the estimate
    def known_size(self, repository_id: str | None) -> int | None:
        if not repository_id:
            return None
        body = _read_json(self.sizes_path) or {}
        sizes = body.get("sizes") if isinstance(body.get("sizes"), dict) else {}
        return _whole(sizes.get(repository_id))

    def note_size(self, repository_id: str | None, logical_bytes: Any) -> None:
        """Record a repository's measured checkout size (best effort: a failure only means the next job uses the default estimate)."""
        size = _whole(logical_bytes)
        if not repository_id or size is None or len(repository_id) > 255:
            return
        with self._lock:
            try:
                body = _read_json(self.sizes_path) or {}
                sizes = {key: value for key, value in (body.get("sizes") or {}).items() if isinstance(key, str) and _whole(value) is not None} if isinstance(body.get("sizes"), dict) else {}
                sizes.pop(repository_id, None)
                sizes[repository_id] = size      # (newest last)
                _write_json_atomic(self.sizes_path, {"version": 1, "sizes": dict(list(sizes.items())[-MAX_REPOSITORIES:])})
            except OSError:
                LOG.warning("the measured workspace size could not be recorded")

    def estimate(self, grant: dict[str, Any], repository_id: str | None) -> int:
        known = self.known_size(repository_id)
        if known is not None:
            return 2 * known
        return _whole(grant.get("workspace_estimate_default_bytes")) or DEFAULT_WORKSPACE_ESTIMATE_BYTES

    # ---- reservations
    def free_and_floor(self, directory: Path) -> tuple[int, int]:
        path = Path(directory)
        while not path.exists() and path.parent != path:
            path = path.parent      # (the jobs folder is made by the first job; its filesystem is the parent's)
        vfs = self.statvfs(str(path))
        return vfs.f_bavail * vfs.f_frsize, max(FLOOR_BYTES, int(vfs.f_blocks * vfs.f_frsize * FLOOR_FRACTION))

    def reserve(self, job_id: str, needed: int, directory: Path) -> str | None:
        """Hold ``needed`` bytes for ``job_id`` (replacing what it held).  None when it fits; otherwise the short proof of the refusal, and the job's earlier reservation stays until released.
        While the space guard holds the ledger under pressure (P2, ECO-D-133), or the worker is DEGRADED (P3, ECO-D-138), every reservation is refused, whatever it asks for; the caller's refusal path is unchanged (before the accept
        an uncharged ``insufficient_space`` stop).  The space guard's recovery state is reconciled first (P4 S1, ``gate``): no reservation is granted before that."""
        if self.gate is not None:
            self.gate()      # (outside the lock: the reconciliation sets the DEGRADED flag through this ledger)
        with self._lock:
            if self._degraded is not None:
                return f"space guard: this worker is {self._degraded}"[:300]
            if self._pressure is not None:
                return f"space guard: the jobs folder is under space pressure ({self._pressure})"
            others = sum(value for key, value in self._held.items() if key != job_id)
            try:
                free, floor = self.free_and_floor(directory)
            except OSError as exc:
                return f"the free space of the jobs folder could not be read ({type(exc).__name__})"
            room = free - floor - others
            if needed > room:
                return f"needed {needed} bytes vs free-floor-reserved {max(room, 0)} (free {free}, floor {floor}, reserved {others})"
            self._held[job_id] = needed
            return None

    def hold(self, job_id: str, needed: int) -> None:
        """Hold ``needed`` bytes for ``job_id`` without the check (S2-FIX: a job resumed after a restart whose bytes do not fit still holds them, so no new work is admitted into them)."""
        with self._lock:
            self._held[job_id] = needed

    def release(self, job_id: str) -> None:
        with self._lock:
            self._held.pop(job_id, None)
            self._usage.pop(job_id, None)

    def held(self, job_id: str) -> int | None:
        with self._lock:
            return self._held.get(job_id)

    # ---- the space guard (P2, ECO-D-133: worker/space_guard.py)
    def note_usage(self, job_id: str, used: int | None, complete: bool) -> None:
        """Reconcile a running job's reservation with its measured workspace: the measurement is kept beside the reservation (the reservation itself is never lowered by it, so admission
        stays as conservative as before)."""
        with self._lock:
            if job_id in self._held:
                self._usage[job_id] = (used, complete)

    def usage(self, job_id: str) -> tuple[int | None, bool] | None:
        with self._lock:
            return self._usage.get(job_id)

    def set_pressure(self, why: str | None) -> None:
        with self._lock:
            self._pressure = why[:200] if why is not None else None

    def pressure(self) -> str | None:
        with self._lock:
            return self._pressure

    def set_degraded(self, why: str | None) -> None:
        with self._lock:
            self._degraded = why[:200] if why is not None else None

    def degraded(self) -> str | None:
        with self._lock:
            return self._degraded

    def reserved(self) -> int:
        with self._lock:
            return sum(self._held.values())
