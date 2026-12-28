"""RC-F2: when this worker may say it takes shared folders.

The report says ``folders`` only when every start check held and the agent's launch can take the placed copies.  The launch can: the executor passes the copies to it and
``runtime/acp_supervisor.py`` accepts them for a worker's ledger, so ``LAUNCH_TAKES_COPIES`` is True.

The start checks, all of them:

* the snapshot root was made, 0700, and is not a link;
* the memory folder, when ``snapshot_memory_dir`` is set, passed (a bad one stops the worker from starting, so a report never goes out for it);
* on a pod, the snapshot volume is a memory filesystem.  A pod that cannot show that says nothing about folders; it does not fall back to disk.
"""
from __future__ import annotations

import logging
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import ConductorError
from ..folder_snapshot import MAX_TOTAL_BYTES
from . import placement
from .snapshots import SNAPSHOT_DIRECTORY, SnapshotError, SnapshotRoot

LOG = logging.getLogger(__name__)

#: Whether the agent's launch takes the placed copies (RC-F2c): the executor passes them to the launch and the supervisor mounts them.
LAUNCH_TAKES_COPIES = True
FEATURE = "folders"
POD_STORE = "store"      # (the pod worker's own folder inside the snapshot volume, whose mount point it does not own)


@dataclass(frozen=True)
class FoldersReport:
    """What the report may say: the feature word and where a new copy would be written (``memory`` or ``disk``)."""

    storage: str
    feature: str = FEATURE


def folders_report(config: Any, *, pod: bool = False, launch_takes_copies: bool | None = None) -> FoldersReport | None:
    """The folders members of a report, or None when any condition fails.  ``launch_takes_copies`` is for tests; production reads ``LAUNCH_TAKES_COPIES``."""
    if not (LAUNCH_TAKES_COPIES if launch_takes_copies is None else launch_takes_copies):
        return None
    base = getattr(config, "root", None)
    if base is None:
        return None
    try:
        disk = SnapshotRoot(Path(base) / SNAPSHOT_DIRECTORY)
        memory = placement.memory_root(config)
        roots = [disk] + ([memory] if memory is not None else [])
        for root in roots:
            root.ensure()
            if stat.S_IMODE(os.lstat(root.directory).st_mode) != 0o700:
                return None
    except (ConductorError, OSError):
        LOG.info("the snapshot folders did not pass their start checks, so this worker does not report folders")
        return None
    memory_ready = memory is not None and placement.memory_ready(memory, MAX_TOTAL_BYTES)
    if pod and not memory_ready:
        return None
    return FoldersReport(storage=placement.MEMORY if memory_ready else placement.DISK)


def features_of(config: Any, base: tuple[str, ...], *, pod: bool = False) -> list[str]:
    """The feature words of a report: ``base`` plus ``folders`` when the gate lets it."""
    found = folders_report(config, pod=pod)
    return list(base) + ([found.feature] if found is not None and found.feature not in base else [])


def prepare_pod_snapshot_dir(mount: str | Path) -> Path | None:
    """Make the pod's own folder (0700) inside the snapshot volume, only when the volume is a memory filesystem; None otherwise (nothing is made on any other filesystem)."""
    volume = Path(mount)
    try:
        if not stat.S_ISDIR(os.lstat(volume).st_mode) or placement.filesystem_type(str(volume)) != placement.TMPFS_MAGIC:
            return None
        store = volume / POD_STORE
        store.mkdir(mode=0o700, exist_ok=True)
        os.chmod(store, 0o700)
        return placement.check_memory_dir(store)
    except (ConductorError, OSError, SnapshotError):
        return None
