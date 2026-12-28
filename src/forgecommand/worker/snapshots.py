"""RC-F2: where a worker keeps the copies of shared folders it was sent, and how it removes them.

A copy lives in ``<snapshot root>/<job_id>/``, never in the job folder, so none of the job folder's retention rules reach it.  The trees an agent mounts go in
``<job_id>/g<n>/``.  The file ``<job_id>/record.json`` sits beside them, outside every tree, and lists what was placed.  Write the record entry before the first byte of a tree, so a
crash in the middle of a placement still leaves a record to remove.

When a copy goes, ``drop_snapshots`` first writes one tombstone per grant to ``<root>/snapshot-tombstones/`` (same volume, 0700) and only then deletes the folder.  A tombstone says
``removed`` for a copy that was placed and ``never_placed`` for a copy the packet listed and the worker never wrote.  The worker keeps a tombstone until the controller acknowledges it
(``ack``).  Nothing here talks to the controller.

``sweep`` runs at start-up, before any job is resumed.  It deletes the folders of jobs whose agent cannot be alive, keeps the ones whose agent may be alive and holds, in memory, the ones
it cannot judge until a later tick can.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from ..errors import ConductorError
from ..worker_protocol import job_id_ok

LOG = logging.getLogger(__name__)

SNAPSHOT_DIRECTORY = "snapshots"
TOMBSTONE_DIRECTORY = "snapshot-tombstones"
RECORD_NAME = "record.json"
REMOVED = "removed"
NEVER_PLACED = "never_placed"
ALIVE, GONE, UNKNOWN = "alive", "gone", "unknown"      # (what the start-up sweep can say about a job's agent)
_PACKET_FILES = ("run-packet.json", "inputs/packet")


class SnapshotError(ConductorError):
    """A snapshot path or record the worker will not use."""


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def pairs_of(items: Any) -> list[tuple[str, str]]:
    """``(grant_id, manifest_digest)`` for each entry of a packet's ``directory_snapshots`` (or of a list of pairs); entries without a grant id are left out."""
    found: list[tuple[str, str]] = []
    for item in items if isinstance(items, (list, tuple)) else ():
        if isinstance(item, Mapping):
            grant, digest = item.get("grant_id"), item.get("manifest_digest")
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            grant, digest = item
        else:
            continue
        if isinstance(grant, str) and grant:
            found.append((grant, digest if isinstance(digest, str) else ""))
    return found


def expected_of_packet(packet: Any) -> list[tuple[str, str]]:
    return pairs_of(packet.get("directory_snapshots")) if isinstance(packet, Mapping) else []


def expected_of_folder(folder: Path) -> list[tuple[str, str]]:
    """The copies a job's stored packet lists, read from its job folder (empty when no packet can be read)."""
    for name in _PACKET_FILES:
        with contextlib.suppress(OSError, ValueError):
            found = expected_of_packet(json.loads((Path(folder) / name).read_text(encoding="utf-8")))
            if found:
                return found
    return []


class SnapshotRoot:
    """One directory of copies.  ``storage`` is ``disk`` or ``memory``, as the worker really wrote it; ``tombstones`` defaults to a sibling of the directory."""

    def __init__(self, directory: str | Path, *, tombstones: str | Path | None = None, storage: str = "disk") -> None:
        self.directory = Path(directory)
        self.tombstones = Path(tombstones) if tombstones is not None else self.directory.parent / TOMBSTONE_DIRECTORY
        self.storage = storage
        self.held: dict[str, str] = {}      # (job id -> why the sweep could not decide; in memory, tried again on each tick)

    # ---- the folders
    def ensure(self) -> None:
        """Make the root and the tombstone folder, 0700.  A link in either place is refused."""
        for folder in (self.directory, self.tombstones):
            if folder.is_symlink():
                raise SnapshotError("The worker's snapshot folder is a link, so it was not used.")
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(folder, 0o700)

    def path(self, job_id: str) -> Path:
        if not job_id_ok(job_id) or job_id in (".", ".."):
            raise SnapshotError("The job id is not a plain name, so no snapshot folder was made for it.")
        return self.directory / job_id

    def tree(self, job_id: str, number: int) -> Path:
        """The folder of grant number ``number`` for this job: ``<job_id>/g<n>/``."""
        if isinstance(number, bool) or not isinstance(number, int) or number < 0:
            raise SnapshotError("The snapshot number is not a plain count.")
        return self.path(job_id) / f"g{number}"

    # ---- the record
    def read_record(self, job_id: str) -> list[dict[str, Any]]:
        try:
            body = json.loads((self.path(job_id) / RECORD_NAME).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        entries = body.get("snapshots") if isinstance(body, dict) else None
        return [dict(item) for item in entries if isinstance(item, dict) and isinstance(item.get("grant_id"), str)] if isinstance(entries, list) else []

    def record_placed(self, job_id: str, grant_id: str, manifest_digest: str, size: int, *, placed_at: str | None = None) -> None:
        """Add (or replace) the entry for one grant; the job folder is made 0700 if it is not there yet."""
        folder = self.path(job_id)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        entries = [item for item in self.read_record(job_id) if item["grant_id"] != grant_id]
        entries.append({"grant_id": grant_id, "manifest_digest": manifest_digest, "bytes": int(size), "storage": self.storage, "placed_at": placed_at or _now()})
        _write_atomic(folder / RECORD_NAME, json.dumps({"snapshots": entries}, sort_keys=True).encode("utf-8"))

    # ---- removal
    def drop_snapshots(self, job_id: str, expected: Iterable[Any] = ()) -> bool:
        """Write the tombstones, then delete ``<job_id>/``.  True when the folder is gone.  Safe to call again.

        ``expected`` are the copies the job's packet listed.  Each one with no record entry gets a ``never_placed`` tombstone."""
        folder = self.path(job_id)
        wanted = pairs_of(list(expected))
        if not os.path.lexists(folder) and not wanted:
            self.held.pop(job_id, None)
            return True
        placed = self.read_record(job_id) if folder.is_dir() and not folder.is_symlink() else []
        entries = [(item["grant_id"], str(item.get("manifest_digest") or ""), REMOVED, str(item.get("storage") or self.storage)) for item in placed]
        known = {item["grant_id"] for item in placed}
        entries += [(grant, digest, NEVER_PLACED, self.storage) for grant, digest in wanted if grant not in known]
        for grant, digest, outcome, storage in entries:
            try:
                self._write_tombstone(job_id, grant, digest, outcome, storage)
            except OSError:
                LOG.warning("job %s: a snapshot tombstone could not be written; the copy is removed all the same", job_id)
        if not _remove_folder(folder):
            return False
        self.held.pop(job_id, None)
        return True

    def _tombstone_path(self, job_id: str, grant_id: str) -> Path:
        return self.tombstones / f"{job_id}.{hashlib.sha256(grant_id.encode('utf-8')).hexdigest()[:24]}.json"

    def has_tombstone(self, job_id: str, grant_id: str) -> bool:
        """True when this grant's tombstone for the job is written.  Reads only; a file that cannot be checked counts as absent."""
        try:
            return self._tombstone_path(job_id, grant_id).exists()
        except OSError:
            return False

    def _write_tombstone(self, job_id: str, grant_id: str, digest: str, outcome: str, storage: str) -> None:
        target = self._tombstone_path(job_id, grant_id)
        if target.exists():
            return      # (one file per job and grant: the first word stands)
        self.tombstones.mkdir(mode=0o700, parents=True, exist_ok=True)
        body = {"job_id": job_id, "grant_id": grant_id, "manifest_digest": digest, "outcome": outcome, "storage": storage, "at": _now()}
        _write_atomic(target, json.dumps(body, sort_keys=True).encode("utf-8"))

    def list_tombstones(self) -> list[dict[str, Any]]:
        """Every tombstone not yet acknowledged, oldest name first."""
        found: list[dict[str, Any]] = []
        try:
            names = sorted(name for name in os.listdir(self.tombstones) if name.endswith(".json") and not name.startswith("."))
        except OSError:
            return found
        for name in names:
            with contextlib.suppress(OSError, ValueError):
                body = json.loads((self.tombstones / name).read_text(encoding="utf-8"))
                if isinstance(body, dict) and all(isinstance(body.get(key), str) for key in ("job_id", "grant_id", "manifest_digest", "outcome", "storage", "at")):
                    found.append(body)
        return found

    def ack(self, entries: Iterable[Any]) -> int:
        """Delete the tombstone of each ``{job_id, grant_id, manifest_digest}`` the controller recorded.  An entry that matches no file, or whose digest differs, is ignored."""
        deleted = 0
        for item in entries:
            if not isinstance(item, Mapping) or not all(isinstance(item.get(key), str) for key in ("job_id", "grant_id", "manifest_digest")):
                continue
            if not job_id_ok(item["job_id"]):
                continue
            target = self._tombstone_path(item["job_id"], item["grant_id"])
            try:
                body = json.loads(target.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(body, dict) and body.get("manifest_digest") == item["manifest_digest"]:
                with contextlib.suppress(OSError):
                    target.unlink()
                    deleted += 1
        return deleted

    # ---- the start-up sweep
    def job_ids(self) -> list[str]:
        try:
            return sorted(os.listdir(self.directory))
        except OSError:
            return []

    def sweep(self, liveness: Callable[[str], str], expected: Callable[[str], Iterable[Any]] = lambda _job: ()) -> dict[str, str]:
        """Judge every folder in the root.  ``liveness(job_id)`` answers ``alive``, ``gone`` or ``unknown``.  Returns job id -> ``removed``, ``live``, ``held`` or ``ignored``."""
        outcome: dict[str, str] = {}
        for name in self.job_ids():
            if not job_id_ok(name):
                outcome[name] = "ignored"      # (not a name this worker makes: left alone)
                continue
            outcome[name] = self._settle(name, liveness, expected)
        return outcome

    def retry_held(self, liveness: Callable[[str], str], expected: Callable[[str], Iterable[Any]] = lambda _job: ()) -> dict[str, str]:
        return {name: self._settle(name, liveness, expected) for name in sorted(self.held)}

    def _settle(self, job_id: str, liveness: Callable[[str], str], expected: Callable[[str], Iterable[Any]]) -> str:
        try:
            verdict = liveness(job_id)
        except Exception:  # noqa: BLE001 - a question that cannot be answered is not an answer
            verdict = UNKNOWN
        if verdict == ALIVE:
            self.held.pop(job_id, None)
            return "live"
        if verdict == GONE:
            try:
                wanted = list(expected(job_id))
            except Exception:  # noqa: BLE001
                wanted = []
            if self.drop_snapshots(job_id, wanted):
                return "removed"
            self.held[job_id] = "the folder could not be removed"
            return "held"
        self.held[job_id] = "the agent's state could not be read"
        return "held"


# ---- helpers shared by the executor and the runner
def roots_of(runner: Any, config: Any = None) -> list[SnapshotRoot]:
    """The runner's snapshot roots; a runner that has none gets the default one under its config root (and none when there is no root)."""
    roots = getattr(runner, "snapshot_roots", None)
    if roots:
        return list(roots)
    base = getattr(config if config is not None else getattr(runner, "config", None), "root", None)
    return [SnapshotRoot(Path(base) / SNAPSHOT_DIRECTORY)] if base is not None else []


def drop_everywhere(roots: Sequence[SnapshotRoot], job_id: str, expected: Iterable[Any]) -> bool:
    """Drop the job's copies from every root.  A grant placed in any root is not also written off as never placed by another."""
    wanted = pairs_of(list(expected))
    placed: set[str] = set()
    for root in roots:
        if os.path.lexists(root.path(job_id)):
            placed.update(item["grant_id"] for item in root.read_record(job_id))
    left = [pair for pair in wanted if pair[0] not in placed]
    ok = True
    for index, root in enumerate(roots):
        ok = root.drop_snapshots(job_id, left if index == 0 else ()) and ok
    return ok


# ---- tombstones on the wire
MAX_TOMBSTONES = 8      # (the schema's maxItems for snapshot_tombstones)
_WIRE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")
_WIRE_DIGEST = re.compile(r"[0-9a-f]{64}")


def _epoch(stamp: str) -> int:
    try:
        return int(datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp())
    except ValueError:
        return 0


def wire_tombstones(roots: Sequence[SnapshotRoot], job_id: str) -> list[dict[str, Any]]:
    """This job's tombstones that nothing has acknowledged, oldest first, at most eight, in the shape the controller reads (no job id; ``at`` in seconds).
    A tombstone the controller's schema would refuse (an empty digest, an odd grant id) is left out, so it cannot make every heartbeat fail."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for root in roots:
        for item in root.list_tombstones():
            if item["job_id"] != job_id or not _WIRE_ID.fullmatch(item["grant_id"]) or not _WIRE_DIGEST.fullmatch(item["manifest_digest"]):
                continue
            found.setdefault((item["grant_id"], item["manifest_digest"]), item)
    ordered = sorted(found.values(), key=lambda item: (item["at"], item["grant_id"]))[:MAX_TOMBSTONES]
    return [{"grant_id": item["grant_id"], "manifest_digest": item["manifest_digest"], "outcome": item["outcome"], "storage": item["storage"], "at": _epoch(item["at"])} for item in ordered]


def attach_tombstones(runner: Any, job_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Put this job's unacknowledged tombstones in a heartbeat, finish or stop notice body.  Never raises: a body that cannot carry them goes without."""
    try:
        sent = wire_tombstones(roots_of(runner), job_id)
    except Exception:  # noqa: BLE001
        LOG.warning("job %s: the snapshot tombstones could not be read; the notice goes without them", job_id)
        return body
    if sent:
        body["snapshot_tombstones"] = sent
    return body


def take_acks(runner: Any, job_id: str, answer: Any) -> int:
    """Delete exactly the tombstones an answer lists in ``snapshot_acked``.  An answer without the member, or one that cannot be read, deletes nothing."""
    try:
        data = answer.json() if answer is not None else None
    except Exception:  # noqa: BLE001
        return 0
    listed = data.get("snapshot_acked") if isinstance(data, Mapping) else None
    if not isinstance(listed, list) or not listed:
        return 0
    entries = [{"job_id": job_id, "grant_id": item.get("grant_id"), "manifest_digest": item.get("manifest_digest")} for item in listed[:MAX_TOMBSTONES] if isinstance(item, Mapping)]
    return sum(root.ack(entries) for root in roots_of(runner))


def wire_removed(roots: Sequence[SnapshotRoot]) -> list[dict[str, Any]]:
    """The tombstones nothing has acknowledged, for every job, oldest first, at most eight, each with its job id.  The start-up sweep writes some for a job that is not resumed, and
    that job sends no heartbeat or notice, so the machine report carries them.  One the controller's schema would refuse is left out."""
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for root in roots:
        for item in root.list_tombstones():
            if not _WIRE_ID.fullmatch(item["job_id"]) or not _WIRE_ID.fullmatch(item["grant_id"]) or not _WIRE_DIGEST.fullmatch(item["manifest_digest"]):
                continue
            found.setdefault((item["job_id"], item["grant_id"], item["manifest_digest"]), item)
    ordered = sorted(found.values(), key=lambda item: (item["at"], item["job_id"], item["grant_id"]))[:MAX_TOMBSTONES]
    return [{"job_id": item["job_id"], "grant_id": item["grant_id"], "manifest_digest": item["manifest_digest"], "outcome": item["outcome"], "storage": item["storage"],
             "at": _epoch(item["at"])} for item in ordered]


def attach_removed(runner: Any, report: dict[str, Any]) -> dict[str, Any]:
    """Put the unacknowledged tombstones in a machine report as ``snapshot_removed``.  Never raises: a report that cannot carry them goes without."""
    try:
        sent = wire_removed(roots_of(runner))
    except Exception:  # noqa: BLE001
        LOG.warning("the snapshot tombstones could not be read; the report goes without them")
        return report
    if sent:
        report["snapshot_removed"] = sent
    return report


# ---- the copies held, on the wire (RC-F2g)
MAX_HELD = 32      # (the schema's maxItems for a report's snapshots)
_STORAGES = ("disk", "memory")
_STATE_ORDER = {"held": 0, "removing": 1, "live": 2}


def _record_of(root: SnapshotRoot, job_id: str) -> list[Any] | None:
    """The raw entries of a job's record: ``[]`` when the job has no record file, None when the file is there but cannot be read or is not a record.  Reads only."""
    target = root.path(job_id) / RECORD_NAME
    try:
        raw = target.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError:
        return None
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    entries = body.get("snapshots") if isinstance(body, dict) else None
    return entries if isinstance(entries, list) else None


def _state_of(root: SnapshotRoot, job_id: str, grant_id: str) -> str:
    """``held`` when the start-up sweep holds the job, ``removing`` when this grant's tombstone is written but the copy is still on disk, otherwise ``live``."""
    if job_id in root.held:
        return "held"
    if root.has_tombstone(job_id, grant_id):
        return "removing"
    return "live"


def wire_held(roots: Sequence[SnapshotRoot]) -> tuple[list[dict[str, Any]], int, int]:
    """The copies this worker holds, from its own records, in the report's ``snapshots`` shape.  Returns (at most 32 entries, the true total, the records that could not be read).
    Held and removing copies go first, then the oldest; an entry the controller's schema would refuse is left out.  Nothing is written."""
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    unreadable = 0
    for root in roots:
        for job_id in root.job_ids():
            if not _WIRE_ID.fullmatch(job_id) or not job_id_ok(job_id):
                continue
            entries = _record_of(root, job_id)
            if entries is None:
                unreadable += 1
                continue
            for item in entries:
                entry = _wire_entry(root, job_id, item)
                if entry is not None:
                    found.setdefault((job_id, entry["grant_id"], entry["manifest_digest"]), entry)
    ordered = sorted(found.values(), key=lambda item: (_STATE_ORDER[item["state"]], item["placed_at"], item["job_id"], item["grant_id"]))
    return ordered[:MAX_HELD], len(ordered), unreadable


def _wire_entry(root: SnapshotRoot, job_id: str, item: Any) -> dict[str, Any] | None:
    """One record entry as the schema's ``snapshot``, or None when any field would be refused."""
    if not isinstance(item, Mapping):
        return None
    grant, digest, size, placed, storage = (item.get(key) for key in ("grant_id", "manifest_digest", "bytes", "placed_at", "storage"))
    if not isinstance(grant, str) or not _WIRE_ID.fullmatch(grant) or not isinstance(digest, str) or not _WIRE_DIGEST.fullmatch(digest):
        return None
    if isinstance(size, bool) or not isinstance(size, int) or size < 0 or not isinstance(placed, str):
        return None
    storage = storage if isinstance(storage, str) and storage else root.storage
    if storage not in _STORAGES:
        return None
    return {"job_id": job_id, "grant_id": grant, "manifest_digest": digest, "bytes": size, "placed_at": _epoch(placed), "state": _state_of(root, job_id, grant), "storage": storage}


def attach_held(runner: Any, report: dict[str, Any]) -> dict[str, Any]:
    """Put the copies this worker holds in a machine report as ``snapshots``, with ``snapshots_count`` the true total.  Unreadable records are left out and logged once, with their
    count.  Never raises: a report that cannot carry the list goes without it."""
    try:
        sent, total, unreadable = wire_held(roots_of(runner))
    except Exception:  # noqa: BLE001
        LOG.warning("the folder copy records could not be read; the report goes without them")
        return report
    if unreadable:
        LOG.warning("%d folder copy records could not be read, so the report leaves them out", unreadable)
    if sent:
        report["snapshots"] = sent
        report["snapshots_count"] = total
    return report


def take_report_acks(runner: Any, answer: Any) -> int:
    """Delete exactly the tombstones a report answer lists in ``snapshot_acked`` (each entry names its job).  An answer without the member, or one that cannot be read, deletes nothing."""
    try:
        data = answer.json() if answer is not None else None
    except Exception:  # noqa: BLE001
        return 0
    listed = data.get("snapshot_acked") if isinstance(data, Mapping) else None
    if not isinstance(listed, list) or not listed:
        return 0
    entries = [{"job_id": item.get("job_id"), "grant_id": item.get("grant_id"), "manifest_digest": item.get("manifest_digest")} for item in listed[:MAX_TOMBSTONES] if isinstance(item, Mapping)]
    return sum(root.ack(entries) for root in roots_of(runner))


def job_liveness(job_id: str, *, groups: Any, ledger: Any, resumed: Iterable[str]) -> str:
    """Can this job's agent still be running?  ``alive`` if the job is one the worker resumes now, if its cgroup has members, or if its recorded supervisor is still that process.
    ``unknown`` if the cgroup or the ledger cannot be read.  Otherwise ``gone``."""
    from .job_group import GroupUnreadable, members_of
    from ..runtime.acp import process_matches
    if job_id in set(resumed):
        return ALIVE
    folder = groups.folder(job_id) if groups is not None else None
    if folder is not None:
        try:
            if members_of(folder):
                return ALIVE
        except (GroupUnreadable, OSError):
            return UNKNOWN
    try:
        rows = ledger.query("SELECT r.pid,r.boot_id,r.process_start_ticks,r.state FROM jobs j JOIN runtime_runs r ON r.runner_id=j.runner_id WHERE j.job_id=?", (job_id,))
    except Exception:  # noqa: BLE001
        return UNKNOWN
    for row in rows:
        if row["state"] in ("PREPARED", "STARTING", "READY", "RUNNING", "CANCEL_REQUESTED") and isinstance(row["pid"], int) and row["boot_id"] and row["process_start_ticks"] \
                and process_matches(int(row["pid"]), row["boot_id"], row["process_start_ticks"]):
            return ALIVE
    return GONE


def sweep_at_start(runner: Any, *, not_resumed: Iterable[str] = ()) -> dict[str, str]:
    """Before ``resume_jobs`` takes a job: make the roots, then delete every copy whose agent cannot be alive.  Never raises: a worker that cannot sweep still starts."""
    results: dict[str, str] = {}
    try:
        roots = roots_of(runner)
        if hasattr(runner, "snapshot_roots"):
            for root in roots:
                root.ensure()
        if not any(root.job_ids() for root in roots):
            return results
        skipped = set(not_resumed)
        try:
            rows = runner.ledger.query("SELECT job_id,state FROM jobs WHERE state NOT IN ('DONE','STOPPED','RELEASED','FAILED')")
            resumed = {row["job_id"] for row in rows if row["state"] == "RUNNING" and row["job_id"] not in skipped}
        except Exception:  # noqa: BLE001 - no ledger answer: nothing is judged gone on its account
            resumed = None
        results = _judge(runner, roots, resumed, retry=False)
    except Exception:  # noqa: BLE001
        LOG.exception("the snapshot sweep failed at start; the copies stay where they are")
    return results


def retry_held(runner: Any) -> dict[str, str]:
    """One tick: look again at every copy the sweep held."""
    try:
        roots = [root for root in roots_of(runner) if root.held]
        if not roots:
            return {}
        with getattr(runner, "lock", contextlib.nullcontext()):
            running = {job_id for job_id, job in dict(getattr(runner, "jobs", {})).items() if not job.finished.is_set()}
        return _judge(runner, roots, running, retry=True)
    except Exception:  # noqa: BLE001
        LOG.exception("the held snapshots could not be looked at again")
        return {}


def remove_copy(runner: Any, job_id: Any, manifest_digest: Any) -> tuple[str, str]:
    """RC-F2b: the controller's ``remove-folder-copy``.  Removes the job's copies from every root that holds one with this digest, through ``drop_snapshots`` (so a tombstone is
    written as usual), but only when ``job_liveness`` says the job's agent cannot be alive: its cgroup is empty or absent and it is not resumed.  Returns (outcome, detail):
    ``released``, ``refused`` (nothing was removed) or ``failed`` (the folder could not be removed)."""
    if not isinstance(job_id, str) or not job_id_ok(job_id) or job_id in (".", "..") or not isinstance(manifest_digest, str) or not _WIRE_DIGEST.fullmatch(manifest_digest):
        return "refused", "the request names no copy this worker can keep, so nothing was removed"
    try:
        roots = roots_of(runner)
        holders = [root for root in roots if root.path(job_id).is_dir() and any(item.get("manifest_digest") == manifest_digest for item in root.read_record(job_id))]
        if not holders:
            return "refused", "this worker holds no copy with that digest for the job (it may already be removed), so nothing was removed"
        with getattr(runner, "lock", contextlib.nullcontext()):
            running = {name for name, job in dict(getattr(runner, "jobs", {})).items() if not job.finished.is_set()}
        verdict = job_liveness(job_id, groups=getattr(runner, "job_groups", None), ledger=runner.ledger, resumed=running)
        if verdict != GONE:
            why = "the job's processes may still be running" if verdict == ALIVE else "the job's state could not be read"
            return "refused", f"{why}, so nothing was removed"
        jobs_dir = getattr(getattr(runner, "config", None), "jobs_dir", None)
        wanted = expected_of_folder(Path(jobs_dir) / job_id) if jobs_dir is not None else []
        if not all(root.drop_snapshots(job_id, wanted) for root in holders):
            return "failed", "the copy's folder could not be removed; it stays and may be asked again"
    except Exception:  # noqa: BLE001
        LOG.exception("job %s: removing a folder copy failed", job_id)
        return "failed", "the worker could not remove the copy"
    return "released", "the copy was removed; its tombstone goes to the controller in the next report"


def _judge(runner: Any, roots: Sequence[SnapshotRoot], resumed: set[str] | None, *, retry: bool) -> dict[str, str]:
    groups, ledger = getattr(runner, "job_groups", None), runner.ledger
    jobs_dir = getattr(getattr(runner, "config", None), "jobs_dir", None)

    def liveness(job_id: str) -> str:
        if resumed is None:
            return UNKNOWN
        return job_liveness(job_id, groups=groups, ledger=ledger, resumed=resumed)

    def expected(job_id: str) -> list[tuple[str, str]]:
        return expected_of_folder(Path(jobs_dir) / job_id) if jobs_dir is not None else []
    results: dict[str, str] = {}
    for root in roots:
        results.update(root.retry_held(liveness, expected) if retry else root.sweep(liveness, expected))
    return results


# ---- file and folder work
def _write_atomic(target: Path, data: bytes) -> None:
    """A temp name in the same folder, written, synced, renamed over the target, and the folder synced."""
    temp = target.with_name(f".tmp-{secrets.token_hex(8)}")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise
    directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _open_up(descriptor: int) -> None:
    """Make an open directory and every directory under it owner-writable, without following a link."""
    os.fchmod(descriptor, 0o700)
    for name in os.listdir(descriptor):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            child = os.open(name, flags, dir_fd=descriptor)
        except PermissionError:
            try:
                if not stat.S_ISDIR(os.lstat(name, dir_fd=descriptor).st_mode):
                    continue
                os.chmod(name, 0o700, dir_fd=descriptor)
                child = os.open(name, flags, dir_fd=descriptor)
            except OSError:
                continue
        except OSError:
            continue      # (a file, a link or a folder that went: nothing to open up)
        try:
            _open_up(child)
        finally:
            os.close(child)


def _remove_folder(folder: Path) -> bool:
    """Delete a snapshot folder, read-only trees included.  A link in the place of the folder is removed as a link and never followed."""
    try:
        info = os.lstat(folder)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        if not stat.S_ISDIR(info.st_mode):
            folder.unlink()
            return True
        descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        try:
            _open_up(descriptor)
        finally:
            os.close(descriptor)
        shutil.rmtree(folder)
    except FileNotFoundError:
        return True
    except OSError:
        LOG.warning("a snapshot folder could not be removed (%s)", folder.name)
        return False
    return not os.path.lexists(folder)
