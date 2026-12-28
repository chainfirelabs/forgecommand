"""The worker's project cache (FC-PX-11, worker side, first slice).

A cache store is a bare repository that holds only commits the controller shipped to this machine, so a later job of the same project can be sent a smaller bundle.  It lives at
``<worker root>/cache/v1/<key>/store.git`` next to ``meta.json`` and a lock file.  The key is ``sha256(authority digest | machine id | cache epoch | repository id | object
format)[:32]``, so a different enrollment, controller, repository or object format never reaches another's objects.

How a job uses it (contract r3b G3, r3a F6, r3 S3, r2 S1):

* **Before accept**, under the project lock, the bundle is fetched into the store with object checking, every object reachable from the base is proved present, the store is
  checked for connectivity, and every reachable object is read back and re-hashed.  Any failure with prerequisites deletes that store and raises ``CacheMiss`` before the job is
  accepted.  A bad full bundle is today's "Git refused the base bundle's objects".
* **The lock is held continuously** through the controller's accept, the ``intent`` record, the hard-linked clone and the ``pinned`` record (``CacheHold``).
* **The job's own store** is ``git clone --bare --local`` from the cache: hard links, so later eviction or repacking of the cache cannot break a running job.
* **A lock not taken in 30 seconds never deletes or touches anything** (G3): the job takes today's full path.
* **Eviction** (``evict_project``) takes the same lock and refuses a generation that any job store still references.  ``enforce`` is the cap pass (stale and unreadable stores, a store
  over half the cap, then whole projects least-recently-used first until the cap and the free-space floor hold); ``integrity_pass`` is the weekly ``git fsck`` of an idle worker.
  Both delete only while holding that project's lock (G3) and never touch ``jobs/``.  When a pass cannot meet the cap or floor because what is left is pinned or locked, a marker
  file says seeding is refused: no new store and no new generation is made until a later pass meets both.

Every Git call goes through the same hardened runner as the rest of the worker (no hooks, no system or user configuration, no prompts).
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from ..errors import ConductorError
from ..gitops import GitCoordinator
from ..result_transfer import TransferRejected, parse_bundle_header
from . import reflink
from .workcopy import BASE_REF, WorkCopyError

LOG = logging.getLogger("forgecommand.worker")
LAYOUT = "v1"
LOCK_SECONDS = 30.0
KEEP_BASES = 8
BASES_PREFIX = "refs/forgecommand/bases/"
INCOMING_REF = "refs/forgecommand/incoming"
RECORD_NAME = "cache-ref.json"
BATCH_BYTES = 32 << 20
FLOOR_BYTES = 2 << 30      # the free-space floor of the contract: max(2 GiB, 10 % of the filesystem)
FLOOR_FRACTION = 0.10
INTEGRITY_SECONDS = 7 * 24 * 3600
REFUSAL_NAME = "seeding-refused.json"
TOMBSTONE_SUFFIX = ".forget"      # cache/v1/<key>.forget (a file beside the project folder, outside its lock): a forget_projects command named this store; never advertised or used until it is deleted
GATE_SUFFIX = ".gate"      # cache/v1/<key>.gate (beside the project folder, never removed): the short per-key flock that orders a forget's marker against the start of every write a job makes into the store (ECO-D-162)
FORGET_ROUNDS = 8      # how many times forget lists the cache folder again for stores made while it runs
TREES = "trees"      # cache/v1/<key>/trees/<base_sha>/ is a snapshot (a plain checkout of the base, written only by git read-tree); trees/<base_sha>.json records it
KEEP_SNAPSHOTS = 2
_FORMATS = ("sha1", "sha256")
_GIT_TIMEOUT = 600
GROWTH_SLACK_BYTES = 512 << 10      # added to twice the bundle's size in a growth estimate: the store's skeleton, meta, refs, the pack index, and up to 100 loose objects at one 4 KiB block each
SNAPSHOT_SLACK_BYTES = 64 << 10      # added to a snapshot's estimate (its files at one 4 KiB block each, plus its logical bytes): its directories and record


class CacheMiss(ConductorError):
    """The cache cannot serve this job's incremental bundle (a prerequisite is missing, the store was damaged, or the project lock was not free).  It is raised before the job is
    accepted; the caller asks the controller for the full bundle (the next slice) and never charges the attempt."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class LockTimeout(ConductorError):
    """The project lock was not taken in time."""


class _BundleRefused(Exception):
    """The fetch refused the bundle (or the bundle did not hold what the grant named)."""


class _StoreDamaged(Exception):
    """A check of the store's own contents failed after the fetch."""


class _Forgotten(Exception):
    """A forget recorded its deletion marker for this store (or its gate stayed busy) before a job's next write into it: the job writes nothing more into the store and takes the path
    without the cache (ECO-D-162, claim C7(e))."""


class _SnapshotFailed(Exception):
    """A snapshot could not be built, or an existing one did not validate (S1: the store and its snapshots are then deleted and the rebase request path is taken)."""


@dataclass(frozen=True)
class CacheIdentity:
    """What this machine knows about its enrollment; the cache epoch comes from the controller's answer (the next slice sets it)."""

    authority_digest: str
    machine_id: str
    cache_epoch: str

    def context(self, repository_id: str, object_format: str) -> "CacheContext":
        return CacheContext(self.authority_digest, self.machine_id, self.cache_epoch, repository_id, object_format)


@dataclass(frozen=True)
class CacheContext:
    authority_digest: str
    machine_id: str
    cache_epoch: str
    repository_id: str
    object_format: str

    def valid(self) -> bool:
        return all(isinstance(item, str) and item for item in (self.authority_digest, self.machine_id, self.cache_epoch, self.repository_id)) and self.object_format in _FORMATS

    @property
    def key(self) -> str:
        return hashlib.sha256("|".join((self.authority_digest, self.machine_id, self.cache_epoch, self.repository_id, self.object_format)).encode("utf-8")).hexdigest()[:32]


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_json_atomic(path: Path, body: dict) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True))
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)
    _fsync_directory(path.parent)


def _read_json(path: Path) -> dict | None:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return body if isinstance(body, dict) else None


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def tree_bytes(path: Path) -> int:
    """The disk a tree holds: an ``lstat`` walk that follows no link and counts each inode once (hard links inside the tree are one file).  A file counts for the larger of its length
    and its allocated blocks, so many small loose objects are not under-counted."""
    seen: set[tuple[int, int]] = set()
    total = 0
    pending = [str(path)]
    while pending:
        current = pending.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        details = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(details.st_mode):
                        pending.append(entry.path)
                        continue
                    identity = (details.st_dev, details.st_ino)
                    if identity not in seen:
                        seen.add(identity)
                        total += max(details.st_size, details.st_blocks * 512)
        except OSError:
            continue
    return total


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


class _NoStore(Exception):
    """A new store (or a new generation) is not made now: ``reason`` is ``seeding_refused`` (the cap or floor cannot be met), ``retired`` (a retired generation is still pinned) or
    ``growth_not_reserved`` (PX11-R9 S2: the cache-wide growth reservation was refused; the controller still sees ``seeding_refused``)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---- the cache-wide growth reservation (PX11-R9 S2, W3P12-R4 P12 S2, contract C7(a): the cache's own growth stays within the cap plus one in-flight store, at its PEAK)
#
# Growth is SERIALISED (ECO-D-164: a bound measured after the fetch is not enough, and an estimate cannot see ``index-pack --fix-thin`` appending the store's own objects to a thin
# pack).  An ingest that may grow a store takes the cache-wide growth mutex (``_GrowthLedger.grow``) before its first write and keeps it until its last write into the store (fetch and
# proof, base refs and meta, a repack, the snapshot); at admission, under that mutex, no other ingest is growing anything, so the measured cache T is everything already on disk.  It is
# admitted when T plus its estimate fits the cap, or (the ONE store allowed past the cap) when T is within the cap.  So at every moment the cache holds at most cap + g (+ the small
# metadata a hold writes outside the mutex: meta.json, ref files), where g is the real growth of the one ingest holding the mutex, whatever git does.  The estimate only decides "fits".
#
# LOCK ORDER (acyclic; a lock is only ever taken while holding the ones before it, never the other way round):
#   1. ProjectLock (cache/v1/<key>/lock, flock): held for a whole hold (begin .. CacheHold.release), by a cap pass, an eviction, an integrity pass, reconcile and forget.
#   2. _GrowthLedger.grow (threading.Lock, cache-wide): waited for (at most ``lock_seconds``; a timeout is a refusal, the path without the cache) only while holding ONE ProjectLock and
#      nothing else.  Under a gate it is only ever TRIED (never waited for): a snapshot or repack of an ingest that took no growth mutex for its fetch.
#   3. the per-key write gate (cache/v1/<key>.gate, flock, ECO-D-162): held for ONE write step of a job, and (W3P12-R4 W3 S1) by a hold from its last marker check after
#      ``validated`` through the accept, the clone (or copy) and the pin; by forget for its marker write alone (forget never holds it with 1 or 2).  A job holds gate K only while it
#      holds ProjectLock K, so a gate wait under 2 can only meet a forget (which holds nothing else) and never another job.
#   4. _GrowthLedger.mutex (threading.Lock): a leaf.  Held only for the admission arithmetic and the release; nothing is taken and no git command runs under it (the one tree walk under
#      it is the third try of an admission whose two walks outside it both raced a release).
# The ledger is in-process only, never written to disk: one worker process holds a root (main.py's flock on <root>/.lock), and a crash or restart starts with no reservation and no
# growth mutex held, so nothing stale can hold the cap.
class _GrowthLedger:
    """The growth reserved by every in-flight ingest of one cache root (shared by every ``ProjectCache`` object of this process for that root)."""

    def __init__(self) -> None:
        self.mutex = threading.Lock()
        self.grow = threading.Lock()      # the growth mutex: only its holder writes growth into a store of this root (see the note above)
        self.held: dict[int, int] = {}      # ticket -> bytes reserved
        self.tickets = 0
        self.releases = 0      # bumped by every release: a measurement taken before a release may miss that ingest's growth (it is on disk, its reservation is gone)


_LEDGERS: dict[str, _GrowthLedger] = {}
_LEDGERS_MUTEX = threading.Lock()


def _ledger_for(root: Path) -> _GrowthLedger:
    with _LEDGERS_MUTEX:
        return _LEDGERS.setdefault(os.path.abspath(root), _GrowthLedger())


class _Growth:
    """One ingest's reservation (``ProjectCache._reserve``).  ``extend`` asks for more (a snapshot, a gc's repack); ``release`` is idempotent and is called on every exit of the ingest.
    ``growing`` says this ingest holds the growth mutex (it is released with the reservation)."""

    def __init__(self, cache: "ProjectCache", ticket: int | None, *, growing: bool = False) -> None:
        self.cache = cache
        self.ticket = ticket      # (None: nothing reserved yet, the fetch adds nothing; a later ``extend`` takes a ticket)
        self.growing = growing
        self.released = False

    def extend(self, size: int) -> bool:
        if self.released:
            return False
        tried = False
        if not self.growing:
            if not self.cache._ledger.grow.acquire(blocking=False):      # (only TRIED: the caller may hold a gate, see LOCK ORDER)
                return False
            self.growing = tried = True
        ticket = self.cache._admit(size, self.ticket)
        if ticket is None:
            if tried:
                self.growing = False
                self.cache._ledger.grow.release()
            return False
        self.ticket = ticket
        return True

    def release(self) -> None:
        if self.released:
            return
        self.released = True
        ledger = self.cache._ledger
        if self.ticket is not None:
            with ledger.mutex:
                ledger.held.pop(self.ticket, None)
                ledger.releases += 1
        if self.growing:
            self.growing = False
            ledger.grow.release()


class ProjectLock:
    """An exclusive ``flock`` on one project's lock file.  The file lives in the project's folder, which eviction may remove while holding the lock, so after taking the lock the
    holder checks that the path still names the file it locked and starts again when it does not."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.path = directory / "lock"
        self._descriptor: int | None = None

    def acquire(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while True:
            _private_directory(self.directory)
            descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                while True:
                    try:
                        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EAGAIN, errno.EACCES):
                            raise
                        if time.monotonic() >= deadline:
                            raise LockTimeout("The project cache is busy, so this job does not use it.") from None
                        time.sleep(0.05)
                try:
                    current = os.stat(self.path).st_ino == os.fstat(descriptor).st_ino
                except FileNotFoundError:
                    current = False
                if current:
                    self._descriptor = descriptor
                    return
            except BaseException:
                os.close(descriptor)
                raise
            os.close(descriptor)

    def release(self) -> None:
        descriptor, self._descriptor = self._descriptor, None
        if descriptor is not None:
            os.close(descriptor)      # (closing the descriptor drops the lock)

    @property
    def held(self) -> bool:
        return self._descriptor is not None


class CacheHold:
    """One job's continuous hold on a project, from the pre-accept validation until ``release``.  Nothing else can change the store while it is held."""

    def __init__(self, cache: "ProjectCache", context: CacheContext, lock: ProjectLock, generation: int, store: Path, job_dir: Path | None = None) -> None:
        self.cache = cache
        self.job_dir = job_dir
        self.context = context
        self.lock = lock
        self.generation = generation
        self.store = store
        self.pinned = False
        self.gate: int | None = None      # (W3 S1: the descriptor of the store's write gate, held from begin's last marker check until the pin, a copy, or release)
        self.snapshot: Path | None = None      # the validated snapshot of this job's base (reflink mode only); read only while this hold is held, so no eviction can remove it

    def drop_gate(self) -> None:
        descriptor, self.gate = self.gate, None
        if descriptor is not None:
            os.close(descriptor)

    def _gated(self, verb: str) -> None:
        """Before any use of the store: this hold still holds the gate it took at its last marker check, and no marker is there (by construction none can be: a forget needs the gate)."""
        if not self.lock.held or self.gate is None:
            raise WorkCopyError(f"The project cache lock was not held when the job store was {verb}, so the job was not run.")
        if self.cache.tombstoned(self.context.key):
            raise WorkCopyError(f"A forget named the project cache store, so the job store was not {verb} from it.")

    def drop_snapshot(self) -> None:
        """Delete this job's snapshot (it is suspect).  Only while the lock is held (G3)."""
        if self.snapshot is not None and self.lock.held:
            self.cache.delete_snapshot(self.context.key, self.snapshot.name)
        self.snapshot = None

    def clone_into(self, job_store: Path, base_sha: str) -> None:
        """Record the intent, make the job's own store as a hard-linked clone of the cache, then record that the generation is pinned.  Raises ``WorkCopyError`` when the clone fails
        (the record then says the job holds no generation)."""
        self._gated("cloned")
        job_dir = job_store.parent
        cache, git = self.cache, self.cache.git
        cache.write_record(job_dir, "intent", self.context.key, self.generation)
        cache.boundary("intent")
        shutil.rmtree(job_store, ignore_errors=True)
        try:
            made = git.run_hardened(job_dir, "clone", "--bare", "--local", "--template=", "--no-tags", "-q", "--", str(self.store), str(job_store), check=False, timeout=_GIT_TIMEOUT)
            if made.returncode != 0:
                raise WorkCopyError("The job's repository could not be cloned from the project cache (" + made.stderr.decode("utf-8", "replace")[-160:].strip() + ").")
            git.run_hardened(job_store, "update-ref", BASE_REF, base_sha)
            for name in git.run_git(job_store, "for-each-ref", "--format=%(refname)").splitlines():
                if name and name != BASE_REF:
                    git.run_hardened(job_store, "update-ref", "-d", name, check=False)
            git.run_hardened(job_store, "remote", "remove", "origin", check=False)
            if git.run_git(job_store, "rev-parse", "--verify", f"{BASE_REF}^{{commit}}", check=False) != base_sha:
                raise WorkCopyError("The job's repository does not hold the base commit after the clone from the project cache.")
        except WorkCopyError:
            shutil.rmtree(job_store, ignore_errors=True)
            cache.write_record(job_dir, "none")
            raise
        cache.boundary("cloned")
        cache.write_record(job_dir, "pinned", self.context.key, self.generation)
        self.pinned = True
        cache.update_meta(self.context.key)      # (last_used: a clone is a use; still under the gate, so no marker can be there)
        self.drop_gate()      # (pinned: a forget from now on finds the generation pinned and retires it)

    def copy_into(self, job_store: Path, base_sha: str) -> None:
        """The fallback for a failed hard-linked clone (r2 S1: after accept the job store is built from the cache by a plain copy).  A new bare store takes the validated base by an ordinary
        local fetch (a pack stream, never a hard link), so it shares no file with the cache.  Raises ``WorkCopyError`` when that fails too (the record then says the job holds no generation)."""
        self._gated("copied")
        job_dir, git = job_store.parent, self.cache.git
        shutil.rmtree(job_store, ignore_errors=True)
        try:
            format_name = self.context.object_format
            made = subprocess.run(["git", "init", "-q", "--bare", f"--object-format={format_name}", str(job_store)], capture_output=True,
                                  env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_LAZY_FETCH": "1"})
            if made.returncode != 0:
                raise WorkCopyError("The job's repository could not be made for a copy from the project cache.")
            fetched = git.run_hardened(job_store, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--no-auto-gc", "--", str(self.store), f"{BASES_PREFIX}{base_sha}:{BASE_REF}",
                                        check=False, extra_config=("transfer.fsckObjects=true", "fetch.fsckObjects=true"), timeout=_GIT_TIMEOUT)
            if fetched.returncode != 0 or git.run_git(job_store, "rev-parse", "--verify", f"{BASE_REF}^{{commit}}", check=False) != base_sha:
                raise WorkCopyError("The job's repository could not be copied from the project cache (" + fetched.stderr.decode("utf-8", "replace")[-160:].strip() + ").")
        except WorkCopyError:
            shutil.rmtree(job_store, ignore_errors=True)
            self.cache.write_record(job_dir, "none")
            raise
        self.cache.write_record(job_dir, "none")      # (a plain copy holds no cache file, so it pins no generation)
        self.drop_gate()

    def release(self) -> None:
        """End the hold.  Still under the lock: a store larger than half the cap is not kept (deleted, or marked ``retire`` while another job's store still references it).  Then the lock
        goes and a cap pass runs (it takes each other project's lock itself)."""
        self.drop_gate()      # (every exit: an accept that failed, a clone that failed and was not copied)
        if not self.lock.held:
            return
        try:
            self.cache.finish_hold(self)
        except Exception:  # noqa: BLE001 - housekeeping never fails a job
            LOG.warning("the project cache could not finish its housekeeping for a job")
        finally:
            self.lock.release()
        self.cache.after_update(self.context.cache_epoch)


class ProjectCache:
    def __init__(self, root: Path, jobs_dir: Path, git: GitCoordinator | None = None, *, lock_seconds: float = LOCK_SECONDS,
                 boundary: Callable[[str], None] | None = None, clock: Callable[[], datetime] | None = None, statvfs: Callable[[str], os.statvfs_result] | None = None,
                 cap_bytes: int | None = None, ioctl: reflink.Ioctl | None = None, copy_hook: reflink.CopyHook | None = None,
                 fiemap: reflink.FiemapIoctl | None = None) -> None:
        self.root = Path(root) / "cache" / LAYOUT
        self.jobs_dir = Path(jobs_dir)
        self.git = git or GitCoordinator()
        self.lock_seconds = lock_seconds
        self.boundary_hook = boundary
        self.clock = clock or (lambda: datetime.now(UTC))
        self.statvfs = statvfs or os.statvfs      # (a test replaces it to hold the free-space floor to a number)
        self.cap_bytes = cap_bytes      # the controller's cap for this machine's cache (the runner sets it); None while no cache is negotiated
        self._pass_lock = threading.Lock()
        self._ledger = _ledger_for(self.root)      # (the growth reservations of this root: see LOCK ORDER above _GrowthLedger)
        self.growth_refusals = 0      # ingests refused a growth reservation (they took the path without the cache)
        self.growth_underestimates = 0      # fetches whose measured growth exceeded their estimate (a diagnostic only: serialised growth keeps C7(a) whatever the estimate)
        self.refusal_events = 0      # times the refusal went from clear to set (each logged once)
        self.refused_seedings = 0      # jobs that were refused a new store, or told to use no cache, because of it
        self.ioctl = ioctl      # the clone call of snapshot copies (a test makes it fail); None is the real FICLONE
        self.fiemap = fiemap      # the FIEMAP call of the workspace byte evidence (a test makes it fail or lie); None is the real FS_IOC_FIEMAP
        self.copy_hook = copy_hook      # called between the lstat and the open of each entry of a snapshot copy (a test swaps an entry there)

    def boundary(self, name: str) -> None:
        """Named points inside the hold (``validated``, ``intent``, ``cloned``) where a test injects an eviction or a crash; nothing in production sets it."""
        if self.boundary_hook is not None:
            self.boundary_hook(name)

    # ---- layout
    def key_directory(self, key: str) -> Path:
        return self.root / key

    def store_path(self, key: str) -> Path:
        return self.key_directory(key) / "store.git"

    def trees(self, key: str) -> Path:
        return self.key_directory(key) / TREES

    def meta_path(self, key: str) -> Path:
        return self.key_directory(key) / "meta.json"

    def read_meta(self, key: str) -> dict | None:
        return _read_json(self.meta_path(key))

    # ---- the forget tombstone (PX11-W3 S1, claim C7(e)): written WITHOUT the project lock, so a busy project is still never advertised or used again
    def tombstone_path(self, key: str) -> Path:
        return self.root / f"{key}{TOMBSTONE_SUFFIX}"

    def tombstoned(self, key: str) -> bool:
        return self.tombstone_path(key).is_file()

    def _write_tombstone(self, key: str) -> None:
        if not self.tombstoned(key):
            _write_json_atomic(self.tombstone_path(key), {"since": self.clock().isoformat()})

    def _clear_tombstone(self, key: str) -> None:
        """Only once the store, its snapshots and its meta are gone."""
        self.tombstone_path(key).unlink(missing_ok=True)

    # ---- the write gate (ECO-D-162): the marker write and the start of every job write into a store are serialised by one short per-key flock
    def gate_path(self, key: str) -> Path:
        return self.root / f"{key}{GATE_SUFFIX}"

    def _open_gate(self, key: str, timeout: float) -> int:
        """Take ``cache/v1/<key>.gate`` and return its descriptor (``flock`` is per open file description, so it also excludes another thread of this process); closing it drops the gate.
        Raises ``LockTimeout`` when it is not free in time."""
        _private_directory(self.root)
        descriptor = os.open(self.gate_path(key), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return descriptor
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EACCES):
                        raise
                    if time.monotonic() >= deadline:
                        raise LockTimeout("The project cache store is being written, so its deletion marker is not recorded yet.") from None
                    time.sleep(0.01)
        except BaseException:
            os.close(descriptor)
            raise

    @contextlib.contextmanager
    def _gate(self, key: str, timeout: float) -> Iterator[None]:
        """Hold the gate for a block.  It is held to write a forget's marker, for one write step of a job, or by a hold from its last marker check to its pin (``_hold_gate``)."""
        descriptor = self._open_gate(key, timeout)
        try:
            yield
        finally:
            os.close(descriptor)      # (closing the descriptor drops the flock)

    def _hold_gate(self, key: str) -> int:
        """W3P12-R4 W3 S1 (C7(e)): the gate a hold keeps from its last marker check (after ``validated``) through the accept, the clone or copy and the pin, so a forget's marker is either
        seen here (``_Forgotten``: the job takes the path without the cache) or recorded only after the pin (the forget then finds the generation pinned and retires it)."""
        try:
            descriptor = self._open_gate(key, self.lock_seconds)
        except LockTimeout:
            raise _Forgotten("the store's write gate stayed busy") from None
        if self.tombstoned(key):
            os.close(descriptor)
            raise _Forgotten("a forget named this store")
        return descriptor

    @contextlib.contextmanager
    def _store_write(self, key: str) -> Iterator[None]:
        """One write step of a job into its store (made, fetched into, refs and meta recorded, snapshot built): under the gate, and only while no forget has marked the store.  Because the
        forget writes its marker under the same gate, a marker is either seen here (``_Forgotten``: nothing more is written) or written only after this step has ended."""
        try:
            with self._gate(key, self.lock_seconds):
                if self.tombstoned(key):
                    raise _Forgotten("a forget named this store")
                yield
        except LockTimeout:
            raise _Forgotten("the store's write gate stayed busy") from None

    def mark_used(self, key: str) -> None:
        """``last_used`` of a store a job just cloned from, unless a forget has marked it (ECO-D-162: a marked store gets no further write).  Called only while holding the project lock."""
        try:
            with self._store_write(key):
                self.update_meta(key)
        except _Forgotten:
            pass

    def _finish_forget(self, key: str) -> bool:
        """Called only while holding the project lock.  Delete the store a forget named, and only then its tombstone (the lock file and folder stay: the caller keeps using the lock).
        A store a job store still references is marked ``retire`` and keeps its tombstone; returns False then."""
        meta = self.read_meta(key)
        generation = meta["generation"] if isinstance(meta, dict) and isinstance(meta.get("generation"), int) else None
        if meta is not None and self.pinned(key, generation):
            self.update_meta(key, retire=True)
            return False
        self._delete_store(key)
        self._clear_tombstone(key)
        return True

    def _meta_matches(self, meta: dict | None, context: CacheContext) -> bool:
        return (meta is not None and meta.get("layout") == LAYOUT and meta.get("cache_epoch") == context.cache_epoch and meta.get("repository_id") == context.repository_id
                and meta.get("object_format") == context.object_format and isinstance(meta.get("generation"), int) and isinstance(meta.get("bases"), list))

    # ---- the job's record of which generation it cloned from
    def write_record(self, job_dir: Path, state: str, key: str | None = None, generation: int | None = None) -> None:
        body: dict = {"state": state}
        if key is not None:
            body["key"], body["generation"] = key, generation
        _write_json_atomic(job_dir / RECORD_NAME, body)

    def read_record(self, job_dir: Path) -> dict | None:
        body = _read_json(job_dir / RECORD_NAME)
        if body is None or body.get("state") not in ("intent", "pinned", "none"):
            return None
        if body["state"] != "none" and not (isinstance(body.get("key"), str) and isinstance(body.get("generation"), int)):
            return None
        return body

    def _job_directories(self) -> list[Path]:
        try:
            return sorted(item for item in self.jobs_dir.iterdir() if item.is_dir() and not item.is_symlink() and not item.name.startswith("."))      # (a hidden name is no job: the space guard's quarantine, PX11-R6 S5)
        except FileNotFoundError:
            return []

    def pinned(self, key: str, generation: int | None, *, ignore: Path | None = None) -> bool:
        """True while a job store may still reference this generation: a record that names it, or a job store with no record at all (which pins every generation on disk).  ``ignore``
        is one job directory that does not count (the job that is just finishing with its own clone)."""
        for directory in self._job_directories():
            if ignore is not None and directory == ignore:
                continue
            record = self.read_record(directory)
            if record is None:
                if (directory / "repo.git").exists():
                    return True
            elif record["state"] != "none" and record["key"] == key and (generation is None or record["generation"] == generation):
                return True
        return False

    def _generation_after(self, key: str, meta: dict | None) -> int:
        seen = [meta["generation"]] if meta is not None and isinstance(meta.get("generation"), int) else []
        for directory in self._job_directories():
            record = self.read_record(directory)
            if record is not None and record["state"] != "none" and record["key"] == key:
                seen.append(record["generation"])
        return max(seen, default=0) + 1

    # ---- the store
    def _delete_store(self, key: str) -> None:
        shutil.rmtree(self.store_path(key), ignore_errors=True)
        shutil.rmtree(self.trees(key), ignore_errors=True)      # (a snapshot belongs to its store: S1 deletes both)
        self.meta_path(key).unlink(missing_ok=True)

    def _open_store(self, context: CacheContext, *, may_create: bool = True) -> tuple[Path, int, bool]:
        """The store for this context, made new when it is missing, damaged, retired or not this enrollment's (never cloned from or fetched into).  Called only while holding the lock.
        Raises ``_NoStore`` instead of making a new store while seeding is refused (S3), and for a retired generation that a job store still references."""
        key = context.key
        meta, store = self.read_meta(key), self.store_path(key)
        usable = self._meta_matches(meta, context) and store.is_dir()
        if usable and meta is not None and meta.get("retire") is True:
            if self.pinned(key, int(meta["generation"])):
                raise _NoStore("retired")      # (no new physical copy while a retired generation is still pinned)
            usable = False
        if usable:
            found = self.git.run_git(store, "rev-parse", "--show-object-format", check=False)
            usable = found == context.object_format
        if usable:
            assert meta is not None
            return store, int(meta["generation"]), False
        if not may_create:
            raise _NoStore("seeding_refused")
        generation = self._generation_after(key, meta)
        self._delete_store(key)
        made = self.git.run_hardened(self.key_directory(key), "init", "-q", "--bare", "--template=", f"--object-format={context.object_format}", str(store), check=False)
        if made.returncode != 0:
            self._delete_store(key)
            raise WorkCopyError(f"This machine's git could not make a {context.object_format} repository for the project cache, so the job was not run.")
        os.chmod(store, 0o700)
        self.write_meta(context, generation, [])
        return store, generation, True

    def write_meta(self, context: CacheContext, generation: int, bases: list[str]) -> None:
        previous = self.read_meta(context.key) or {}
        body = {"layout": LAYOUT, "repository_id": context.repository_id, "object_format": context.object_format, "cache_epoch": context.cache_epoch, "generation": generation,
                "bases": bases, "last_used": self.clock().isoformat()}
        if generation == previous.get("generation") and isinstance(previous.get("last_fsck"), str):
            body["last_fsck"] = previous["last_fsck"]      # (the same store: its weekly check stays on record)
        _write_json_atomic(self.meta_path(context.key), body)

    def update_meta(self, key: str, **changes: object) -> None:
        """Merge fields into one project's meta (``last_used`` always).  Called only while holding that project's lock."""
        meta = self.read_meta(key)
        if meta is None:
            return
        meta["last_used"] = self.clock().isoformat()
        meta.update(changes)
        _write_json_atomic(self.meta_path(key), meta)

    # ---- seeding refusal (S3): a marker file, so every ProjectCache object of this worker (and a restart) agrees
    def seeding_refused(self) -> bool:
        return (self.root / REFUSAL_NAME).is_file()

    def _set_refusal(self, why: str, now: datetime) -> None:
        if self.seeding_refused():
            return
        _private_directory(self.root)
        _write_json_atomic(self.root / REFUSAL_NAME, {"since": now.isoformat(), "why": why})
        self.refusal_events += 1
        LOG.warning("the project cache cannot meet its cap or free-space floor (%s): no new store is made until it can", why)

    def _clear_refusal(self) -> None:
        if self.seeding_refused():
            (self.root / REFUSAL_NAME).unlink(missing_ok=True)
            LOG.info("the project cache is within its cap and free-space floor again: new stores are made again")

    def remove_project(self, key: str) -> None:
        self._delete_store(key)
        shutil.rmtree(self.key_directory(key), ignore_errors=True)      # (the lock file goes too; a waiter sees the path change and starts again)
        self._clear_tombstone(key)      # (after the store is gone, never before)

    # ---- the growth reservation (PX11-R9 S2): see LOCK ORDER above _GrowthLedger
    def growth_reserved(self) -> int:
        """Bytes reserved now by in-flight ingests of this root (0 when none is in flight)."""
        with self._ledger.mutex:
            return sum(self._ledger.held.values())

    @staticmethod
    def growth_estimate(bundle: Path) -> int:
        """What fetching ``bundle`` may add to a store: twice its size (the pack and its index) plus ``GROWTH_SLACK_BYTES``.  Known before the fetch; the fetch's measured growth is compared
        with it afterwards (``growth_underestimates``)."""
        try:
            size = bundle.stat().st_size
        except OSError:
            size = 0
        return 2 * size + GROWTH_SLACK_BYTES

    def _admit(self, size: int, ticket: int | None) -> int | None:
        """Reserve ``size`` more bytes (a new reservation when ``ticket`` is None).  Admitted when the measured cache plus every reservation plus ``size`` fits the cap; or, as the ONE
        in-flight store allowed past the cap, when no other reservation is held and (for a new reservation) the measured cache is within the cap.  Returns the ticket, None when refused."""
        ledger, cap = self._ledger, self.cap_bytes
        for attempt in (1, 2, 3):
            with ledger.mutex:
                seen = ledger.releases
            total = tree_bytes(self.root) if cap is not None else 0      # (outside the mutex: the walk is the slow part)
            with ledger.mutex:
                if ledger.releases != seen:
                    if attempt < 3:
                        continue      # (an ingest released after the walk began: its growth may be missing from it, so measure again)
                    total = tree_bytes(self.root)      # (raced twice: measured under the mutex, so no release slips in)
                others = sum(held for owner, held in ledger.held.items() if owner != ticket)
                mine = ledger.held.get(ticket, 0) if ticket is not None else 0
                fits = cap is None or total + others + mine + size <= cap
                alone = others == 0 and (ticket is not None or cap is None or total <= cap)
                if not (fits or alone):
                    return None
                if ticket is None:
                    ledger.tickets += 1
                    ticket = ledger.tickets
                ledger.held[ticket] = mine + size
                return ticket
        raise AssertionError("unreachable")  # pragma: no cover

    def _holds_base(self, context: CacheContext, base_sha: str) -> bool:
        """A pure no-op fetch: the usable store of this context already holds the job's TIP commit and every object below it, so git's fetch finds the commit complete and writes no object
        (only the incoming ref).  Only such an ingest may skip the growth mutex (coordinator ruling, W3P12-R4): an incremental bundle into a store that holds only its prerequisite adds
        objects and is serialised like any other.  ``--missing=error`` makes a store that merely seems to hold the tip (an object below it missing, so the fetch would index the pack)
        count as growing.  Read-only; called only while holding the project lock."""
        meta, store = self.read_meta(context.key), self.store_path(context.key)
        if not (self._meta_matches(meta, context) and store.is_dir()) or (meta is not None and meta.get("retire") is True):
            return False
        if self.git.run_git(store, "rev-parse", "--verify", "--quiet", f"{base_sha}^{{commit}}", check=False) != base_sha:
            return False
        listed = self.git.run_hardened(store, "rev-list", "--objects", "--missing=error", base_sha, check=False, timeout=_GIT_TIMEOUT)
        return listed.returncode == 0

    def _reserve(self, context: CacheContext, bundle: Path, base_sha: str) -> _Growth:
        """Reserve the growth of fetching ``bundle`` before any write into the store (nothing, and no growth mutex, only for a pure no-op: the store already holds the job's tip and
        everything below it, so a project the cache holds keeps being served while the cap cannot be met).  The reservation holds the growth mutex until it is released, so no other ingest grows the cache meanwhile.  Raises ``_NoStore`` when it cannot be reserved
        (the mutex stayed busy for ``lock_seconds``, or the measured cache leaves no room): the job takes the path without the cache."""
        if self._holds_base(context, base_sha):
            return _Growth(self, None)
        self.boundary("growth")      # (a test seam: just before the growth mutex is waited for)
        grow = self._ledger.grow
        if not grow.acquire(timeout=max(self.lock_seconds, 0.0)):      # (W3P12-R4: serialised growth; held to the ingest's last write, see LOCK ORDER)
            self.growth_refusals += 1
            raise _NoStore("growth_not_reserved")
        try:
            ticket = self._admit(self.growth_estimate(bundle), None)
        except BaseException:
            grow.release()
            raise
        if ticket is None:
            grow.release()
            self.growth_refusals += 1
            raise _NoStore("growth_not_reserved")
        return _Growth(self, ticket, growing=True)

    # ---- before accept
    def begin(self, context: CacheContext, job_dir: Path, bundle: Path, base_sha: str, prerequisites: Sequence[str], *, workspace_mode: str = reflink.FULL) -> CacheHold | None:
        """Take the project lock and prove the bundle and the store (the lock stays held until ``CacheHold.release``).

        Returns the hold; ``None`` when the lock was not free in time and the grant needs no prerequisites (the job then takes today's full path without touching the cache; a record
        that it holds no generation is written).  Raises ``CacheMiss`` (before accept) when the incremental bundle cannot be served, ``WorkCopyError`` when the bundle itself is
        wrong.  In ``reflink`` workspace mode the snapshot of the base is built or validated here too (S1 step 3), and the hold carries it."""
        if not context.valid():
            raise WorkCopyError("The project cache context is incomplete, so the job was not run.")
        wanted = sorted(prerequisites)
        try:
            header = parse_bundle_header(bundle)
        except TransferRejected as exc:
            raise WorkCopyError(f"The base bundle is not one this worker accepts ({exc.detail or exc.code}), so the job was not run.") from None
        if len(header.refs) != 1 or header.refs[0][0] != base_sha or header.object_format != context.object_format:
            raise WorkCopyError("The base bundle must hold exactly the base commit, in the project's object format, so the job was not run.")
        if sorted(header.prerequisites) != wanted:
            raise WorkCopyError("The base bundle depends on commits the grant did not name, so the job was not run.")
        lock = ProjectLock(self.key_directory(context.key))
        try:
            lock.acquire(self.lock_seconds)
        except LockTimeout:
            if wanted:
                raise CacheMiss("The project cache was busy and this job's bundle needs it, so the full project is requested instead.", reason="lock_timeout") from None
            self.write_record(job_dir, "none")
            return None
        try:
            if self.tombstoned(context.key) and not self._finish_forget(context.key):      # (S1: a store a forget named is deleted before anything opens it, never fetched into)
                raise _NoStore("retired")
            store, generation, snapshot = self._ingest(context, bundle, header.refs[0][1], base_sha, wanted, workspace_mode)
            self.boundary("validated")
            gate = self._hold_gate(context.key)      # (W3 S1: the last marker check; the gate stays held through the clone and the pin)
            hold = CacheHold(self, context, lock, generation, store, job_dir)
            hold.gate = gate
            hold.snapshot = snapshot
            return hold
        except _Forgotten as forgotten:
            # ECO-D-162: a forget marked the store while this job prepared it.  Nothing more was written into it; still under the lock, it is deleted now (the forget's work), and this job
            # takes the path without the cache
            try:
                self._finish_forget(context.key)
            except Exception:  # noqa: BLE001 - the next lock holder deletes it; this job still goes without the cache
                LOG.warning("the project cache could not delete a store a forget named")
            finally:
                lock.release()
            LOG.warning("a forget named the project cache store while this job prepared it (%s); the job takes the path without the cache", forgotten)
            if wanted:
                raise CacheMiss("A forget request named the project cache, so the full project is requested instead.", reason="forgotten") from None
            self.write_record(job_dir, "none")
            return None
        except _NoStore as refused:
            lock.release()
            self.refused_seedings += 1
            LOG.warning("the project cache makes no new store for this job (%s); it takes the path without the cache", refused.reason)
            if wanted:
                raise CacheMiss("The project cache makes no new store now, so the full project is requested instead.", reason="seeding_refused") from None
            self.write_record(job_dir, "none")
            return None
        except BaseException:
            lock.release()
            self.after_update(context.cache_epoch)
            raise

    def _ingest(self, context: CacheContext, bundle: Path, bundle_ref: str, base_sha: str, prerequisites: list[str], workspace_mode: str) -> tuple[Path, int, Path | None]:
        growth = self._reserve(context, bundle, base_sha)      # (PX11-R9 S2: before the first write; refused -> _NoStore, the path without the cache)
        try:
            return self._ingest_reserved(context, bundle, bundle_ref, base_sha, prerequisites, workspace_mode, growth)
        finally:
            growth.release()      # (every exit: success, a refused bundle, CacheMiss, a forget's marker (_Forgotten), any exception; the growth made is on disk and measured from now on)

    def _ingest_reserved(self, context: CacheContext, bundle: Path, bundle_ref: str, base_sha: str, prerequisites: list[str], workspace_mode: str,
                         growth: _Growth) -> tuple[Path, int, Path | None]:
        key = context.key
        snapshots = workspace_mode == reflink.REFLINK
        estimate = self.growth_estimate(bundle) if growth.ticket is not None else 0
        for attempt in (1, 2, 3):
            with self._store_write(key):      # (ECO-D-162: every write step below starts under the gate, after a check for the forget's marker)
                store, generation, created = self._open_store(context, may_create=not self.seeding_refused())
            before = tree_bytes(store)
            try:
                self._fetch_and_prove(context, store, bundle, bundle_ref, base_sha)
            except (_BundleRefused, _StoreDamaged) as exc:
                # (git reads the objects it already has while it indexes a bundle, so a damaged store can look like a refused bundle: only a new store tells them apart)
                self._delete_store(key)
                if prerequisites:
                    raise CacheMiss("The project cache could not serve the incremental bundle (" + str(exc) + "), so the full project is requested instead.", reason="damaged") from None
                if created or attempt >= 2:
                    raise WorkCopyError("Git refused the base bundle's objects (" + str(exc) + "), so the job was not run.") from None
                continue      # a full bundle and a store that failed: start again in a new store (the bundle is the whole project)
            grown = tree_bytes(store) - before
            if grown > estimate:
                self.growth_underestimates += 1
                LOG.warning("a project cache fetch grew its store by %d bytes, more than its estimate of %d", grown, estimate)
            with self._store_write(key):
                self._record_base(context, store, generation, base_sha, growth)
            snapshot: Path | None = None
            if snapshots:
                try:
                    with self._store_write(key):
                        snapshot = self.ensure_snapshot(context, store, base_sha, growth)
                except _SnapshotFailed as exc:
                    # S1: a snapshot that cannot be built or does not validate deletes the store and its snapshots; an incremental bundle then takes the one D4 rebase request, and a full bundle starts
                    # again in a new store (and when that store was made just now, or this is the second try, only this job goes without a snapshot: its objects were proved)
                    self._delete_store(key)
                    if prerequisites:
                        raise CacheMiss("The project cache could not serve the snapshot (" + str(exc) + "), so the full project is requested instead.", reason="snapshot") from None
                    if created or attempt >= 2:
                        LOG.warning("the project cache could not make a snapshot (%s); this job takes the full checkout", exc)
                        snapshots = False
                    continue
            return store, generation, snapshot
        raise AssertionError("unreachable")  # pragma: no cover

    def _fetch_and_prove(self, context: CacheContext, store: Path, bundle: Path, bundle_ref: str, base_sha: str) -> None:
        git = self.git
        with self._store_write(context.key):      # (ECO-D-162: the fetch starts only while no forget has marked the store, and a marker waits for it to end)
            git.run_hardened(store, "update-ref", "-d", INCOMING_REF, check=False)
            fetched = git.run_hardened(
                store, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--no-auto-gc", "--", str(bundle), f"+{bundle_ref}:{INCOMING_REF}",
                check=False, extra_config=("transfer.fsckObjects=true", "fetch.fsckObjects=true", "receive.fsckObjects=true"), timeout=_GIT_TIMEOUT)
        if fetched.returncode != 0:
            raise _BundleRefused(fetched.stderr.decode("utf-8", "replace")[-160:].strip() or "fetch failed")
        if git.run_git(store, "rev-parse", "--verify", f"{INCOMING_REF}^{{commit}}", check=False) != base_sha:
            raise _BundleRefused("the bundle does not hold the commit the job named")
        listing = git.run_hardened(store, "rev-list", "--objects", "--missing=error", base_sha, check=False, timeout=_GIT_TIMEOUT)
        if listing.returncode != 0:
            raise _StoreDamaged("an object reachable from the base is missing: " + listing.stderr.decode("utf-8", "replace")[-120:].strip())
        connected = git.run_hardened(store, "fsck", "--no-dangling", "--connectivity-only", check=False, timeout=_GIT_TIMEOUT)
        if connected.returncode != 0:
            raise _StoreDamaged("the store failed its connectivity check")
        self._reread_objects(store, [line.split(" ", 1)[0] for line in listing.stdout.decode("ascii", "replace").splitlines() if line], context.object_format)

    def _reread_objects(self, store: Path, objects: list[str], object_format: str) -> None:
        """Read every reachable object back and hash it again: an object that is present but whose bytes changed is found here."""
        if not objects:
            return
        checked = self.git.run_hardened(store, "cat-file", "--batch-check", check=False, input_bytes=("\n".join(objects) + "\n").encode("ascii"), timeout=_GIT_TIMEOUT)
        lines = checked.stdout.decode("ascii", "replace").splitlines()
        if checked.returncode != 0 or len(lines) != len(objects):
            raise _StoreDamaged("an object reachable from the base could not be listed")
        batch: list[str] = []
        weight = 0
        for line in lines:
            parts = line.split(" ")
            if len(parts) != 3 or parts[1] not in ("blob", "tree", "commit", "tag") or not parts[2].isdigit():
                raise _StoreDamaged("an object reachable from the base is missing or unreadable")
            batch.append(parts[0])
            weight += int(parts[2])
            if weight >= BATCH_BYTES:
                self._hash_batch(store, batch, object_format)
                batch, weight = [], 0
        if batch:
            self._hash_batch(store, batch, object_format)

    def _hash_batch(self, store: Path, batch: list[str], object_format: str) -> None:
        shown = self.git.run_hardened(store, "cat-file", "--batch", check=False, input_bytes=("\n".join(batch) + "\n").encode("ascii"), timeout=_GIT_TIMEOUT)
        data, at = shown.stdout, 0
        if shown.returncode != 0:
            raise _StoreDamaged("an object reachable from the base could not be read")
        for expected in batch:
            end = data.find(b"\n", at)
            header = data[at:end].decode("ascii", "replace").split(" ") if end >= 0 else []
            if len(header) != 3 or header[0] != expected or not header[2].isdigit():
                raise _StoreDamaged("an object reachable from the base is missing or unreadable")
            size = int(header[2])
            content = data[end + 1:end + 1 + size]
            at = end + 1 + size + 1
            if len(content) != size or hashlib.new(object_format, f"{header[1]} {size}\0".encode("ascii") + content).hexdigest() != expected:
                raise _StoreDamaged("an object reachable from the base does not match its id")

    def _record_base(self, context: CacheContext, store: Path, generation: int, base_sha: str, growth: _Growth | None = None) -> None:
        git, key = self.git, context.key
        meta = self.read_meta(key)
        known = [item for item in (meta.get("bases", []) if meta else []) if isinstance(item, str) and item != base_sha]
        known = [item for item in known if git.run_git(store, "rev-parse", "--verify", f"{BASES_PREFIX}{item}^{{commit}}", check=False) == item]
        bases = [base_sha, *known][:KEEP_BASES]
        git.run_hardened(store, "update-ref", f"{BASES_PREFIX}{base_sha}", base_sha)
        dropped = False
        for name in git.run_git(store, "for-each-ref", "--format=%(refname)", BASES_PREFIX).splitlines():
            if name and name[len(BASES_PREFIX):] not in bases:
                git.run_hardened(store, "update-ref", "-d", name, check=False)
                dropped = True
        git.run_hardened(store, "update-ref", "-d", INCOMING_REF, check=False)
        self.write_meta(context, generation, bases)
        if dropped and growth is not None and not growth.extend(tree_bytes(store)):
            LOG.info("the project cache has no room reserved for a repack now; what the dropped base refs reached is removed by a later one")
        elif dropped:
            # base refs dropped: what only they reached is removed now (safe: every job store holds its own hard links), still under the project lock the caller holds
            collected = git.run_hardened(store, "gc", "--prune=now", "-q", check=False, extra_config=("gc.autoDetach=false",), timeout=_GIT_TIMEOUT)
            if collected.returncode != 0:
                LOG.warning("git gc of a project cache store failed: %s", collected.stderr.decode("utf-8", "replace")[-160:].strip())

    # ---- snapshots (contract 4a, S1 step 3): called only while holding the project lock
    def snapshot_directory(self, key: str, base_sha: str) -> Path:
        return self.trees(key) / base_sha

    def snapshots(self, key: str) -> list[str]:
        """The base commits that have a snapshot, newest first."""
        found = []
        try:
            for item in self.trees(key).iterdir():
                if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", item.name) and item.is_dir() and not item.is_symlink():
                    try:
                        found.append((item.with_name(item.name + ".json").stat().st_mtime_ns, item.name))
                    except OSError:
                        found.append((0, item.name))
        except FileNotFoundError:
            return []
        return [name for _, name in sorted(found, reverse=True)]

    def delete_snapshot(self, key: str, base_sha: str) -> None:
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", base_sha):
            return
        shutil.rmtree(self.trees(key) / base_sha, ignore_errors=True)
        (self.trees(key) / (base_sha + ".json")).unlink(missing_ok=True)

    def _tree_facts(self, store: Path, base_sha: str) -> dict:
        """The base's tree id, the number of files and links in it, and their logical bytes, from the store."""
        git = self.git
        tree_id = git.run_git(store, "rev-parse", "--verify", f"{base_sha}^{{tree}}", check=False)
        listing = git.run_hardened(store, "ls-tree", "-r", "-l", "-z", base_sha, check=False, timeout=_GIT_TIMEOUT)
        if not tree_id or listing.returncode != 0:
            raise _SnapshotFailed("the base tree cannot be listed")
        files = logical = 0
        for entry in listing.stdout.split(b"\0"):
            if not entry:
                continue
            fields = entry.partition(b"\t")[0].split()
            if len(fields) != 4:
                raise _SnapshotFailed("the base tree listing is not understood")
            if fields[1] == b"commit":
                continue      # (a gitlink: an empty directory)
            files += 1
            logical += int(fields[3]) if fields[3].isdigit() else 0
        return {"base_sha": base_sha, "tree_id": tree_id, "files": files, "bytes": logical}

    def prove_tree(self, store: Path, tree: Path, base_sha: str, scratch: Path) -> None:
        """The proof of 4a step 3, against a scratch index that starts with no stat data (never the store's own index): every file is read and hashed by the refresh, the tree must match the base,
        and nothing may be untracked or ignored (no ``git status``: the store's HEAD is unborn)."""
        git = self.git
        scratch.unlink(missing_ok=True)
        env = {"GIT_INDEX_FILE": str(scratch)}
        config = ("core.symlinks=true",)
        steps = (("read-tree", base_sha), ("update-index", "-q", "--refresh"), ("diff-index", "--quiet", base_sha), ("diff-files", "--quiet"))
        for step in steps:
            done = git.run_hardened(store, f"--work-tree={tree}", *step, check=False, extra_env=env, extra_config=config, timeout=_GIT_TIMEOUT)
            if done.returncode != 0:
                raise _SnapshotFailed(f"the snapshot does not match the base ({step[0]})")
        # (the store's HEAD is unborn, so ``git status`` would list the whole scratch index as staged; the same proof is the working tree against the index, above, plus nothing untracked or ignored)
        extra = git.run_hardened(store, f"--work-tree={tree}", "ls-files", "--others", "--directory", "-z", check=False, extra_env=env, extra_config=config, timeout=_GIT_TIMEOUT)
        if extra.returncode != 0 or extra.stdout:
            raise _SnapshotFailed("the snapshot holds a file or directory that the base does not (untracked)")

    def _snapshot_valid(self, key: str, store: Path, base_sha: str, facts: dict, scratch: Path) -> bool:
        tree = self.snapshot_directory(key, base_sha)
        record = _read_json(tree.with_name(base_sha + ".json"))
        try:
            details = os.lstat(tree)
            if not stat.S_ISDIR(details.st_mode) or stat.S_IMODE(details.st_mode) != 0o700 or record != facts:
                return False
            self.prove_tree(store, tree, base_sha, scratch)
        except (OSError, _SnapshotFailed, subprocess.SubprocessError):
            return False
        return True

    def ensure_snapshot(self, context: CacheContext, store: Path, base_sha: str, growth: _Growth | None = None) -> Path | None:
        """Reflink mode, before accept, under the project lock: the validated snapshot ``trees/<base_sha>/`` (built with ``git read-tree -u --reset`` into a scratch index when it is missing).
        ``None`` (no snapshot, no failure) for a ``retire`` store, a cap of 0, and a project that would be over half the cap with it.  Raises ``_SnapshotFailed`` when a build or a validation fails (the
        caller deletes the store and its snapshots).  At most 2 snapshots are kept, newest first."""
        key, git, cap = context.key, self.git, self.cap_bytes
        meta = self.read_meta(key)
        if cap == 0 or (meta is not None and meta.get("retire") is True):
            return None
        scratch = self.key_directory(key) / f".scratch-{secrets.token_hex(6)}.index"
        final = self.snapshot_directory(key, base_sha)
        try:
            git.refuse_repository_filters(store)
            facts = self._tree_facts(store, base_sha)
            if final.is_dir() or final.is_symlink():
                if self._snapshot_valid(key, store, base_sha, facts, scratch):
                    final.with_name(base_sha + ".json").touch()      # (newest first)
                    self._trim_snapshots(key, keep_first=base_sha)
                    return final
                raise _SnapshotFailed("an existing snapshot did not validate")
            for old in self.snapshots(key)[KEEP_SNAPSHOTS - 1:]:
                self.delete_snapshot(key, old)      # (room for this one: the newest of the others stay)
            if cap is not None and (tree_bytes(self.key_directory(key)) + facts["bytes"]) * 2 > cap:
                return None      # (a project over half the cap is not kept: the next pass would delete it, snapshot and all)
            if growth is not None and not growth.extend(facts["bytes"] + facts["files"] * 4096 + SNAPSHOT_SLACK_BYTES):
                return None      # (PX11-R9 S2: no room can be reserved for the snapshot now; this job takes the full checkout)
            trees = self.trees(key)
            _private_directory(trees)
            building = trees / f".build-{base_sha}"
            shutil.rmtree(building, ignore_errors=True)
            building.mkdir(mode=0o700)
            try:
                os.chmod(building, 0o700)
                made = git.run_hardened(store, f"--work-tree={building}", "read-tree", "-u", "--reset", base_sha, check=False, extra_env={"GIT_INDEX_FILE": str(scratch)},
                                         extra_config=("core.symlinks=true",), timeout=_GIT_TIMEOUT)
                if made.returncode != 0:
                    raise _SnapshotFailed("the snapshot could not be written (" + made.stderr.decode("utf-8", "replace")[-120:].strip() + ")")
                self.prove_tree(store, building, base_sha, scratch)
                _write_json_atomic(trees / (base_sha + ".json"), facts)
                os.rename(building, final)
                _fsync_directory(trees)
            except BaseException:
                shutil.rmtree(building, ignore_errors=True)
                (trees / (base_sha + ".json")).unlink(missing_ok=True)
                raise
            self._trim_snapshots(key, keep_first=base_sha)
            return final
        except (OSError, subprocess.SubprocessError, ConductorError) as exc:
            raise _SnapshotFailed(str(exc) or "the snapshot failed") from None
        finally:
            scratch.unlink(missing_ok=True)

    def _trim_snapshots(self, key: str, *, keep_first: str) -> None:
        for old in [name for name in self.snapshots(key) if name != keep_first][KEEP_SNAPSHOTS - 1:]:
            self.delete_snapshot(key, old)

    def record_workspace_mode(self, job_dir: Path, mode: str | None = None, fields: Mapping[str, Any] | None = None) -> None:
        """Merge ``workspace_mode`` and/or the evidence ``fields`` (logical and exclusive bytes; FC-PX-11 4a) into a job's cache record, written atomically (only when a record exists: a job
        store with no record pins every generation, so one is never made here).  The values are evidence; nothing reads them as authority."""
        body = _read_json(job_dir / RECORD_NAME)
        if body is None or self.read_record(job_dir) is None:
            return
        if mode is not None:
            body["workspace_mode"] = mode
        if fields:
            body.update(fields)
        _write_json_atomic(job_dir / RECORD_NAME, body)

    # ---- what the controller may be told, eviction and restart
    def inventory(self, identity: CacheIdentity) -> list[dict]:
        """The stores this enrollment may advertise: only those whose folder name and meta both say this cache epoch."""
        found = []
        try:
            keys = sorted(item.name for item in self.root.iterdir() if item.is_dir())
        except FileNotFoundError:
            return []
        for key in keys:
            meta = self.read_meta(key)
            if meta is None or meta.get("object_format") not in _FORMATS or not isinstance(meta.get("repository_id"), str) or meta.get("retire") is True or self.tombstoned(key):
                continue      # (a retired store, and one a forget named, is never advertised)
            context = identity.context(meta["repository_id"], meta["object_format"])
            if context.key == key and self._meta_matches(meta, context) and self.store_path(key).is_dir():
                found.append({"cache_key": key, "repository_id": context.repository_id, "object_format": context.object_format, "cache_epoch": context.cache_epoch, "bases": list(meta["bases"])})
        return found

    def evict_project(self, key: str, *, timeout: float = 0.0) -> str:
        """Remove one project's store (the primitive the eviction slice calls).  ``locked``: the project lock was not free (nothing was touched); ``pinned``: a job store may still
        reference the generation (nothing was touched); ``absent``; ``evicted``."""
        if not re.fullmatch(r"[0-9a-f]{32}", key):
            return "absent"
        if not self.key_directory(key).is_dir():
            return "absent"
        lock = ProjectLock(self.key_directory(key))
        try:
            lock.acquire(timeout)
        except LockTimeout:
            return "locked"
        try:
            meta = self.read_meta(key)
            if self.pinned(key, meta["generation"] if meta and isinstance(meta.get("generation"), int) else None):
                return "pinned"
            self.remove_project(key)
            return "evicted"
        finally:
            lock.release()

    def forget(self, repository_ids: Sequence[str] | None, *, timeout: float = 20.0) -> dict[str, list[str]]:
        """PX-11 W3 (D9 r1): the controller's audited "forget the project copies" command.  For each store whose meta names one of ``repository_ids`` (every store when ``None``, including one whose
        meta cannot be read), under that project's lock: delete the store and its snapshots, or, while a job store still references the generation, mark it ``retire`` (never advertised, never used
        for a new job, deleted by the next cap pass once the pin ends).  Returns ``forgotten`` (deleted or retired: the repository ids), ``pinned`` (the retired subset), ``held`` (the lock was not
        free within ``timeout``: the store is tombstoned, so it is no longer advertised or opened, and whoever takes its lock next deletes it; not forgotten yet) and ``unreadable`` (stores with no readable repository id that were deleted).  Idempotent."""
        wanted = None if repository_ids is None else set(repository_ids)
        forgotten: list[str] = []
        pinned: list[str] = []
        held: list[str] = []
        unreadable: list[str] = []
        seen: set[str] = set()
        for _round in range(FORGET_ROUNDS):      # (listed again until nothing new: a store made after a listing is handled too; one made after the last listing shows in the inventory)
            keys = [key for key in self.keys() if key not in seen]
            if not keys:
                break
            for key in keys:
                seen.add(key)
                meta = self.read_meta(key)
                repository = meta.get("repository_id") if isinstance(meta, dict) and isinstance(meta.get("repository_id"), str) else None
                if wanted is not None and repository not in wanted:
                    continue      # (a store whose meta cannot say which project it holds is only forgotten by "all")
                try:
                    with self._gate(key, timeout):      # (ECO-D-162: ordered against the start of every job write into the store; a write step in progress ends first)
                        self._write_tombstone(key)      # (before the lock: a busy store is never advertised or opened again, and is deleted by whoever takes its lock next)
                except LockTimeout:
                    held.append(repository or key)      # (a write step outlasted the wait: no marker yet, so the answer is failed and the command is sent again)
                    continue
                lock = ProjectLock(self.key_directory(key))
                try:
                    lock.acquire(timeout)
                except LockTimeout:
                    held.append(repository or key)
                    continue
                try:
                    meta = self.read_meta(key)
                    generation = meta["generation"] if isinstance(meta, dict) and isinstance(meta.get("generation"), int) else None
                    if meta is not None and self.pinned(key, generation):
                        self.update_meta(key, retire=True)      # (the tombstone stays until the store is deleted)
                        pinned.append(repository or key)
                    else:
                        self.remove_project(key)
                    (forgotten if repository is not None else unreadable).append(repository or key)
                finally:
                    lock.release()
        return {"forgotten": sorted(set(forgotten)), "pinned": sorted(set(pinned)), "held": sorted(set(held)), "unreadable": sorted(set(unreadable))}

    # ---- the cap (contract r0 Eviction and cap; r2 S2, S3; r3b G3): every deletion below happens only while holding that project's lock
    def finish_hold(self, hold: CacheHold) -> None:
        """Called by ``CacheHold.release`` while the lock is still held.  A store larger than half the cap is not kept: it is deleted (the job's own store holds hard links, so the job is
        unaffected), or marked ``retire`` when another job's store still references the generation (the next pass deletes it once that ends).  Neither is ever advertised."""
        key, cap = hold.context.key, self.cap_bytes
        meta = self.read_meta(key)
        if meta is None or cap is None or not self.store_path(key).is_dir() or not isinstance(meta.get("generation"), int):
            return
        if tree_bytes(self.store_path(key)) * 2 <= cap:
            return
        if self.pinned(key, meta["generation"], ignore=hold.job_dir):
            self.update_meta(key, retire=True)
        else:
            self.remove_project(key)

    def after_update(self, epoch: str | None) -> None:
        """After every cache update: a cap pass (never raises; with no cap there is no cache in use)."""
        if self.cap_bytes is None:
            return
        try:
            self.enforce(self.cap_bytes, epoch=epoch)
        except Exception:  # noqa: BLE001 - housekeeping never fails a job
            LOG.warning("the project cache cap pass failed")

    def keys(self) -> list[str]:
        try:
            return sorted(item.name for item in self.root.iterdir() if item.is_dir() and re.fullmatch(r"[0-9a-f]{32}", item.name))
        except FileNotFoundError:
            return []

    def floor(self) -> tuple[int, int]:
        """(free bytes, the floor) of the filesystem under the cache root: the floor is max(2 GiB, 10 % of the filesystem)."""
        vfs = self.statvfs(str(self.root))
        return vfs.f_bavail * vfs.f_frsize, max(FLOOR_BYTES, int(vfs.f_blocks * vfs.f_frsize * FLOOR_FRACTION))

    def _last_used(self, key: str, meta: dict | None) -> datetime:
        moment = _parse_time(meta.get("last_used")) if meta else None
        if moment is not None:
            return moment
        try:
            return datetime.fromtimestamp(self.meta_path(key).stat().st_mtime, UTC)
        except OSError:
            return datetime.fromtimestamp(0, UTC)

    def _judge(self, key: str, epoch: str | None, cap: int | None) -> tuple[str, int]:
        """One project, under its lock (timeout 0): delete it when its meta is unreadable, is another cache epoch's, says ``retire``, or its store is over half the cap.  Returns
        (``locked`` | ``pinned`` | ``deleted`` | ``kept``, bytes kept)."""
        lock = ProjectLock(self.key_directory(key))
        try:
            lock.acquire(0.0)
        except LockTimeout:
            return "locked", 0
        try:
            meta = self.read_meta(key)
            readable = (meta is not None and meta.get("layout") == LAYOUT and isinstance(meta.get("generation"), int) and isinstance(meta.get("bases"), list)
                        and meta.get("object_format") in _FORMATS and isinstance(meta.get("repository_id"), str) and isinstance(meta.get("cache_epoch"), str))
            generation = int(meta["generation"]) if meta is not None and isinstance(meta.get("generation"), int) else None
            size = tree_bytes(self.key_directory(key)) if readable else 0
            doomed = (not readable or (epoch is not None and meta is not None and meta.get("cache_epoch") != epoch) or (meta is not None and meta.get("retire") is True)
                      or self.tombstoned(key) or (cap is not None and size * 2 > cap))
            if not doomed:
                return "kept", size
            if self.pinned(key, generation):
                if readable and meta is not None and meta.get("retire") is not True and (epoch is None or meta.get("cache_epoch") == epoch):
                    self.update_meta(key, retire=True)      # (over half the cap and pinned: not advertised from now on; deleted by the pass after the pin ends)
                return "pinned", size
            self.remove_project(key)
            return "deleted", 0
        finally:
            lock.release()

    def enforce(self, cap_bytes: int | None, *, now: datetime | None = None, epoch: str | None = None) -> dict:
        """The eviction pass.  1. Each project under its own lock (never waited for): a store whose meta is unreadable or names another cache epoch (``epoch``, when known), a store
        marked ``retire``, and a store over half the cap are deleted unless a job store still references them.  2. While the total is over ``cap_bytes`` or the filesystem would keep less
        than max(2 GiB, 10 %) free, whole projects go least-recently-used first, skipping locked and pinned ones (``cap_bytes`` 0 evicts everything not pinned).  3. When the cap or floor
        still cannot be met, seeding is refused (a marker file) until a pass meets both.  Returns ``evicted``, ``skipped_locked``, ``skipped_pinned``, ``stale_deleted``, ``over_cap_after``,
        ``total_bytes`` and ``skipped`` (another pass was already running)."""
        moment = now or self.clock()
        summary: dict = {"evicted": [], "stale_deleted": [], "skipped_locked": [], "skipped_pinned": [], "over_cap_after": False, "total_bytes": 0, "skipped": False}
        if not self._pass_lock.acquire(blocking=False):
            summary["skipped"] = True
            return summary
        try:
            if not self.root.is_dir():
                return summary
            sizes: dict[str, int] = {}
            for key in self.keys():
                outcome, size = self._judge(key, epoch, cap_bytes)
                if outcome == "deleted":
                    summary["stale_deleted"].append(key)
                elif outcome == "locked":
                    summary["skipped_locked"].append(key)
                    sizes[key] = tree_bytes(self.key_directory(key))
                else:
                    sizes[key] = size
                    if outcome == "pinned":
                        summary["skipped_pinned"].append(key)
            if cap_bytes is None:
                summary["total_bytes"] = sum(sizes.values())
                return summary
            total = sum(sizes.values())

            def short() -> bool:
                free, floor = self.floor()
                return total > cap_bytes or free < floor

            order = sorted(sizes, key=lambda item: (self._last_used(item, self.read_meta(item)), item))
            for key in order:
                if not short():
                    break
                if key in summary["skipped_pinned"]:
                    continue      # (already judged pinned in this pass)
                outcome = self.evict_project(key)
                if outcome == "evicted":
                    total -= sizes[key]
                    summary["evicted"].append(key)
                elif outcome == "locked":
                    if key not in summary["skipped_locked"]:
                        summary["skipped_locked"].append(key)
                elif outcome == "pinned":
                    summary["skipped_pinned"].append(key)
            summary["total_bytes"] = total
            summary["over_cap_after"] = short()
            if summary["over_cap_after"]:
                self._set_refusal(f"{total} bytes held against a cap of {cap_bytes}", moment)
            else:
                self._clear_refusal()
            return summary
        finally:
            self._pass_lock.release()

    def integrity_pass(self, *, idle: bool, now: datetime | None = None) -> dict:
        """The weekly check (contract r0 Integrity): only when the worker is idle, each project at most once in 7 days, under its lock: ``git fsck --no-dangling --connectivity-only``.  A
        failure deletes the store (the next job ships full).  Returns ``checked``, ``deleted``, ``skipped_locked``, ``not_due`` and ``idle``."""
        moment = now or self.clock()
        summary: dict = {"idle": idle, "checked": [], "deleted": [], "skipped_locked": [], "not_due": []}
        if not idle:
            return summary
        for key in self.keys():
            lock = ProjectLock(self.key_directory(key))
            try:
                lock.acquire(0.0)
            except LockTimeout:
                summary["skipped_locked"].append(key)
                continue
            try:
                meta = self.read_meta(key)
                if meta is None or not self.store_path(key).is_dir():
                    continue
                last = _parse_time(meta.get("last_fsck"))
                if last is not None and (moment - last).total_seconds() < INTEGRITY_SECONDS:
                    summary["not_due"].append(key)
                    continue
                try:
                    checked = self.git.run_hardened(self.store_path(key), "fsck", "--no-dangling", "--connectivity-only", check=False, timeout=_GIT_TIMEOUT)
                    sound = checked.returncode == 0
                except subprocess.TimeoutExpired:
                    sound = False
                if sound:
                    meta["last_fsck"] = moment.isoformat()
                    _write_json_atomic(self.meta_path(key), meta)
                    summary["checked"].append(key)
                else:
                    LOG.warning("a project cache store failed its weekly check and was deleted")
                    self.remove_project(key)
                    summary["deleted"].append(key)
            finally:
                lock.release()
        return summary

    def reconcile(self) -> dict[str, int]:
        """At startup, under each project's lock: an ``intent`` record whose job store exists is pinned again; one whose job store was never made is removed."""
        counts = {"repinned": 0, "removed": 0, "skipped": 0}
        if not self.root.is_dir():
            return counts
        for directory in self._job_directories():
            record = self.read_record(directory)
            if record is None or record["state"] != "intent":
                continue
            key = str(record["key"])
            lock = ProjectLock(self.key_directory(key))
            if self.key_directory(key).is_dir():
                try:
                    lock.acquire(self.lock_seconds)
                except LockTimeout:
                    counts["skipped"] += 1
                    continue
            try:
                record = self.read_record(directory)
                if record is None or record["state"] != "intent":
                    continue
                if (directory / "repo.git").exists():
                    self.write_record(directory, "pinned", key, int(record["generation"]))
                    counts["repinned"] += 1
                else:
                    (directory / RECORD_NAME).unlink(missing_ok=True)
                    counts["removed"] += 1
            finally:
                lock.release()
        return counts
