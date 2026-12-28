"""FC-PX-11 P2 (ECO-D-133), P3 (ECO-D-138) and P4 (ECO-D-142): the worker's runtime free-space guard.

THE CRITERION (ECO-D-138, replacing the frozen disk-bound criterion): the guard BLOCKS NEW ADMISSIONS and STOPS OVERAGE IN BOUNDED STEPS.  It does NOT promise that the free-space floor
holds against a hostile or blocked writer.  Admission is a HARD reservation bound (the S2 space ledger: inputs plus a workspace estimate against free - floor - other reservations, under one
lock).  After admission a job's agent can write past its estimate; this guard is the runtime protection, and it is NOT a kernel quota.  It polls, so between two looks a fast writer can take
free space below the floor, and a writer the kernel cannot stop can fill the disk.

Every ``GUARD_INTERVAL_SECONDS`` (a fixed cadence, measured from the end of one tick to the start of the next) one tick:

0. (P4 S3) reads the free space FIRST and projects the growth from what it already knows (each job's last measurement, or its whole reservation): when that already shows
   pressure, this tick measures EVERY running job (step 1's budget does not apply).  Otherwise step 1 runs with the budget, and while its measurements run the free space is read
   again every ``GUARD_PRESSURE_POLL_SECONDS``: the moment it shows pressure every remaining job is measured too, at once; and when the tick's own measurements reveal pressure, the
   jobs it has not measured are measured before any stop.  So no stop decision under pressure rests on a stale measurement;
1. measures the workspace (``work/``) of at most ``GUARD_SCAN_BUDGET_JOBS`` running jobs (P3 S6: an aggregate per-tick scan budget, so the forks and CPU of a tick are a constant, not one
   walk per running job), chosen round-robin: the jobs measured longest ago first (never measured first), so with N running jobs every job is measured within
   ceil(N / GUARD_SCAN_BUDGET_JOBS) ticks.  A job not measured in this tick counts as its LAST measurement, or, with none yet, as its whole reservation: never as zero.  Each measurement
   uses the bounded, killable helper (``reflink.measure_workspace_bounded``: a forked child killed at its hard bound), those of a tick at once, so a tick waits at most
   ``GUARD_MEASURE_SECONDS``; the unbounded ``space_ledger.on_disk_bytes`` walk is never used here.  An incomplete measurement is HIGH RISK in the stop order (``assess``), its partial
   count is only a LOWER bound on use and its projection invents no growth;
2. reconciles each measurement with the job's reservation in the ledger (``SpaceLedger.note_usage``);
3. reads the free space (``statvfs``) and the floor (max(2 GiB, 10 % of the filesystem)); projected growth is the sum over running jobs of ``assess``'s projection.  When free - projected
   < floor the ledger is put under PRESSURE: every reservation is refused (the existing uncharged ``insufficient_space`` refusal before the accept) until a later tick finds it clear;
4. under pressure, stops the job with the LARGEST rank first (``JobExecution.stop_for_space``: the agent's whole process tree is frozen and sent SIGKILL, ``kill_process_tree``), removes
   its projection, rechecks the free space, and stops the next largest only if still needed.  A job measured complete within its estimate (rank 0) is never stopped.

The time bound (P3 S4, P4 S3) is on the stop SIGNAL and begins when the pressure is VISIBLE: when the free space (statvfs) less the growth projected from the guard's knowledge at
that moment is below the floor.  Visible between two ticks: the next tick's pre-check sees it at most ``GUARD_INTERVAL_SECONDS`` later and measures every job for at most
``GUARD_MEASURE_SECONDS``: 5 + 5.5 = 10.5 s (``GUARD_SIGNAL_BOUND_SECONDS``).  Visible while a tick measures its budget: seen within ``GUARD_PRESSURE_POLL_SECONDS`` and the remaining jobs
measured within ``GUARD_MEASURE_SECONDS`` of that: under 6 s.  Revealed only by the tick's own measurements: the rest measured within ``GUARD_MEASURE_SECONDS``.  A writer that crossed its
estimate just after its own scan is therefore measured again, found over, and signalled within the bound; the never-stopped rule applies only to a job measured within its estimate
IN THE SAME TICK.  The cost: under pressure every tick forks one helper per running job (measured: results/px11-p4.md).  It is NOT a bound on the processes being gone: a process blocked in
uninterruptible I/O can outlive SIGKILL.  A tree not confirmed gone within ``GUARD_KILL_GRACE_SECONDS`` after the SIGKILL puts the worker in the named ``DEGRADED`` state: no new admission
(every reservation refused), shown in the worker's health report (``space_guard``) and so on the controller's machine page.  Each tick sends SIGKILL to the survivors again; DEGRADED clears
when every survivor is finally gone.

RECOVERY STATE (P4 S1; PX11-R6 ECO-D-143 S1): the survivors (pid, start ticks), the boot id, the kept folders with their stop times (the guard's clock: CLOCK_MONOTONIC, meaningful
within one boot), the RELEASING folders and the releases are in ONE preallocated fixed-size record with generations and checksums in two slots (``worker/guard_state.py``): a torn,
stale, faulted or missing-while-job-folders-exist record FAILS CLOSED (DEGRADED: no admission, no deletion, named in the health report, retried every tick, left as found).  Removing
it never recovers: only the audited ``forgecommand-worker space-guard-reset`` (``worker/space_guard_reset.py``; the worker stopped, every relevant process proved gone) does.  The
INTENT of every release (the folder's st_dev/st_ino) is durable BEFORE the move; a write that fails moves nothing and closes admission for good, also after a restart.  A STOP
(ECO-D-145, amending ECO-D-143 S1: stopping always wins) first ATTEMPTS its intent (the kept folder, the agent's roots, the notice's proof) through the killable writer, for at most
1.0 s inside the 10.5 s bound, and then signals the job WHATEVER that gave; a stop whose intent was not recorded closes admission, its folder is never moved or deleted, and the
health report says the job was ``stopped without a saved record``.  After a writer that did not answer, no state write and no move or delete happens until it is reaped.  Each
guarded job's process identity is its own cgroup, made before its agent starts (``worker/job_group.py``); a restart and the reset look at ForgeCommand's job groups, ledger rows and
job folders only.  A live or unreadable job group, a job folder nothing explains, or (the fallback) no per-job identity at all fail closed; a stale or absent record never reopens
admission by itself.  (PX-R8 S5) A folder the audited reset could not explain is RETAINED (kept phase ``retained``): the pressure rule never releases it, only an audited
per-folder release does (``release_retained``, results/px11-r8-retained-contract.md); it deletes that one folder and reopens nothing.  (S2) An unfinished run of an earlier boot
with no durable end is held like this boot's.  A guard stop the controller has not answered is sent again after a restart (idempotent on the controller).  A restarted worker reconciles the record BEFORE any reservation (``SpaceLedger.gate``;
``Runner.resume_jobs`` first): a survivor is a reason for DEGRADED only while its pid has the same start ticks in the same boot (a recycled pid is never signalled); a stop recorded
without its outcome stops the same roots again; a kept folder keeps its stop time (another boot: its stop counts from the reconciliation); a RELEASING folder's cleanup is finished
and its job is never resumed.

A guard stop writes nothing large into the pressured filesystem: no partial commit and no partial bundle.  The job's folder ``jobs/<job_id>/`` is KEPT (state ``STOPPED_UNDELIVERED``,
heartbeated as ``holding``) and its reservation released.  What releases it: the controller's ``release`` (the folder is deleted), its ``recover`` once the pressure has cleared (the partial
bundle is handed over as ``recovered``), or (P3 S1) the guard itself: ``PRESSURE_RELEASE_SECONDS`` is a DEADLINE (R6 S8): on the first tick at or after it EVERY expired folder is
released, none waits behind another.  (R6 S4/S5) The GUARD releases it, in its own thread, never waiting for the job's thread or the controller: one durable RELEASING record of every
expired folder's identity (st_dev, st_ino, and the jobs folder's), then each is renamed, without following a link, from a pinned descriptor of the jobs folder into the private
quarantine ``<jobs>/.space-guard-quarantine`` on the same filesystem (the identity checked before and after the rename: a swapped entry is moved back and NEVER deleted), then deleted
descriptor-relative by bounded cleanup helpers (at most ``GUARD_CLEANUP_HELPERS``, the tick waits at most ``GUARD_CLEANUP_WAIT_SECONDS``), and only then RELEASED.  Admissions stay
closed while any physical cleanup is incomplete.  Only a worker-owned directory with a plain job id is released; anything else is refused and named in the health report.  The
release is told to the controller in the health report (``space_guard.released``) whenever it can be reached, and shown on the machine page.  The report also carries
``signal_bound`` (ECO-D-143): whether this allocation qualifies for the bound (at least 2 effective vCPUs and 4 GiB from the cgroup limits); it is sent whenever it does not.

The stop notice is ``kind: failed`` with ``cause: insufficient_space`` (only to a controller whose grant carried ``workspace_estimate_default_bytes``; uncharged within ECO-D-130's limit of
three) and a proof that begins with ``RUNTIME_STOP_MARKER``; the before-the-working-copy refusal is sent before the accept and its proof begins ``insufficient space:``.  No schema migration.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import stat
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from . import reflink
from .guard_state import (LEGACY_STATE_NAME, RELEASE_OUTCOMES_KEPT, STATE_NAME, STATE_VERSION, StateError, StateStore, assign_retention_ids, empty_body, fit_outcomes,
                          valid_job_id, valid_retention_id)
from .guard_state import job_folders as job_folders_of
from .guard_state import signal_bound as read_signal_bound
from .job_group import NO_CGROUP_NAMESPACE, NO_JOB_CGROUP, SETUP_AGAIN, GroupUnreadable, JobGroups, members_of
from .job_group import remediation as reason_remediation

LOG = logging.getLogger("forgecommand.worker")
GUARD_INTERVAL_SECONDS = 5.0
GUARD_MEASURE_SECONDS = reflink.MEASURE_MAX_SECONDS + reflink.MEASURE_REAP_SECONDS + 0.3      # (the helper's hard bound, its reap, and a little for the thread that waits on it)
GUARD_KILL_GRACE_SECONDS = 5.0      # (freeze, kill and confirm every process of one job's agent)
GUARD_SIGNAL_BOUND_SECONDS = GUARD_INTERVAL_SECONDS + GUARD_MEASURE_SECONDS      # (P3 S4: detection to the first stop SIGNAL; not a bound on the processes being gone)
GUARD_SCAN_BUDGET_JOBS = 8      # (P3 S6: at most this many workspaces are measured in one tick, round-robin)
PRESSURE_RELEASE_SECONDS = 300.0      # (P3 S1: a guard-stopped job's kept folder is released once the pressure has lasted this long since its stop)
RELEASED_KEPT = 16      # (the last releases the health report carries)
RELEASED_IDS_KEPT = 256      # (the job ids of guard-deleted folders the recovery state keeps, for the ledger rows of a restarted worker)
GUARD_PRESSURE_POLL_SECONDS = 0.25      # (P4 S3: while a tick without pressure measures its scan budget, the free space is looked at this often; pressure widens the tick to every job)
GUARD_CLEANUP_WAIT_SECONDS = 0.5      # (R6 S8: a tick waits at most this long for the cleanup helpers; they go on in the background and admission stays closed until they finish)
GUARD_CLEANUP_HELPERS = 4      # (R6 S8: at most this many folder deletions at once)
QUARANTINE_NAME = ".space-guard-quarantine"      # (R6 S5: under the jobs folder, mode 0700: a released folder is renamed here before it is deleted)
SIGNAL_BOUND_REFRESH_SECONDS = 60.0
RELEASE_WHY = ("space guard: the jobs folder stayed under space pressure for {seconds} s after this job was stopped, so its kept folder was released (deleted) "
               "to let the worker recover; the partial work is gone")
RETAINED_RELEASE_WHY = "released by an audited per-folder release of a RETAINED folder ({by}); the partial work is gone"
BY_GUARD = "space-guard"      # (PX-R8 S5: the ``by`` of a release by the 300 s pressure rule; an audited release is ``cli:<user>`` or ``admin:<requested_by>``)
RETAINED_CONTRACT = 2      # (PX-R9, results/px11-r9-contract.md: the retained-folder command contract this worker implements, reported as ``space_guard.retained_contract``; the controller sends release-retained-folder only to a worker that reports 2)
RETAINED_REPORTED = 64      # (the RETAINED folders the health report lists; ``retained_count`` gives the total)
RETAINED_COMMAND = "release-retained-folder"
NOT_THE_FOLDER = "this is not the folder that was retained"      # (PX-R9 S5: the exact refusal when the folder, its identity or its retention_id is not the recorded one)
OLD_PROTOCOL = "this request is for the old protocol"      # (PX-R9 S5: a command with retained_at and no retention_id)
REQUEST_EXPIRED = "the request had expired"      # (PX-R9 S3: valid_for_seconds absent, not an integer, or < 1)
ACCEPTED_WORDS = "the release's intent is recorded and the delete goes on; it ends as a released entry"
QUARANTINE_PREFIX = "retained-"      # (PX-R9 S2: a RETAINED folder is renamed to <quarantine>/retained-<retention_id>, a name no other folder can have)
FAULT_POINTS = ("intent", "releasing", "quarantined", "delete", "deleted", "released")      # (PX-R9 S2: the persistence boundaries ``SpaceGuard.fault_hook`` is called at)
RUNTIME_STOP_MARKER = "space guard: stopped while running"
FINAL_JOB_STATES = ("DONE", "STOPPED", "RELEASED", "FAILED")
ACTIVE_RUN_STATES = ("STARTING", "READY", "RUNNING", "CANCEL_REQUESTED")
WORKER_RECORDED_ENDS = ("FENCED", "RECOVERABLE", "STOPPED_UNDELIVERED")      # (C1 fix: written by the job's own thread only AFTER it stopped the agent itself (a lost session, a hand-over): a recorded end; a guard stop's STOPPED_UNDELIVERED carries RUNTIME_STOP_MARKER and is never one without the record)
LEDGER_RUNS_SQL = ("SELECT j.job_id AS job_id, j.state AS state, j.note AS note, r.state AS run_state, r.pid AS pid, r.boot_id AS boot_id, "
                   "r.process_start_ticks AS process_start_ticks FROM jobs j LEFT JOIN runtime_runs r ON r.runner_id = j.runner_id")
UNSAVED_WORDS = "stopped without a saved record"      # (ECO-D-145: the exact phrase the machine page shows when a stop's intent could not be recorded)
PROOF_KEPT = 240      # (the stop notice's proof kept in the record, so a notice not yet reported is sent again after a restart)
_POLL_SECONDS = 0.02

Measure = Callable[[Any], "tuple[int | None, bool]"]


def assess(*, reserved: int, used: int | None, complete: bool) -> tuple[int, int]:
    """``(rank, projected)`` of one running job: ``rank`` orders the stops under pressure, ``projected`` is its share of the projected growth that decides the pressure.

    The overage is what the measurement saw past the reservation.  ``projected`` is the headroom the job may still write within its reservation, plus, past it, as much again as its
    overage (a job already over its estimate is taken to keep writing): ``headroom + overage``, the SAME formula for a complete and an incomplete measurement.  An incomplete count is a
    lower bound on use (nothing measured counts as 0), so the headroom taken from it already assumes the job may use its whole remaining reservation; no growth is invented for the
    incompleteness, which therefore never creates pressure by itself.

    ``rank`` is the overage for a complete measurement (0 within the estimate: never stopped).  An incomplete measurement stays HIGH RISK in the stop order: it ranks as its overage plus
    at least its full remaining headroom (the whole reservation when nothing was measured), never 0, so under real pressure it can be stopped before a smaller measured overage."""
    seen = used if isinstance(used, int) and used > 0 else 0
    headroom = max(reserved - seen, 0)
    overage = max(seen - reserved, 0)
    rank = overage
    if not complete or used is None:
        rank += max(headroom, 1)
    return rank, headroom + overage


def default_measure(job: Any) -> tuple[int | None, bool]:
    """The bounded, killable measurement of a job's ``work/`` (never the unbounded ``on_disk_bytes`` walk)."""
    status: dict[str, Any] = {}
    logical, exclusive = reflink.measure_workspace_bounded(Path(job.workcopy.work), max_seconds=reflink.MEASURE_MAX_SECONDS, status=status)
    used = exclusive if exclusive is not None else logical
    return used, used is not None and not status.get("incomplete")


# ---- the guard's own recovery state (P4 S1; PX11-R6 ECO-D-143 S1: worker/guard_state.py, a preallocated dual-slot record)
RecoveryStateError = StateError      # (the P4 name: a record that cannot be trusted; the guard FAILS CLOSED)


def boot_id() -> str | None:
    """This boot's identity (``/proc/sys/kernel/random/boot_id``); None when it cannot be read (persisted process identities and clock values are then never trusted)."""
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return None
    return value or None


def _worker_uid() -> int:
    return os.geteuid()


# ---- releasing a kept folder (PX11-R6 S4/S5): durable RELEASING, a no-follow same-filesystem rename into a private quarantine from a pinned jobs-folder descriptor, then the delete
def _open_dir(name: str, dir_fd: int | None = None) -> int:
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)


def _same(info: os.stat_result, identity: list[int]) -> bool:
    return [info.st_dev, info.st_ino] == list(identity) and stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)


class Quarantine:
    """The jobs folder, pinned by a descriptor opened without following a link, and its private quarantine ``<jobs>/.space-guard-quarantine`` (mode 0700, this worker's user, the same
    filesystem: a rename into it is atomic and moves the entry itself, never what a link points to).  ``ProjectCache`` skips hidden names, so the quarantine is no job folder."""

    def __init__(self, jobs_dir: Path) -> None:
        self.path = Path(jobs_dir)
        self.jobs_fd = _open_dir(str(self.path))
        self.fd = -1
        try:
            info = os.fstat(self.jobs_fd)
            self.jobs_id = [info.st_dev, info.st_ino]
            try:
                os.mkdir(QUARANTINE_NAME, 0o700, dir_fd=self.jobs_fd)
            except FileExistsError:
                pass
            self.fd = _open_dir(QUARANTINE_NAME, self.jobs_fd)
            mine = os.fstat(self.fd)
            if mine.st_uid != os.geteuid() or mine.st_mode & 0o077 or mine.st_dev != info.st_dev:
                raise OSError("the quarantine folder is not private to this worker on the jobs folder's filesystem")
        except OSError:
            self.close()
            raise

    def still_the_jobs_folder(self) -> bool:
        try:
            info = os.stat(self.path, follow_symlinks=False)
        except OSError:
            return False
        return [info.st_dev, info.st_ino] == self.jobs_id

    def close(self) -> None:
        for fd in (self.fd, self.jobs_fd):
            if fd >= 0:
                os.close(fd)
        self.fd = self.jobs_fd = -1


def folder_identity(quarantine: Quarantine, job_id: str) -> tuple[list[int] | None, str | None]:
    """``(identity, refusal)`` of ``<jobs>/<job_id>`` read through the pinned descriptor without following a link: (None, None) when it is gone.  Refused: a job id that is not a plain
    folder name, a symlink, anything that is not a directory, a directory this worker's user does not own."""
    if not valid_job_id(job_id):
        return None, "the job id is not a plain folder name"
    try:
        info = os.stat(job_id, dir_fd=quarantine.jobs_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"the folder cannot be examined ({type(exc).__name__})"
    if stat.S_ISLNK(info.st_mode):
        return None, "the job path is a symlink"
    if not stat.S_ISDIR(info.st_mode):
        return None, "the job path is not a folder"
    if info.st_uid != _worker_uid():
        return None, f"the folder is owned by uid {info.st_uid}, not by this worker"
    return [info.st_dev, info.st_ino], None


SWAPPED = "the job path was replaced after its identity was recorded"


def move_to_quarantine(quarantine: Quarantine, job_id: str, identity: list[int], name: str | None = None) -> str | None:
    """Move the recorded folder into the quarantine (None: it is there, verified, or it is gone).  The identity (st_dev, st_ino) is checked before the rename AND after it: an entry
    swapped in between (a link, another folder) is moved back when it can be and is NEVER deleted (``SWAPPED``).  ``name`` (PX-R9 S2, an audited release of a RETAINED folder):
    the quarantine name; then a folder at the original name that is not the recorded one is a replacement, left alone, and the recorded folder counts as gone (it was renamed
    and deleted before a restart): the original name is never used again after the rename."""
    target = name or job_id
    try:
        there = os.stat(target, dir_fd=quarantine.fd, follow_symlinks=False)
    except FileNotFoundError:
        there = None
    if there is not None:
        return None if _same(there, identity) else f"{SWAPPED}: another entry is in the quarantine under this job id"
    try:
        info = os.stat(job_id, dir_fd=quarantine.jobs_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not _same(info, identity):
        return None if name is not None else SWAPPED
    try:
        os.rename(job_id, target, src_dir_fd=quarantine.jobs_fd, dst_dir_fd=quarantine.fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"the folder could not be moved into the quarantine ({type(exc).__name__})"
    moved = os.stat(target, dir_fd=quarantine.fd, follow_symlinks=False)
    if not _same(moved, identity):
        try:
            os.rename(target, job_id, src_dir_fd=quarantine.fd, dst_dir_fd=quarantine.jobs_fd)      # (not ours: put back, never deleted)
        except OSError:
            LOG.error("job %s: an entry swapped in for the kept folder stays in the quarantine, NOT deleted", job_id)
        return SWAPPED
    return None


def delete_quarantined(quarantine: Quarantine, job_id: str, identity: list[int]) -> str | None:
    """Delete the quarantined folder (descriptor-relative, following no link: ``shutil.rmtree`` with ``dir_fd``); None when it is gone.  Only the recorded identity is deleted."""
    try:
        info = os.stat(job_id, dir_fd=quarantine.fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not _same(info, identity):
        return f"{SWAPPED}: another entry is in the quarantine under this job id"

    def gone_is_fine(_function: Any, _path: Any, error: BaseException) -> None:
        if not isinstance(error, FileNotFoundError):
            raise error
    try:
        shutil.rmtree(job_id, dir_fd=quarantine.fd, onexc=gone_is_fine)
    except OSError as exc:
        return f"the folder could not be deleted ({type(exc).__name__})"
    try:
        os.stat(job_id, dir_fd=quarantine.fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return "the folder is still there after the delete"


def job_folder_refusal(jobs_dir: Path, job_id: str) -> str | None:
    """Why ``jobs_dir/<job_id>`` must NOT be released (None: it may be, or it is gone); also refused: a jobs folder reached through a link."""
    try:
        quarantine = Quarantine(Path(jobs_dir))
    except OSError as exc:
        return f"the jobs folder cannot be pinned ({type(exc).__name__}: {exc})"[:200]
    try:
        return folder_identity(quarantine, job_id)[1]
    finally:
        quarantine.close()


def delete_job_folder(jobs_dir: Path, job_id: str) -> str | None:
    """Release one folder at once (validate, record its identity, move into the quarantine, delete): None when it is gone.  The guard itself goes through the durable RELEASING state
    (``SpaceGuard._release_due``); this is the same sequence without the record, for a caller that holds none."""
    try:
        quarantine = Quarantine(Path(jobs_dir))
    except OSError as exc:
        return f"the jobs folder cannot be pinned ({type(exc).__name__}: {exc})"[:200]
    try:
        identity, refusal = folder_identity(quarantine, job_id)
        if refusal is not None or identity is None:
            return refusal
        return move_to_quarantine(quarantine, job_id, identity) or delete_quarantined(quarantine, job_id, identity)
    finally:
        quarantine.close()


class _Cleaner:
    """The bounded cleanup helpers (S8): at most ``helpers`` deletions at once, each in a daemon thread; the guard's tick never waits for one longer than its own short bound."""

    def __init__(self, helpers: int) -> None:
        self.helpers = max(1, helpers)
        self._lock = threading.Condition()
        self._queue: list[tuple[str, Callable[[], str | None]]] = []
        self._busy: set[str] = set()
        self._done: dict[str, str | None] = {}
        self._threads = 0

    def submit(self, key: str, work: Callable[[], str | None]) -> None:
        with self._lock:
            if key in self._busy or key in self._done:
                return
            self._busy.add(key)
            self._queue.append((key, work))
            if self._threads < self.helpers:
                self._threads += 1
                threading.Thread(target=self._serve, name="space-guard-cleanup", daemon=True).start()

    def _serve(self) -> None:
        while True:
            with self._lock:
                if not self._queue:
                    self._threads -= 1
                    return
                key, work = self._queue.pop(0)
            try:
                answer = work()
            except Exception as exc:  # noqa: BLE001 - a failed cleanup is retried
                answer = f"the cleanup failed ({type(exc).__name__})"
            with self._lock:
                self._busy.discard(key)
                self._done[key] = answer
                self._lock.notify_all()

    def wait(self, seconds: float) -> None:
        deadline = time.monotonic() + max(0.0, seconds)
        with self._lock:
            while self._busy and time.monotonic() < deadline:
                self._lock.wait(max(0.0, deadline - time.monotonic()))

    def collect(self) -> dict[str, str | None]:
        with self._lock:
            done, self._done = self._done, {}
            return done

    def busy(self) -> int:
        with self._lock:
            return len(self._busy)


GUARD_OFF_WORDS = "Preview: the runtime stop guard is OFF on this worker; no stop guarantee and no qualification evidence."


def guard_off_report() -> dict[str, Any]:
    """PX-R9 B4 (ECO-D-157): the fixed ``space_guard`` field of a worker whose runtime stop guard is off: unqualified (existing reason ``limits_unknown``), never silence."""
    return {"version": 1, "state": "ok", "words": GUARD_OFF_WORDS, "degraded_jobs": [], "released": [], "retained_contract": RETAINED_CONTRACT,
            "signal_bound": {"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}}


class SpaceGuard:
    def __init__(self, runner: Any, *, measure: Measure | None = None, measure_seconds: float = GUARD_MEASURE_SECONDS, scan_budget: int = GUARD_SCAN_BUDGET_JOBS,
                 release_seconds: float = PRESSURE_RELEASE_SECONDS, clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time,
                 boot: Callable[[], str | None] = boot_id, state_path: Path | None = None, store: StateStore | None = None,
                 limits: Callable[[], dict[str, Any]] | None = None, cleanup_wait: float = GUARD_CLEANUP_WAIT_SECONDS) -> None:
        self.runner = runner
        self.measure = measure or default_measure
        self.measure_seconds = measure_seconds
        self.scan_budget = max(1, int(scan_budget))
        self.release_seconds = release_seconds
        self.clock = clock      # (time.monotonic: CLOCK_MONOTONIC counts from boot, so a persisted value is meaningful to a restarted worker of the SAME boot only)
        self.wall = wall
        self.boot = boot
        config = runner.config
        self.state_path = Path(state_path) if state_path is not None else Path(getattr(config, "root", None) or Path(config.jobs_dir).parent) / STATE_NAME
        self.store = store or StateStore(self.state_path)
        self.limits = limits or read_signal_bound
        self.cleanup_wait = cleanup_wait
        self._tick = 0
        self._measured_at: dict[str, int] = {}      # (job id -> the tick that last measured it: the round-robin order)
        self._pressure_since: float | None = None
        self._kept: dict[str, dict[str, Any]] = {}      # (job id -> {"job", "stopped_at": clock, "phase": "stopping"|"stopped", "roots": pid -> start ticks}) while its folder is kept
        self._releasing: dict[str, dict[str, Any]] = {}      # (S4: job id -> {"folder": [st_dev, st_ino], "jobs": [st_dev, st_ino]}: durable RELEASING, until the folder is gone)
        self._degraded: dict[str, dict[int, str]] = {}      # (job id -> the processes of its tree that outlived SIGKILL: pid -> start ticks)
        self._released: list[dict[str, Any]] = []
        self._released_ids: list[str] = []      # (the job ids whose folder the guard deleted: a restarted worker marks their ledger rows RELEASED)
        self._refused: dict[str, str] = {}      # (job id -> why its expired kept folder was NOT released: path validation, a swap)
        self._notice_pending: dict[str, str] = {}      # (PX-R8 S8: job id -> why the controller did not take its guard stop notice; it stays pending)
        self._job_release_refused: dict[str, str] = {}      # (PX-R8 ruling: job id -> why the controller's job-level release of its RETAINED folder was refused)
        self._outcomes: list[dict[str, Any]] = []      # (PX-R9 S2: the durable outcomes of release-retained-folder commands, newest last)
        self._rid_unsaved: set[str] = set()      # (PX-R9 S5: RETAINED entries whose new retention_id is not durable yet: not reported until it is)
        self.fault_hook: Callable[[str], None] | None = None      # (PX-R9 S2 tests only: called with each of FAULT_POINTS; None in production)
        self._last: dict[str, tuple[int | None, bool]] = {}
        self._state_lock = threading.Lock()
        self._reconcile_lock = threading.Lock()
        self._advance_lock = threading.Lock()
        self._reconciled = False
        self._recovery_problem: str | None = None      # (the recovery state could not be trusted: fail closed)
        self._persist_problem: str | None = None      # (S1: a write or sync failed: admission closed for good, across a restart too)
        self._unsaved: list[str] = []      # (PX-R7: jobs stopped although their stop's intent could not be recorded: folders kept, never moved or deleted; admission closed)
        self._identity_problem: str | None = None      # (PX-R7: the fallback mechanism stopped a job: descendant coverage is not proven, admission stays closed)
        self.groups: JobGroups | None = getattr(runner, "job_groups", None)
        self._held: set[str] = set()      # (PX-R7 C1, PX-R8 S2: unfinished jobs, of this boot or an earlier one, whose end nothing recorded: never resumed, admission closed until the audited reset)
        self._cleanup_problem: str | None = None
        self._quarantine: Quarantine | None = None
        self._cleaner = _Cleaner(GUARD_CLEANUP_HELPERS)
        self._written: str | None = None
        self._signal_bound: dict[str, Any] | None = None
        self._signal_bound_at = -1e18
        self.full_scans = 0      # (ticks that measured every running job because pressure was seen: the S3 rule)
        self.enabled = bool(getattr(runner, "stop_guard_enabled", True))      # PX-R9 B4 (ECO-D-157): off, nothing is prepared, no gate installed, nothing reconciled
        try:
            if self.enabled:
                self.store.prepare(Path(config.jobs_dir), boot=self.boot())      # (a first start: the record is created before any job folder exists)
        except OSError:
            LOG.warning("space guard: the recovery record could not be created at start; the reconciliation retries it (no job is taken meanwhile)")
        ledger = getattr(runner, "space", None)
        if self.enabled and ledger is not None and hasattr(ledger, "gate"):
            ledger.gate = self.admission_gate      # (S1: every reservation first waits for the reconciliation; refused while it has not succeeded)

    @property
    def ledger(self) -> Any:
        return self.runner.space

    def jobs(self) -> list[Any]:
        return [job for job in self.runner.active_jobs() if job.guardable()]

    def choose(self, jobs: list[Any]) -> list[Any]:
        """The jobs a tick WITHOUT pressure measures: at most ``scan_budget``, the ones measured longest ago first (never measured first; ties by job id)."""
        ordered = sorted(jobs, key=lambda job: (self._measured_at.get(job.job_id, -1), job.job_id))
        return ordered[:self.scan_budget]

    def _measure_all(self, jobs: list[Any], rest: list[Any] | None = None, watch: Callable[[], bool] | None = None) -> dict[str, tuple[int | None, bool]]:
        """Every job of ``jobs`` measured at once; a measurement that has not answered by ``measure_seconds`` is incomplete (its helper is killed at its own bound).  With ``rest`` and
        ``watch`` (a tick without pressure), the free space is looked at every ``GUARD_PRESSURE_POLL_SECONDS`` while the measurements run: as soon as ``watch`` sees pressure, every job
        of ``rest`` is measured too (S3), with a bound of its own from that moment."""
        found: dict[str, tuple[int | None, bool]] = {}
        lock = threading.Lock()

        def one(job: Any) -> None:
            try:
                answer = self.measure(job)
            except Exception:  # noqa: BLE001 - a failed measurement is an incomplete one
                answer = (None, False)
            with lock:
                found[job.job_id] = answer

        def launch(batch: list[Any]) -> list[threading.Thread]:
            started = [threading.Thread(target=one, args=(job,), name=f"space-guard-measure-{job.job_id[:16]}", daemon=True) for job in batch]
            for thread in started:
                thread.start()
            return started
        waiting = list(rest or [])
        asked = list(jobs)
        threads = launch(asked)
        begun = time.monotonic()
        deadline = begun + self.measure_seconds
        next_look = begun + GUARD_PRESSURE_POLL_SECONDS
        while True:
            alive = [thread for thread in threads if thread.is_alive()]
            moment = time.monotonic()
            if not alive or moment >= deadline:
                break
            alive[0].join(max(0.0, min(next_look, deadline) - moment))
            if time.monotonic() >= next_look:
                next_look = time.monotonic() + GUARD_PRESSURE_POLL_SECONDS
                if waiting and watch is not None and any(thread.is_alive() for thread in threads) and watch():
                    threads += launch(waiting)
                    asked += waiting
                    waiting = []
                    deadline = time.monotonic() + self.measure_seconds
        with lock:
            return {job.job_id: found.get(job.job_id, (None, False)) for job in asked}

    # ---- recovery (P4 S1; R6 S1): reconcile the persisted state BEFORE any admission
    def admission_gate(self) -> None:
        """Called by ``SpaceLedger.reserve`` before its lock: the first reservation waits for the reconciliation; a failed one leaves the ledger DEGRADED (every reservation refused)."""
        try:
            self.ensure_reconciled()
        except Exception:  # noqa: BLE001 - fail closed
            LOG.exception("the space guard could not reconcile its recovery state")
            self.ledger.set_degraded("DEGRADED: the space guard could not reconcile its recovery state; no new job is taken")

    def reconciled(self) -> bool:
        return self._reconciled

    def ensure_reconciled(self) -> None:
        if not self.enabled or self._reconciled:
            return
        with self._reconcile_lock:
            if not self._reconciled:
                self._reconcile()

    def _reconcile(self) -> None:
        """Read the record; take over the DEGRADED survivors (same boot only: each validated by pid AND start ticks), the kept folders with their stop times (same boot: the stored clock
        value; another boot: the stop counts from now), a stop whose intent was recorded but not its outcome (same boot: its recorded roots are stopped again now and any survivor is
        DEGRADED) and every RELEASING folder (its cleanup is finished by the next ticks; the job is never resumed).  Until this succeeds every reservation is refused; a record that
        cannot be trusted FAILS CLOSED, is retried each tick and is left as found: only the audited ``space-guard-reset`` command clears it."""
        jobs_dir = Path(self.runner.config.jobs_dir)
        try:
            body = self.store.read(jobs_dir)
            if body is None or self.store.generation == 0:      # (a first start, or P4's JSON file imported once)
                first = body or empty_body()
                self.store.create(dict(first, boot_id=self.boot()))
                self.store.read(jobs_dir)
                self.state_path.with_name(LEGACY_STATE_NAME).unlink(missing_ok=True)
        except StateError as exc:
            self._recovery_problem = f"the space guard's recovery state ({self.state_path.name}) is {exc}"[:200]
            LOG.error("%s: no kept folder is deleted and no new job is taken until the audited space-guard-reset", self._recovery_problem)
            self._update_degraded()
            return
        except OSError as exc:
            self._recovery_problem = f"the space guard's recovery state ({self.state_path.name}) could not be created ({type(exc).__name__})"
            LOG.error("%s; retried every tick, no new job is taken meanwhile", self._recovery_problem)
            self._update_degraded()
            return
        self._recovery_problem = None
        now = self.clock()
        current = self.boot()
        same_boot = current is not None and body is not None and body.get("boot_id") == current
        restop: dict[str, dict[int, str]] = {}
        if body is not None:
            with self._state_lock:
                if same_boot:
                    for job_id, survivors in body["degraded"].items():
                        self._degraded.setdefault(job_id, {int(pid): start for pid, start in survivors.items()})
                for job_id, entry in body["kept"].items():
                    if same_boot and entry["phase"] == "stopping" and entry["roots"]:
                        restop[job_id] = {int(pid): start for pid, start in entry["roots"].items()}
                    self._kept.setdefault(job_id, {"job": None, "stopped_at": float(entry["stopped_at"]) if same_boot else now, "phase": "stopped", "roots": {},
                                                   **({"proof": entry["proof"], "reported": bool(entry.get("reported"))} if isinstance(entry.get("proof"), str) else {}),
                                                   **({"phase": "retained", "retained_at": int(entry["retained_at"]), "reason": str(entry.get("reason", "")),
                                                       **({"retention_id": entry["retention_id"], "folder": entry.get("folder")} if "retention_id" in entry else {})}
                                                      if entry["phase"] == "retained" else {})})
                for job_id, entry in body["releasing"].items():
                    self._releasing.setdefault(job_id, {"folder": list(entry["folder"]), "jobs": list(entry["jobs"]), **_release_extra(entry)})
                    self._kept.pop(job_id, None)
                self._outcomes = (list(body.get("release_outcomes", [])) + self._outcomes)[-RELEASE_OUTCOMES_KEPT:]
                self._rid_unsaved |= set(assign_retention_ids({"kept": self._kept}, jobs_dir))      # (PX-R9 S5: a PX-R8 entry gets its retention_id at this first load)
                self._released = (list(body["released"]) + self._released)[-RELEASED_KEPT:]
                self._released_ids = list(dict.fromkeys(list(body["released_ids"]) + self._released_ids))[-RELEASED_IDS_KEPT:]
            if same_boot and body.get("pressure_since") is not None and self._pressure_since is None:
                self._pressure_since = float(body["pressure_since"])
            if not same_boot:
                LOG.info("space guard: the recovery state is from another boot; its processes are gone and the kept folders' stop times count from now")
        for job_id, roots in restop.items():      # (a crash between the stop's intent and its outcome: the same processes, validated by start ticks, are stopped again)
            survivors: dict[int, str] = {}
            alive = surviving(roots)
            folder = self.groups.folder(job_id) if self.groups is not None else None
            if (alive or folder is not None) and not kill_process_tree(list(alive), survivors=survivors, cgroup=folder):
                with self._state_lock:
                    self._degraded.setdefault(job_id, {}).update(survivors)
        self._check_degraded(persist=False)
        problem = self._identity_check()
        if problem is not None:
            self._recovery_problem = problem[:240]
            LOG.error("space guard: %s; no new job is taken and no folder is moved or deleted (retried every tick; else the audited space-guard-reset)", self._recovery_problem)
            self._update_degraded()
            return
        try:
            self.store.start_helper()      # (the killable writer is started now, outside any stop's deadline)
        except (OSError, AttributeError):
            LOG.warning("space guard: the recovery state's writer could not be started now; the first write starts it")
        self._reconciled = True      # (only now: the DEGRADED flag of the survivors is already on the ledger)
        self._backfill_outcomes()
        self._persist()

    def _identity_check(self) -> str | None:
        """PX-R7 (ECO-D-145): ONLY ForgeCommand's job groups, ledger rows and job folders are looked at (never an unrelated process).  A problem (fail closed) for a job group that
        cannot be read, a live job group no unfinished job explains, a guard stop whose intent is not in the record, a job folder nothing explains, or (fallback mechanism) any job
        folder at all, since the fallback cannot prove which processes are the job's; and (C1) an unfinished job this boot shows ended without a recorded end
        (``unrecorded_ends``; held: never resumed).  Only identities this process recorded when it created a folder or group (``JobGroups.made``/``made_folders``) count as
        its own, never a timestamp.  A stale or absent record alone never reopens admission."""
        if self.groups is None:
            return None
        jobs_dir = Path(self.runner.config.jobs_dir)
        rows: dict[str, tuple[str, str]] | None = None
        runs: list[Any] = []
        ledger = getattr(self.runner, "ledger", None)
        if ledger is not None and hasattr(ledger, "query"):
            try:
                runs = list(ledger.query(LEDGER_RUNS_SQL))
                rows = {row["job_id"]: (row["state"], row["note"] or "") for row in runs}
            except Exception:  # noqa: BLE001 - a ledger that cannot be read is uncertainty
                return "the worker's ledger cannot be read to explain its job folders and job groups"
        with self._state_lock:
            recorded = set(self._kept) | set(self._releasing) | set(self._released_ids)
        unfinished = {job_id for job_id, (state, _note) in (rows or {}).items() if state not in FINAL_JOB_STATES}
        tracked = getattr(self.runner, "jobs", None)
        live = set(tracked) if isinstance(tracked, dict) else set()      # (the jobs this process itself runs now: their folders and groups are its own, not a leftover)
        try:
            live |= {job.job_id for job in self.runner.active_jobs()}
        except Exception:  # noqa: BLE001 - no list: only the ledger and the record explain
            pass
        own_groups = live | set(getattr(self.groups, "made", ()))      # (C2: identities THIS process recorded when it created them; never a timestamp)
        own_folders = live | set(getattr(self.groups, "made_folders", ()))
        unfinished |= live
        folders = job_folders_of(jobs_dir)
        exempt = recorded | own_groups | own_folders
        self._held = {job_id for job_id in unrecorded_ends(runs, boot=self.boot()) if job_id not in exempt}
        if self.groups.mechanism != "cgroup":
            if folders:
                return (f"no per-job process identity on this machine ({self.groups.reason}); {len(folders)} job folder(s) exist and their processes cannot be proved gone, "
                        "so admission stays closed")
            return self._held_problem()
        try:
            groups = self.groups.scan()
        except GroupUnreadable as exc:
            return f"a ForgeCommand job group cannot be examined ({exc})"
        self._held = {job_id for job_id in unrecorded_ends(runs, boot=self.boot(), groups=set(groups)) if job_id not in exempt}
        for job_id, members in sorted(groups.items()):
            if not members:
                if job_id not in unfinished and job_id not in own_groups:
                    JobGroups.remove(self.groups.parent / f"fc-job-{job_id}") if self.groups.parent is not None else None
                continue
            if job_id in recorded:
                folder = self.groups.folder(job_id)
                if folder is not None and not kill_process_tree([], cgroup=folder):
                    return f"the job group of job {job_id}, stopped by the space guard, still has live processes after SIGKILL"
                continue
            if job_id not in unfinished and job_id not in own_groups:
                return f"the job group of job {job_id} has {len(members)} live process(es) that no unfinished job and no record explain"
        problem = self._held_problem()
        if problem is not None:
            return problem
        for job_id in folders:
            row = (rows or {}).get(job_id)
            if job_id in recorded or job_id in own_folders:
                continue
            if rows is not None and row is None:
                return f"the job folder {job_id} is in no ledger row and not in the record (unexplained; kept)"
            if row is not None and RUNTIME_STOP_MARKER in row[1]:
                return f"the space guard stopped job {job_id} but the record does not name it ({UNSAVED_WORDS} or a stale record; its folder is kept)"
        return None

    def _held_problem(self) -> str | None:
        if not self._held:
            return None
        first = sorted(self._held)[0]
        return (f"job {first} ({len(self._held)} job(s)) ended without a recorded end (its supervisor is gone and the ledger still says it runs: a job "
                f"{UNSAVED_WORDS} by the space guard, or a crash); it is not resumed and its folder is kept")

    def held_ids(self) -> list[str]:
        """PX-R7 C1 (ECO-D-145): the unfinished jobs a restarted worker must NOT resume because this boot shows they ended without a recorded end (``unrecorded_ends``).  Computed by the
        reconciliation whether or not it succeeded; they stay held, and admission closed, until the audited ``space-guard-reset`` names their folders as kept."""
        try:
            self.ensure_reconciled()
        except Exception:  # noqa: BLE001 - the caller fails closed on its own
            pass
        with self._state_lock:
            return sorted(self._held)

    def released_ids(self) -> list[str]:
        """The jobs a restarted worker must NOT resume: every folder the guard released and every one in RELEASING (its ledger row is marked RELEASED)."""
        self.ensure_reconciled()
        with self._state_lock:
            return list(dict.fromkeys(self._released_ids + sorted(self._releasing)))

    def stopped_ids(self) -> list[str]:
        """The jobs the guard stopped (their folders kept): a restarted worker holds them as stopped, never runs their agent again."""
        self.ensure_reconciled()
        with self._state_lock:
            return sorted(self._kept)

    def _body(self) -> dict[str, Any]:
        with self._state_lock:
            return {"version": STATE_VERSION, "boot_id": self.boot(), "pressure_since": self._pressure_since,
                    "degraded": {job_id: {str(pid): start for pid, start in survivors.items()} for job_id, survivors in self._degraded.items()},
                    "kept": {job_id: {"stopped_at": entry["stopped_at"], "phase": entry.get("phase", "stopped"), "roots": {str(pid): start for pid, start in (entry.get("roots") or {}).items()},
                                      **({"proof": entry["proof"], "reported": bool(entry.get("reported"))} if entry.get("proof") else {}),
                                      **({"retained_at": int(entry["retained_at"]), "reason": str(entry.get("reason", "")),
                                          **({"retention_id": entry["retention_id"], "folder": entry.get("folder")} if "retention_id" in entry else {})}
                                         if entry.get("phase") == "retained" else {})}
                             for job_id, entry in self._kept.items() if not entry.get("unsaved")},
                    "releasing": {job_id: {"folder": list(entry["folder"]), "jobs": list(entry["jobs"]), **_release_extra(entry)} for job_id, entry in self._releasing.items()},
                    "released": list(self._released), "released_ids": list(self._released_ids)}

    def _persist(self) -> bool:
        """Record the state (``StateStore.write``: header then slot, each synced) when it changed.  True when the current state is durable.  A failure FAULTS the store: admission is
        closed for good (also after a restart) and the caller takes no stop or delete transition on it.  Never while the record could not be read (it is kept as found)."""
        if not self._reconciled or self._recovery_problem is not None:
            return False
        body = self._body()
        with self._state_lock:
            body = fit_outcomes(body, self._outcomes)      # (PX-R9 S2: the release outcomes, in the same write)
        text = json.dumps(body, sort_keys=True)
        if text == self._written:
            return True
        try:
            self.store.write(body)
        except OSError as exc:
            self._persist_problem = f"the recovery state could not be recorded ({str(exc)[-100:]}); no new job is taken until the audited space-guard-reset"
            LOG.error("space guard: %s", self._persist_problem)
            self._update_degraded()
            return False
        self._written = text
        self._rid_unsaved.clear()      # (PX-R9 S5: every retention_id is durable now and may be reported)
        return True

    def _store_blocked(self) -> bool:
        blocked = getattr(self.store, "blocked", None)
        return bool(blocked()) if callable(blocked) else False

    # ---- DEGRADED (P3 S4; P4 S1: persisted; R6: a write failure and an incomplete cleanup close admission too)
    def degraded(self) -> list[str]:
        with self._state_lock:
            return sorted(self._degraded)

    def _update_degraded(self) -> None:
        with self._state_lock:
            jobs = sorted(self._degraded)
            releasing = len(self._releasing)
        if self._recovery_problem is not None:
            self.ledger.set_degraded(f"DEGRADED: {self._recovery_problem}; no new job is taken")
        elif self._unsaved:
            self.ledger.set_degraded(self._unsaved_words())
        elif self._identity_problem is not None:
            self.ledger.set_degraded(f"DEGRADED: {self._identity_problem}")
        elif self._persist_problem is not None:
            self.ledger.set_degraded(f"DEGRADED: {self._persist_problem}")
        elif jobs:
            self.ledger.set_degraded(f"DEGRADED: the agent of job {jobs[0]} outlived SIGKILL ({len(jobs)} job(s)); no new job is taken")
        elif releasing:
            self.ledger.set_degraded(f"DEGRADED: the space guard is still deleting {releasing} released folder(s); no new job is taken until the cleanup is complete")
        else:
            self.ledger.set_degraded(None)

    def _check_degraded(self, *, persist: bool = True) -> None:
        """Send SIGKILL again to every survivor still the same process (pid and start ticks) and clear the jobs whose survivors are all gone; DEGRADED (no admission) holds while any is
        left.  A recycled pid (another start ticks) is never signalled and does not keep the worker DEGRADED: the process it stood for is gone."""
        with self._state_lock:
            entries = dict(self._degraded)
        changed = False
        for job_id, survivors in entries.items():
            left = surviving(survivors, kill=True)
            with self._state_lock:
                if left:
                    changed = changed or left != survivors
                    self._degraded[job_id] = left
                else:
                    changed = True
                    self._degraded.pop(job_id, None)
                    LOG.info("job %s: every process the space guard could not stop is now gone", job_id)
        self._update_degraded()
        if persist and changed:
            self._persist()

    # ---- releasing kept folders (P3 S1; P4 S2; R6 S4/S5/S8: every expired folder, durable RELEASING, quarantine, bounded cleanup helpers)
    def released(self) -> list[dict[str, Any]]:
        with self._state_lock:
            return list(self._released)

    def releasing(self) -> list[str]:
        with self._state_lock:
            return sorted(self._releasing)

    def _prune_kept(self) -> None:
        """Forget the kept folders the controller released meanwhile (the job says so, or the folder is gone)."""
        directory = Path(self.runner.config.jobs_dir)
        with self._state_lock:
            for job_id, entry in list(self._kept.items()):
                job = entry.get("job")
                if job is not None and (getattr(job, "released", False) or (hasattr(job, "finished") and job.finished.is_set() and getattr(job, "state", "") != "STOPPED_UNDELIVERED")):
                    self._kept.pop(job_id, None)
                elif entry.get("phase") != "stopping" and not os.path.lexists(directory / job_id):
                    self._kept.pop(job_id, None)

    def _pinned(self) -> Quarantine | None:
        """The pinned jobs folder and quarantine (opened once; opened again if the jobs folder path no longer names the pinned one, and then every RELEASING entry recorded against
        the old one is refused)."""
        if self._quarantine is not None and self._quarantine.still_the_jobs_folder():
            return self._quarantine
        if self._quarantine is not None:
            self._quarantine.close()
            self._quarantine = None
        try:
            self._quarantine = Quarantine(Path(self.runner.config.jobs_dir))
        except OSError as exc:
            self._cleanup_problem = f"the jobs folder or its quarantine cannot be opened safely ({type(exc).__name__}: {exc})"[:200]
            LOG.error("space guard: %s", self._cleanup_problem)
            return None
        self._cleanup_problem = None
        return self._quarantine

    def _release_due(self, now: float) -> list[str]:
        """S8: EVERY kept folder whose stop is at least ``release_seconds`` old and older than the pressure's own bound goes into RELEASING at once: one durable record of all their
        identities BEFORE anything moves (S4; strict: a record that fails moves nothing), then each is renamed into the quarantine and deleted by the cleanup helpers."""
        if self._recovery_problem is not None or self._store_blocked():
            return []      # (fail closed: nothing is deleted while the recovery state cannot be read, nor while a writer that did not answer may still write)
        since = self._pressure_since if self._pressure_since is not None else now
        with self._state_lock:
            due = sorted(job_id for job_id, entry in self._kept.items() if entry.get("phase") == "stopped" and not entry.get("unsaved") and now - max(entry["stopped_at"], since) >= self.release_seconds
                         and job_id not in self._refused)
        if not due:
            return []
        quarantine = self._pinned()
        if quarantine is None:
            return []
        intents: dict[str, dict[str, Any]] = {}
        saved: dict[str, dict[str, Any]] = {}
        gone: list[str] = []
        for job_id in due:
            identity, refusal = folder_identity(quarantine, job_id)
            if refusal is not None:
                LOG.error("job %s: the space guard did NOT release the kept folder: %s", job_id, refusal)
                with self._state_lock:
                    self._refused[job_id] = refusal
            elif identity is None:
                gone.append(job_id)
            else:
                intents[job_id] = {"folder": identity, "jobs": list(quarantine.jobs_id)}
        with self._state_lock:
            for job_id in list(intents) + gone:
                saved[job_id] = self._kept.pop(job_id)
            self._releasing.update(intents)
        for job_id in gone:
            self._finish_release(job_id, saved[job_id].get("job"))
        if intents and not self._persist():
            with self._state_lock:      # (strict: the intent is not durable, so nothing is moved or deleted; admission is closed by the failure)
                for job_id in intents:
                    self._releasing.pop(job_id, None)
                    self._kept[job_id] = saved[job_id]
            return []
        for job_id in intents:
            self._releasing[job_id]["job"] = saved[job_id].get("job")
        self._update_degraded()
        self._advance_releasing()
        return sorted(intents)

    def _advance_releasing(self) -> None:
        with self._advance_lock:      # (PX-R8: the tick and an audited release may both advance; one at a time)
            self._advance_releasing_locked()

    def _advance_releasing_locked(self) -> None:
        """Every RELEASING folder: moved into the quarantine (identity checked before and after the move), then deleted by a bounded helper; the tick waits for them at most
        ``cleanup_wait`` and goes on.  A folder found gone is RELEASED (crash after the delete); a swapped entry is refused, never deleted, and keeps admission closed."""
        if self._store_blocked():
            return      # (ECO-D-145: no move or delete until the writer that did not answer is confirmed gone)
        with self._state_lock:
            pending = {job_id: dict(entry) for job_id, entry in self._releasing.items() if job_id not in self._refused}
        if not pending:
            return
        quarantine = self._pinned()
        if quarantine is None:
            return
        for job_id, entry in pending.items():
            if entry["jobs"] != quarantine.jobs_id:
                self._refuse(job_id, "the jobs folder is not the one recorded for this release")
                continue
            name = entry.get("quarantine")      # (PX-R9 S2: an audited release of a RETAINED folder: its own quarantine name; never the original name again)
            if name is not None and entry.get("moved"):
                why = None      # (renamed before: only the quarantine path is deleted, whatever is at the original name now, even an inode number used again)
            else:
                why = move_to_quarantine(quarantine, job_id, entry["folder"], name)
                if why is None and name is not None:
                    self._fault("quarantined")
                    with self._state_lock:
                        if job_id in self._releasing:
                            self._releasing[job_id]["moved"] = True
                    if not self._persist():
                        LOG.error("job %s: the rename into the quarantine could not be recorded; nothing is deleted", job_id)
                        continue
            if why is not None:
                if why.startswith(SWAPPED):
                    self._refuse(job_id, why)
                else:
                    LOG.warning("job %s: %s; retried next tick", job_id, why)
                continue
            job = entry.get("job")
            if job is not None and hasattr(job, "release_for_space") and not entry.get("told"):
                try:
                    job.release_for_space(RELEASE_WHY.format(seconds=int(self.release_seconds)))      # (only tells the job's thread; its own path finds the folder gone)
                except Exception:  # noqa: BLE001 - the guard deletes the folder whatever the job does
                    LOG.warning("job %s: its thread could not be told about the release", job_id)
                with self._state_lock:
                    if job_id in self._releasing:
                        self._releasing[job_id]["told"] = True
            folder = list(entry["folder"])
            self._cleaner.submit(job_id, lambda name=name or job_id, folder=folder, audited=name is not None: self._delete(quarantine, name, folder, audited))
        self._cleaner.wait(self.cleanup_wait)
        for job_id, answer in self._cleaner.collect().items():
            if answer is None:
                with self._state_lock:
                    entry = self._releasing.get(job_id) or {}
                if entry.get("quarantine"):
                    self._fault("deleted")
                self._finish_release(job_id, None if entry.get("told") else entry.get("job"))
            elif answer.startswith(SWAPPED):
                self._refuse(job_id, answer)
            else:
                LOG.warning("job %s: %s; retried next tick", job_id, answer)
        self._update_degraded()

    def _delete(self, quarantine: Quarantine, name: str, folder: list[int], audited: bool) -> str | None:
        if audited:
            self._fault("delete")
        return delete_quarantined(quarantine, name, folder)

    def _fault(self, point: str) -> None:
        """PX-R9 S2: the test hook at one persistence boundary (``FAULT_POINTS``); nothing in production."""
        if self.fault_hook is not None:
            self.fault_hook(point)

    def _refuse(self, job_id: str, why: str) -> None:
        LOG.error("job %s: the space guard did NOT delete the released folder: %s", job_id, why)
        with self._state_lock:
            first = job_id not in self._refused
            self._refused[job_id] = why
            entry = dict(self._releasing.get(job_id) or {})
        if first and entry.get("retention_id"):      # (PX-R9 S2: an audited release that cannot be reconciled: audited once per process; admission stays closed, nothing more deleted)
            write_release_audit(self.state_path.parent, self._entry_audit(job_id, entry) | {"step": "failed", "detail": why[:300]}, strict=False)

    def _entry_audit(self, job_id: str, entry: dict[str, Any]) -> dict[str, Any]:
        """The audit fields of an audited release, from its RELEASING entry (the same at a restart)."""
        by = str(entry.get("by") or "")
        return {"action": RETAINED_COMMAND, "job_id": job_id, "by": by, "via": "controller" if by.startswith("admin:") else "cli", "command_id": entry.get("command_id"),
                "reason": str(entry.get("reason", ""))[:300], "retained_at": entry.get("retained_at"), "retention_id": entry.get("retention_id"), "folder": entry.get("folder")}

    def _finish_release(self, job_id: str, job: Any) -> None:
        """The folder is gone: the ``released`` entry replaces the RELEASING one (one write).  PX-R9 S2 (B3), an audited release: then its ``released`` audit line, then, for a
        controller command, its durable outcome (a second write; a restart between the two takes the outcome from the released entry: ``_backfill_outcomes``)."""
        with self._state_lock:
            entry = dict(self._releasing.get(job_id) or {})
        by = _release_by(entry)
        why = RELEASE_WHY.format(seconds=int(self.release_seconds)) if not by else RETAINED_RELEASE_WHY.format(by=by["by"])
        LOG.warning("job %s: %s", job_id, why)
        released_at = int(self.wall())
        with self._state_lock:
            self._releasing.pop(job_id, None)
            self._kept.pop(job_id, None)
            self._released.append({"job_id": job_id, "released_at": released_at, "why": why[:300], "by": by.get("by", BY_GUARD),
                                   **({"command_id": by["command_id"]} if "command_id" in by else {})})
            del self._released[:-RELEASED_KEPT]
            self._released_ids = [item for item in self._released_ids if item != job_id][-(RELEASED_IDS_KEPT - 1):] + [job_id]
        if job is not None and hasattr(job, "release_for_space"):
            try:
                job.release_for_space(why)
            except Exception:  # noqa: BLE001
                LOG.warning("job %s: its thread could not be told about the release", job_id)
        durable = self._persist()
        if not entry.get("retention_id"):
            return
        self._fault("released")
        write_release_audit(self.state_path.parent, self._entry_audit(job_id, entry) | {"step": "released", "detail": ""}, strict=False)
        if durable and by.get("by", "").startswith("admin:") and "command_id" in by:
            self._store_outcome({"command": RETAINED_COMMAND, "command_id": by["command_id"], "outcome": "released", "job_id": job_id, "released_at": released_at})
            self._persist()

    # ---- PX-R9 S2: the durable outcome of each release-retained-folder command
    def _store_outcome(self, item: dict[str, Any]) -> None:
        """Keep one outcome (the record's compact form: ``guard_state._outcome_ok``); the words of a release are derived again, so they are not stored."""
        stored = {"c": item["command"], "id": item["command_id"], "o": item["outcome"], "j": str(item.get("job_id", ""))[:128]}
        if item.get("released_at") is not None:
            stored["t"] = int(item["released_at"])
        detail = str(item.get("detail", ""))[:190]
        if detail and not (item["outcome"] == "released" and detail == released_words(stored["j"])):
            stored["d"] = detail
        with self._state_lock:
            self._outcomes = [old for old in self._outcomes if (old["c"], old["id"]) != (stored["c"], stored["id"])][-(RELEASE_OUTCOMES_KEPT - 1):] + [stored]

    def _backfill_outcomes(self) -> None:
        """B4 after a restart between the ``released`` write and the outcome's: the outcome is taken from the released entry (its ORIGINAL ``released_at``) and a missing
        ``released`` audit line is written from the command's intent line, marked ``recovered``.  Nothing is deleted."""
        with self._state_lock:
            known = {item["id"] for item in self._outcomes if item["c"] == RETAINED_COMMAND}
            missing = [dict(item) for item in self._released if str(item.get("by", "")).startswith("admin:") and isinstance(item.get("command_id"), int)
                       and item["command_id"] not in known]
        if not missing:
            return
        root = self.state_path.parent
        lines = read_release_audit(root)
        for item in missing:
            command_id = item["command_id"]
            self._store_outcome({"command": RETAINED_COMMAND, "command_id": command_id, "outcome": "released", "job_id": item["job_id"], "released_at": item["released_at"]})
            mine = [line for line in lines if line.get("command_id") == command_id and line.get("action") == RETAINED_COMMAND]
            if mine and not any(line.get("step") == "released" for line in mine):
                intent = next((line for line in reversed(mine) if line.get("step") == "intent"), mine[-1])
                write_release_audit(root, {key: intent.get(key) for key in ("action", "job_id", "by", "via", "command_id", "reason", "retained_at", "retention_id", "folder")}
                                    | {"step": "released", "detail": "", "recovered": True}, strict=False)

    def release_outcome(self, command_id: int) -> dict[str, Any] | None:
        """PX-R9 S2: what this worker already did for ``(release-retained-folder, command_id)``, without doing anything: the stored outcome (ORIGINAL detail and released_at),
        ``accepted`` while its RELEASING entry is not finished (``failed`` when it cannot be reconciled), or None when this worker has no durable trace of the command."""
        with self._state_lock:
            for item in reversed(self._outcomes):
                if item["c"] == RETAINED_COMMAND and item["id"] == command_id:
                    detail = item.get("d", released_words(item["j"]) if item["o"] == "released" else "")
                    return {"outcome": item["o"], "detail": detail, "job_id": item["j"], **({"released_at": item["t"]} if item.get("t") is not None else {})}
            for job_id, entry in self._releasing.items():
                if entry.get("command_id") == command_id and str(entry.get("by", "")).startswith("admin:"):
                    refused = self._refused.get(job_id)
                    if refused is not None:
                        return {"outcome": "failed", "detail": f"not deleted: {refused}"[:190], "job_id": job_id}
                    return {"outcome": "accepted", "detail": ACCEPTED_WORDS, "job_id": job_id}
            for item in reversed(self._released):
                if item.get("command_id") == command_id and str(item.get("by", "")).startswith("admin:"):
                    return {"outcome": "released", "detail": released_words(item["job_id"]), "job_id": item["job_id"], "released_at": item["released_at"]}
        return None

    def refuse_command(self, command_id: int, job_id: str, detail: str, *, by: str = "", retention_id: Any = None, reason: str = "") -> dict[str, Any]:
        """PX-R9 S2/S3/S5: a release command refused before anything is done (old protocol, expired, malformed): audited ``refused`` and stored as its outcome."""
        self.ensure_reconciled()
        write_release_audit(self.state_path.parent, {"action": RETAINED_COMMAND, "step": "refused", "job_id": str(job_id)[:128], "by": by, "via": "controller",
                                                     "command_id": command_id, "reason": reason[:300], "retained_at": None,
                                                     "retention_id": retention_id if valid_retention_id(retention_id) else None, "folder": None, "detail": detail}, strict=False)
        answer = {"outcome": "refused", "detail": detail[:190], "job_id": str(job_id)[:128]}
        if self._reconciled and self._recovery_problem is None:
            self._store_outcome({"command": RETAINED_COMMAND, "command_id": command_id} | answer)
            self._persist()
        return answer

    # ---- the report
    def signal_bound(self) -> dict[str, Any]:
        """ECO-D-143: whether this worker's allocation (cgroup/container limits) qualifies for the 10.5 s signal bound; read again at most once a minute."""
        if self._signal_bound is None or time.monotonic() - self._signal_bound_at >= SIGNAL_BOUND_REFRESH_SECONDS:
            try:
                self._signal_bound = dict(self.limits())
            except Exception:  # noqa: BLE001 - unknown limits: unqualified
                self._signal_bound = {"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}
            self._signal_bound_at = time.monotonic()
        bound = dict(self._signal_bound)
        if self._no_job_cgroup() is not None and bound.get("qualified"):
            # (PX-R8 S3, RULING 1: without a per-job cgroup the bound's endpoint, an empty job group, cannot be confirmed; S1: nor when the agent could leave its group)
            bound.update(qualified=False, reason=NO_CGROUP_NAMESPACE if getattr(self.groups, "bound_reason", None) == NO_CGROUP_NAMESPACE else NO_JOB_CGROUP)
        bound["remediation"] = reason_remediation(bound.get("reason"))      # (PX-R9 S7: the one text per fallback reason, null for every other reason)
        return bound

    def without_job_cgroup(self) -> bool:
        """PX-R9 S1: this worker has no per-job cgroup identity (its job groups fell back).  A guard built without job groups (a test, a pod) is not judged."""
        groups = self.groups
        return groups is not None and getattr(groups, "mechanism", "cgroup") != "cgroup"

    def _no_job_cgroup(self) -> str | None:
        """PX-R8 S3/S1: why this worker runs WITHOUT per-job cgroups (its unit is not delegated, or its agent cannot take a cgroup namespace), or None.  Any worker whose job groups fell back counts (the ``job-groups.unqualified`` marker is for the reset's legacy scan only); a guard built without job groups (a test, a pod) is not judged here."""
        groups = self.groups
        if groups is None or getattr(groups, "mechanism", "cgroup") == "cgroup":
            return None      # (PX-R9 B1-b: the mechanism decides, whether or not the marker file could be written)
        return str(getattr(groups, "reason", None) or "no writable cgroup")

    def report(self) -> dict[str, Any] | None:
        """The ``space_guard`` field of the health report: None when there is nothing to say (no pressure, not DEGRADED, nothing released, releasing or refused, the recovery state fine,
        and the allocation qualified for the signal bound)."""
        if not self.enabled:
            return guard_off_report()
        degraded = self.degraded()
        pressure = self.ledger.pressure()
        released = self.released()
        releasing = self.releasing()
        bound = self.signal_bound()
        with self._state_lock:
            refused = dict(self._refused)
        problem = self._recovery_problem or self._persist_problem or self._identity_problem
        retained = self.retained()
        if not degraded and pressure is None and not released and not releasing and not refused and problem is None and bound.get("qualified") is True and not retained \
                and not self.notices_pending() and not self.without_job_cgroup():
            return None
        state = "degraded" if degraded or problem is not None or releasing else ("pressure" if pressure is not None else "ok")
        if self._recovery_problem is not None:
            words = f"DEGRADED: {self._recovery_problem}. No kept folder is deleted and this worker takes no new job until the audited space-guard-reset."
        elif self._unsaved:
            words = self._unsaved_words()
        elif self._identity_problem is not None:
            words = f"DEGRADED: {self._identity_problem}."
        elif self._persist_problem is not None:
            words = f"DEGRADED: {self._persist_problem}."
        elif degraded:
            words = (f"DEGRADED: the space guard signaled a stop but {len(degraded)} job(s) still have processes that outlived SIGKILL (likely blocked disk I/O); "
                     "this worker takes no new job until they are gone.")
        elif releasing:
            words = f"DEGRADED: the space guard is deleting {len(releasing)} released folder(s); this worker takes no new job until that cleanup is complete."
        elif pressure is not None:
            words = "The jobs folder is under space pressure: this worker takes no new job until free space is back above the floor."
        else:
            words = "The space guard is clear."
        if refused:
            first = sorted(refused)[0]
            words += f" Not deleted for job {first}: {refused[first]}."
        if not bound.get("qualified"):
            words += f" The stop-signal bound of {GUARD_SIGNAL_BOUND_SECONDS:g} s is UNQUALIFIED on this allocation ({bound.get('reason')})."
            if getattr(self.groups, "marker_error", None):
                words += f" The fallback marker could not be written ({self.groups.marker_error})."      # (PX-R9 B1-b: named early, so a cut at the words' limit keeps it)
            optin_words = getattr(getattr(self.runner, "process_group_optin", None), "unreadable_words", lambda: None)()
            if optin_words and self.without_job_cgroup():
                words += " " + optin_words      # (PX-R9 B1-c: the person is told to grant again)
            if (no_group := self._no_job_cgroup()) is not None and bound.get("reason") == NO_CGROUP_NAMESPACE:
                words += f" This machine cannot keep an agent inside its job's cgroup, so a stop cannot be confirmed (No cgroup namespace: {no_group})."
            elif no_group is not None:
                # (the fix comes before the cause, so a cut at the words' limit shortens only the cause)
                cause, fix = (no_group[:-len(SETUP_AGAIN)].rstrip("; "), f"; {SETUP_AGAIN}") if no_group.endswith(SETUP_AGAIN) else (no_group, "")
                words += f" This machine's worker service has no cgroup of its own for jobs, so a stop cannot be confirmed{fix} (No per-job cgroup: {cause})."
        if retained:
            words += (f" {len(retained)} folder(s) RETAINED after the audited reset; each is deleted only by an audited per-folder release.")
        pending = self.notices_pending()
        if pending:
            first = sorted(pending)[0]
            words += f" The stop notice of job {first} ({len(pending)} job(s)) is still PENDING: {pending[first]}."
        with self._state_lock:
            job_refused = sorted(job_id for job_id in self._job_release_refused if job_id in self._kept)
        if job_refused:
            words += (f" The controller's job-level release of job {job_refused[0]} ({len(job_refused)} job(s)) was REFUSED: its folder is RETAINED; use the audited "
                      "per-folder release (CLI space-guard-release or release-retained-folder).")
        out = {"version": 1, "state": state, "words": words[:400], "degraded_jobs": degraded[:16], "released": released[-RELEASED_KEPT:], "signal_bound": bound,
               "retained_contract": RETAINED_CONTRACT}
        optin = getattr(self.runner, "process_group_optin", None)
        if self.without_job_cgroup():
            # (PX-R9 S1.3: always present on a worker without per-job cgroup identity; ``qualified`` is the literal false, an opt-in never qualifies it)
            out["process_group_optin"] = optin.report() if optin is not None else {"state": "none", "revision": None, "qualified": False}
        if retained:
            out["retained"] = retained[:RETAINED_REPORTED]
            out["retained_count"] = len(retained)
        return out

    # ---- RETAINED folders (PX-R8 S5; contract: results/px11-r8-retained-contract.md)
    def _group_state(self, job_id: str) -> str:
        """``none``, ``empty``, ``live`` or ``unreadable``: the job group of a RETAINED folder (a release is refused unless none or empty)."""
        folder = self.groups.folder(job_id) if self.groups is not None else None
        if folder is None:
            return "none"
        try:
            members = members_of(folder)
        except GroupUnreadable:
            return "unreadable"
        if members:
            return "live"
        return "empty" if folder.exists() else "none"

    def _release_refusal(self, job_id: str) -> str | None:
        if not self._reconciled or self._recovery_problem is not None:
            return "the space guard's recovery record is not reconciled or cannot be trusted; nothing was deleted (only the audited space-guard-reset clears that)"
        if self._persist_problem is not None or self._store_blocked():
            return "the space guard's recovery record cannot be written now; nothing was deleted"
        with self._state_lock:
            entry = self._kept.get(job_id)
            if entry is None or entry.get("phase") != "retained":
                return f"the folder {job_id} is not RETAINED; nothing was deleted"
            if job_id in self._degraded or job_id in self._held:
                return f"job {job_id} has processes not proved gone or is held; nothing was deleted"
        group = self._group_state(job_id)
        if group in ("live", "unreadable"):
            return f"the job group of {job_id} is {group}; nothing was deleted"
        return None

    def retained(self) -> list[dict[str, Any]]:
        """The report's ``retained`` list (oldest first)."""
        with self._state_lock:
            entries = sorted(((job_id, dict(entry)) for job_id, entry in self._kept.items() if entry.get("phase") == "retained" and job_id not in self._rid_unsaved
                              and valid_retention_id(entry.get("retention_id"))), key=lambda item: (item[1].get("retained_at", 0), item[0]))      # (PX-R9 S5: only a durable retention_id)
        out = []
        for job_id, entry in entries:
            group = self._group_state(job_id)
            out.append({"job_id": job_id, "retention_id": entry["retention_id"], "retained_at": int(entry.get("retained_at", 0)), "reason": str(entry.get("reason", ""))[:200],
                        "group": group, "releasable": self._release_refusal(job_id) is None})
        return out

    def job_release_refusal(self, job_id: str) -> str | None:
        """PX-R8 ruling (ECO-D-146): the controller's job-level ``release`` never deletes a RETAINED (or held) folder: only the audited per-folder release does.  The plain reason
        with the audited path, or None when the job-level release may go ahead.  The first refusal of each job is logged and written to the release audit (step ``refused``,
        via ``job-release``); the folder and the record are left exactly as they are."""
        try:
            self.ensure_reconciled()
        except Exception:  # noqa: BLE001 - the record as it is decides; a held job stays refused
            pass
        with self._state_lock:
            entry = self._kept.get(job_id)
            retained = entry is not None and entry.get("phase") == "retained"
            if not retained and job_id not in self._held:
                return None
            retained_at = int((entry or {}).get("retained_at", 0))
            retention_id = (entry or {}).get("retention_id")
            first = job_id not in self._job_release_refused
        why = (f"the controller's release of job {job_id} was refused: its folder is RETAINED after the audited reset and is deleted only by the audited per-folder release "
               f"(CLI 'forgecommand-worker space-guard-release --job {job_id}' with the worker stopped, or the controller's release-retained-folder from the Admin page); "
               "the folder stays")
        with self._state_lock:
            self._job_release_refused[job_id] = why
        if first:
            LOG.warning("job %s: %s", job_id, why)
            write_release_audit(self.state_path.parent, {"action": "release", "step": "refused", "job_id": job_id, "by": "controller", "via": "job-release", "retained_at": retained_at,
                                                         "retention_id": retention_id, "folder": None, "detail": why[:300]}, strict=False)
        return why

    def release_retained(self, job_id: str, *, by: str, via: str, retention_id: str | None = None, command_id: int | None = None, reason: str = "",
                         wait: float = 20.0) -> dict[str, Any]:
        """The audited per-folder release of ONE RETAINED folder (the controller path; the CLI path is ``space_guard_reset.release``).  PX-R9 S2 boundaries, in order: the
        ``intent`` audit line (synced; B1), the durable RELEASING entry with ``command_id``, ``retention_id``, ``folder`` and the ``quarantine`` name (B2), the rename into the
        quarantine, the delete of the QUARANTINE path only (its st_dev/st_ino checked), the ``released`` entry (B3), the ``released`` audit line, the durable outcome (B4).  A
        repeated ``command_id`` returns what this worker already did (``release_outcome``) and starts nothing.  PX-R9 S5: refused, nothing deleted, when the folder is not a
        directory, is a link, has another st_dev/st_ino than recorded, or the entry's ``retention_id`` is not the request's.  It changes nothing else: no DEGRADED reason,
        survivor, held job or recovery problem is cleared, so it never reopens admission.  ``outcome``: released, accepted, refused (nothing changed) or failed."""
        self.ensure_reconciled()
        if command_id is not None:
            if not self._reconciled or self._recovery_problem is not None:      # (S2: what this worker did for it cannot be read: nothing more is deleted)
                return {"outcome": "failed", "detail": "the space guard's recovery record cannot be read, so this release cannot be reconciled; nothing more is deleted", "job_id": job_id}
            known = self.release_outcome(command_id)
            if known is not None:
                return known
        audit = {"action": RETAINED_COMMAND, "job_id": job_id, "by": by, "via": via, "command_id": command_id, "reason": reason[:300], "retention_id": retention_id}
        with self._state_lock:
            entry = dict(self._kept.get(job_id) or {})
        audit["retained_at"] = int(entry.get("retained_at", 0)) if entry else None
        refusal = self._release_refusal(job_id) if valid_job_id(job_id) else "not a plain job id; nothing was deleted"
        quarantine = self._pinned() if refusal is None else None
        identity: list[int] | None = None
        if refusal is None and quarantine is None:
            refusal = "the jobs folder or its quarantine cannot be opened safely; nothing was deleted"
        if refusal is None:
            identity, problem = folder_identity(quarantine, job_id)
            recorded = entry.get("retention_id")
            if (problem is not None and problem in ("the job path is a symlink", "the job path is not a folder")) or not valid_retention_id(recorded) \
                    or (retention_id is not None and retention_id != recorded) or (identity is not None and identity != entry.get("folder")):
                refusal = NOT_THE_FOLDER      # (S5: checked before ANY deletion; the exact words)
            elif problem is not None:
                refusal = problem
        root = self.state_path.parent
        if refusal is not None:
            write_release_audit(root, audit | {"step": "refused", "folder": None, "detail": refusal}, strict=False)
            answer = {"outcome": "refused", "detail": refusal[:190], "job_id": job_id}
            if command_id is not None and self._reconciled and self._recovery_problem is None:
                self._store_outcome({"command": RETAINED_COMMAND, "command_id": command_id} | answer)
                self._persist()
            return answer
        rid = str(entry["retention_id"])
        audit["retention_id"] = rid
        try:
            write_release_audit(root, audit | {"step": "intent", "folder": identity, "detail": ""})
        except OSError as exc:
            return {"outcome": "refused", "detail": f"the audit line could not be written ({type(exc).__name__}); nothing was deleted", "job_id": job_id}
        if command_id is not None:
            supersede_earlier_intents(root, command_id)      # (S2 B1, ruling B2-a: an appended line pairs with each earlier intent; no line is rewritten)
        self._fault("intent")
        with self._state_lock:
            saved = self._kept.pop(job_id)
            self._releasing[job_id] = {"folder": list(identity or [0, 0]), "jobs": list(quarantine.jobs_id), "by": by, "retention_id": rid,
                                       "quarantine": QUARANTINE_PREFIX + rid, "retained_at": int(entry.get("retained_at", 0)), "reason": reason[:300],
                                       **({"command_id": command_id} if command_id is not None else {})}
        if identity is None:      # (the folder is already gone: the release is recorded, nothing to move)
            self._finish_release(job_id, None)
        elif not self._persist():
            with self._state_lock:
                self._releasing.pop(job_id, None)
                self._kept[job_id] = saved
            write_release_audit(root, audit | {"step": "failed", "folder": identity, "detail": "the intent could not be recorded"}, strict=False)
            return {"outcome": "failed", "detail": "the release's intent could not be recorded; nothing was moved or deleted and admission is closed", "job_id": job_id}
        else:
            self._fault("releasing")
        self._update_degraded()
        deadline = time.monotonic() + max(0.0, wait)
        while True:
            self._advance_releasing()
            with self._state_lock:
                pending = job_id in self._releasing
                refused = self._refused.get(job_id)
                done = next((item for item in reversed(self._released) if item.get("job_id") == job_id), None)
            if not pending or refused is not None or time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        if refused is not None:
            return {"outcome": "failed", "detail": f"not deleted: {refused}"[:190], "job_id": job_id}
        if pending:
            return {"outcome": "accepted", "detail": ACCEPTED_WORDS, "job_id": job_id}
        return {"outcome": "released", "detail": released_words(job_id), "job_id": job_id, "released_at": int((done or {}).get("released_at", int(self.wall())))}

    def _assess(self, jobs: list[Any], measured: dict[str, tuple[int | None, bool]]) -> list[tuple[int, int, Any, int, int | None, bool]]:
        """Each job's (rank, projected, job, reserved, used, complete): this tick's measurement, else its last one, else (with none) its whole reservation, never zero."""
        assessed: list[tuple[int, int, Any, int, int | None, bool]] = []
        for job in jobs:
            if job.job_id in measured:
                used, complete = measured[job.job_id]
            else:
                last = self.ledger.usage(job.job_id)
                used, complete = last if last is not None else (None, False)
            reserved = self.ledger.held(job.job_id) or 0
            rank, projected = assess(reserved=reserved, used=used, complete=complete)
            assessed.append((rank, projected, job, reserved, used, complete))
        return assessed

    def _record(self, measured: dict[str, tuple[int | None, bool]]) -> None:
        for job_id, (used, complete) in measured.items():
            self._measured_at[job_id] = self._tick
            self.ledger.note_usage(job_id, used, complete)

    def _unsaved_words(self) -> str:
        with self._state_lock:
            jobs = list(self._unsaved)
        return (f"DEGRADED: job {jobs[0]} was {UNSAVED_WORDS} ({len(jobs)} job(s)): its agent was signaled, its folder is kept and nothing is moved or deleted; this worker takes "
                "no new job until the audited space-guard-reset.")

    def _stop(self, job: Any, proof: str) -> bool:
        """ECO-D-145, stopping always wins: the stop's INTENT (the kept folder, its stop time, the agent's roots with their start ticks, the notice's proof) is recorded first, by the
        killable writer within ``WRITE_DEADLINE_SECONDS`` (inside the 10.5 s bound); WHATEVER that gives, the job is signalled.  An intent not recorded: admission is closed, the folder
        is never moved or deleted, and the health report says the job was ``stopped without a saved record``.  True when every process is confirmed gone."""
        roots = {}
        try:
            roots = {pid: start for pid in (job.agent_roots() if hasattr(job, "agent_roots") else []) if (start := _start_ticks(pid)) is not None}
        except Exception:  # noqa: BLE001 - no roots: a crash before the outcome then leaves only the kept folder
            LOG.warning("job %s: the agent's processes could not be read for the stop's intent", job.job_id)
        entry = {"job": job, "stopped_at": self.clock(), "phase": "stopping", "roots": roots, "proof": proof[:PROOF_KEPT], "reported": False}
        with self._state_lock:
            self._kept[job.job_id] = entry
        if not self._persist():
            with self._state_lock:
                entry["unsaved"] = True
                if job.job_id not in self._unsaved:
                    self._unsaved.append(job.job_id)
            LOG.error("job %s: the stop's intent could not be recorded; the space guard signals it anyway (%s; admission is closed, its folder is kept)", job.job_id, UNSAVED_WORDS)
            self._update_degraded()
        confirmed = job.stop_for_space(proof[:380])
        with self._state_lock:
            entry["phase"] = "stopped"
            if not confirmed:
                self._degraded[job.job_id] = dict(getattr(job, "space_stop_survivors", None) or {})      # (sent SIGKILL again at the start of every tick; persisted for a restart)
        if self.groups is not None and self.groups.mechanism != "cgroup" and self._identity_problem is None:
            self._identity_problem = (f"job {job.job_id} was stopped without a per-job process group ({self.groups.reason}); its descendants cannot be proved gone, so no new job is "
                                      "taken until the audited space-guard-reset")
        if not confirmed:
            LOG.error("job %s: the space guard signaled the stop but %d process(es) of the agent outlived SIGKILL: the worker is DEGRADED", job.job_id, len(self._degraded[job.job_id]))
        self._update_degraded()
        self._persist()
        return confirmed

    def note_reported(self, job_id: str) -> None:
        """The controller answered the stop notice of a guard-stopped job: recorded, so a restart does not send it again (a resend is a no-op on the controller anyway)."""
        with self._state_lock:
            entry = self._kept.get(job_id)
            if entry is None or entry.get("reported"):
                return
            entry["reported"] = True
            self._notice_pending.pop(job_id, None)
        self._persist()

    def note_notice_pending(self, job_id: str, why: str) -> None:
        """PX-R8 S8: the controller did NOT take the stop notice of a guard-stopped job (a 409: a different notice for the same job, or the job is over): the notice stays pending (not
        ``reported``, so a restart sends it again) and the health report says so until it is answered."""
        with self._state_lock:
            if job_id not in self._kept:
                return
            first = self._notice_pending.get(job_id) != why
            self._notice_pending[job_id] = why
        if first:
            LOG.error("job %s: the stop notice stays pending: %s", job_id, why)

    def notices_pending(self) -> dict[str, str]:
        """job id -> why its guard stop notice is still pending (only jobs whose kept entry is not yet ``reported``)."""
        with self._state_lock:
            return {job_id: why for job_id, why in self._notice_pending.items() if job_id in self._kept and not self._kept[job_id].get("reported")}

    def unreported_proof(self, job_id: str) -> str | None:
        """The proof of a guard stop the controller has not answered (after a restart the job sends that notice again, idempotently)."""
        self.ensure_reconciled()
        with self._state_lock:
            entry = self._kept.get(job_id)
            return None if entry is None or entry.get("reported") or not entry.get("proof") else str(entry["proof"])

    def tick(self) -> list[str]:
        """One look: decide whether pressure is already visible, measure (EVERY running job when it is; else the scan budget, widened to every job the moment pressure shows), reconcile,
        decide the pressure, stop what must stop, release EVERY kept folder held past its deadline, and advance the cleanup of the folders already releasing.  The ids it stopped."""
        self._tick += 1
        self.ensure_reconciled()      # (a failed reconciliation is retried here; it fails closed meanwhile)
        self._check_degraded()
        if self._reconciled and self._recovery_problem is None:
            self._advance_releasing()      # (S4/S8: an interrupted or long cleanup goes on whatever the pressure)
        now = self.clock()
        jobs = self.jobs()
        live = {job.job_id for job in jobs}
        self._measured_at = {key: value for key, value in self._measured_at.items() if key in live}
        directory = self.runner.config.jobs_dir

        def visible() -> bool:
            free_now, floor_now = self.ledger.free_and_floor(directory)
            return free_now - sum(item[1] for item in self._assess(jobs, {})) < floor_now
        if jobs and visible():
            self.full_scans += 1
            measured = self._measure_all(jobs)      # (S3: pressure seen before measuring: every running job is measured in this tick)
        else:
            chosen = self.choose(jobs)
            ids = {job.job_id for job in chosen}
            measured = self._measure_all(chosen, rest=[job for job in jobs if job.job_id not in ids], watch=visible)
            if len(measured) == len(jobs) and len(jobs) > len(chosen):
                self.full_scans += 1
        self._record(measured)
        assessed = self._assess(jobs, measured)
        free, floor = self.ledger.free_and_floor(directory)
        projected = sum(item[1] for item in assessed)
        if free - projected < floor and len(measured) < len(jobs):
            self.full_scans += 1      # (S3: pressure revealed by this tick's own measurements: the jobs not yet measured are measured now, before any stop)
            more = self._measure_all([job for job in jobs if job.job_id not in measured])
            self._record(more)
            measured.update(more)
            assessed = self._assess(jobs, measured)
            free, floor = self.ledger.free_and_floor(directory)
            projected = sum(item[1] for item in assessed)
        self._last = {item[2].job_id: (item[4], item[5]) for item in assessed}
        self._prune_kept()
        if free - projected >= floor:
            if self.ledger.pressure() is not None:
                LOG.info("space guard: the pressure has cleared (free %d, floor %d, projected %d); admissions resume", free, floor, projected)
            self.ledger.set_pressure(None)
            self._pressure_since = None
            self._persist()
            return []
        if self._pressure_since is None:
            self._pressure_since = now
        self.ledger.set_pressure(f"free {free}, floor {floor}, projected growth {projected}")
        stopped: list[str] = []
        for rank, growth, job, reserved, used, complete in sorted((item for item in assessed if item[0] > 0), key=lambda item: item[0], reverse=True):
            measured_complete = complete and used is not None
            workspace = f"{used} bytes" if measured_complete else f"incomplete, at least {used or 0} bytes"
            ranked = f"overage {rank}" if measured_complete else f"high risk, ranked as overage {rank}"
            proof = (f"{RUNTIME_STOP_MARKER}; free {free} bytes, floor {floor}, projected growth {projected}; workspace {workspace} vs reserved {reserved} ({ranked}); "
                     "partial work is kept on this machine")
            LOG.warning("job %s: %s", job.job_id, proof)
            self._stop(job, proof)      # (ECO-D-145: signalled whatever the record gave)
            stopped.append(job.job_id)
            projected -= growth
            free, floor = self.ledger.free_and_floor(directory)      # (the recheck)
            if free - projected >= floor:
                break
        self._release_due(self.clock())
        self._persist()
        return stopped

    def run(self, stopping: threading.Event) -> None:
        while not stopping.wait(GUARD_INTERVAL_SECONDS):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the guard keeps watching
                LOG.exception("space guard tick failed")


# ---- stopping a job's whole process tree
def _process_table() -> dict[int, tuple[int, int, str, str]]:
    """pid -> (ppid, process group, state, start ticks) of every process (the host's view: a sandbox's pid namespace is visible with host pids and its ppid chain)."""
    table: dict[int, tuple[int, int, str, str]] = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return table
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", encoding="ascii", errors="replace") as handle:
                fields = handle.read().rsplit(")", 1)[1].split()
            table[int(name)] = (int(fields[1]), int(fields[2]), fields[0], fields[19])
        except (OSError, IndexError, ValueError):
            continue
    return table


def _start_ticks(pid: int) -> str | None:
    """The start ticks of ``pid`` now (None when there is no such process): with the boot id, a process's identity; a recycled pid has other start ticks."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as handle:
            return handle.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _signal(pid: int, start: str, number: int) -> None:
    """Signal ``pid`` only while it is still the same process (its start ticks match): never a recycled pid."""
    if _start_ticks(pid) != start:
        return      # (gone, or the pid was reused: not ours)
    try:
        os.kill(pid, number)
    except OSError:
        pass


RELEASE_AUDIT_NAME = "space-guard-release.log"


_AUDIT_LOCK = threading.Lock()      # (PX-R9 S2: appends to the audit file never interleave within this process)


def write_release_audit(root: Path, record: dict[str, Any], *, strict: bool = True) -> None:
    """One audit line of a per-folder release (contract section 4), appended and synced; ``strict``: an error is raised (before the intent nothing is deleted without it).
    PX-R9 S5: every line carries ``retention_id`` (null where none applies)."""
    line = {"at": int(time.time()), "uid": os.geteuid(), "boot_id": boot_id(), "reason": "", "detail": "", "command_id": None, "retention_id": None} | record
    try:
        with _AUDIT_LOCK, open(Path(root) / RELEASE_AUDIT_NAME, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(line, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        if strict:
            raise
        LOG.error("space guard: the release audit line could not be written: %s", line)


def read_release_audit(root: Path) -> list[dict[str, Any]]:
    """The audit lines that parse (a torn last line is skipped)."""
    try:
        text = (Path(root) / RELEASE_AUDIT_NAME).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out = []
    for raw in text.splitlines():
        try:
            line = json.loads(raw)
        except ValueError:
            continue
        if isinstance(line, dict):
            out.append(line)
    return out


def supersede_earlier_intents(root: Path, command_id: int) -> None:
    """PX-R9 S2 (B1, ruling B2-a): a repeated command ran the release again from the start.  The audit file stays APPEND-ONLY: for every EARLIER ``intent`` line of that command
    that no ``superseded`` line names yet, one line ``{"step": "superseded", "command_id", "supersedes": <that intent's 1-based line number in the file>}`` is appended (the latest
    intent stays current); readers pair the two.  No earlier line is ever rewritten.  A failed append is logged and leaves the earlier intent unpaired."""
    try:
        lines = (Path(root) / RELEASE_AUDIT_NAME).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    intents, done = [], set()
    for number, raw in enumerate(lines, start=1):
        try:
            line = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(line, dict) or line.get("command_id") != command_id:
            continue
        if line.get("step") == "intent" and line.get("action") == RETAINED_COMMAND:
            intents.append((number, line))
        elif line.get("step") == "superseded":
            done.add(line.get("supersedes"))
    for number, line in intents[:-1]:
        if number in done:
            continue
        record = {key: line.get(key) for key in ("uid", "action", "by", "via", "reason", "folder", "retention_id") if key in line}
        record |= {"step": "superseded", "command_id": command_id, "supersedes": number, "detail": "a repeated command ran the release again from the start"}
        write_release_audit(root, record, strict=False)


def _release_extra(entry: dict[str, Any]) -> dict[str, Any]:
    """PX-R9 S2: what a RELEASING entry of an audited release keeps across a restart besides its identities: ``by``, ``command_id``, ``retention_id``, the ``quarantine`` name,
    ``retained_at`` and the request's ``reason`` (the restart writes the audit line and the outcome from them)."""
    out = _release_by(entry)
    if valid_retention_id(entry.get("retention_id")):
        out["retention_id"] = entry["retention_id"]
    if valid_job_id(entry.get("quarantine")):
        out["quarantine"] = entry["quarantine"]
    if isinstance(entry.get("retained_at"), int) and not isinstance(entry.get("retained_at"), bool):
        out["retained_at"] = entry["retained_at"]
    if isinstance(entry.get("reason"), str) and entry["reason"]:
        out["reason"] = entry["reason"][:300]
    if entry.get("moved") is True:
        out["moved"] = True      # (durable once the rename into the quarantine is done: from then on the original name is never looked at again)
    return out


def released_words(job_id: str) -> str:
    return f"the RETAINED folder {job_id} was deleted; admission is unchanged"


def _release_by(entry: dict[str, Any]) -> dict[str, Any]:
    """The audited release's ``by`` (and ``command_id``) a RELEASING entry carries; {} for a pressure release."""
    out: dict[str, Any] = {}
    if isinstance(entry.get("by"), str) and entry["by"]:
        out["by"] = entry["by"]
        if isinstance(entry.get("command_id"), int) and not isinstance(entry.get("command_id"), bool):
            out["command_id"] = entry["command_id"]
    return out


def _field(row: Any, name: str) -> Any:
    try:
        return row[name]
    except (KeyError, IndexError, TypeError):
        return None


def supervisor_matches(row: Any, boot: str | None) -> bool:
    """The run row's supervisor is alive as the SAME process: pid, boot id and start ticks all match (a recycled pid or another boot never does)."""
    pid, run_boot, start = _field(row, "pid"), _field(row, "boot_id"), _field(row, "process_start_ticks")
    return isinstance(pid, int) and pid > 0 and boot is not None and run_boot == boot and bool(start) and bool(surviving({pid: str(start)}))


def _worker_recorded_end(row: Any) -> bool:
    """The job's own thread recorded how it ended (``WORKER_RECORDED_ENDS``), and not as a space-guard stop (whose end is recorded only by the guard's record)."""
    return _field(row, "state") in WORKER_RECORDED_ENDS and RUNTIME_STOP_MARKER not in str(_field(row, "note") or "")


def unrecorded_ends(rows: Iterable[Any], *, boot: str | None, groups: Iterable[str] = ()) -> list[str]:
    """PX-R7 C1 (ECO-D-145), PX-R8 S2: the unfinished jobs (``LEDGER_RUNS_SQL`` rows) whose end nothing recorded: the run row is still active (on THIS boot or an EARLIER one), or the
    job's group exists (cgroup folders do not outlive a boot), and the run row's supervisor is NOT alive as the same process (never on another boot).  A guard stop whose intent was not saved, followed by a crash
    before the job's thread wrote its end, looks exactly like this; so does an agent that died while the worker was down (over-closing is accepted).  These signals do not depend on the
    guard's record.  A live group of an unfinished job is explained (and resumed) only while its supervisor matches by pid, boot and start ticks.  An end the job's own thread
    recorded after stopping the agent itself (``_worker_recorded_end``: FENCED after a lost session, RECOVERABLE, a non-guard STOPPED_UNDELIVERED) is not held."""
    present = set(groups)
    held: list[str] = []
    for row in rows:
        job_id = _field(row, "job_id")
        if not isinstance(job_id, str) or _field(row, "state") in FINAL_JOB_STATES or _worker_recorded_end(row):
            continue
        # PX-R8 S2: an active run row is an unfinished run with no durable end WHATEVER boot it started on.  A run of an EARLIER boot (or an unknown boot) is held like this
        # boot's: an unsaved guard stop followed at once by a power loss leaves exactly that, and over-closing after power loss is accepted.
        ran = _field(row, "run_state") in ACTIVE_RUN_STATES
        if (ran or job_id in present) and not supervisor_matches(row, boot):
            held.append(job_id)
    return sorted(set(held))


def surviving(known: dict[int, str], *, kill: bool = False) -> dict[int, str]:
    """The processes of ``known`` (pid -> start ticks) still alive as the same process (a zombie writes nothing and counts as gone); with ``kill`` each is sent SIGKILL again first."""
    if kill:
        for pid, start in known.items():
            if pid > 0:
                _signal(pid, start, signal.SIGKILL)
    table = _process_table()
    return {pid: start for pid, start in known.items() if pid in table and table[pid][3] == start and table[pid][2] not in ("Z", "X")}


def kill_process_tree(roots: Iterable[int], *, grace: float = GUARD_KILL_GRACE_SECONDS, survivors: dict[int, str] | None = None, cgroup: Path | None = None) -> bool:
    """Stop every process of a job's agent and CONFIRM they are gone: True only when no process of the tree, and no process of the roots' process groups, is left alive (a zombie writes
    nothing and counts as gone).  The tree is FROZEN first: the known processes are sent SIGSTOP and their children are looked for again until no new one appears, so nothing can fork away
    while the tree is read (a process that left the group with ``setsid`` is still found by its parent); then all are sent SIGKILL at once, with the roots' process groups.  A sandboxed agent
    runs in a pid namespace whose init is in this tree, so the kernel ends the rest of the namespace with it.  Waits at most ``grace`` seconds.  False when some process outlived SIGKILL
    for the whole grace (for example one blocked in uninterruptible disk I/O); ``survivors`` (when given) is then filled with them (pid -> start ticks), so the caller can watch them."""
    deadline = time.monotonic() + grace
    table = _process_table()
    known: dict[int, str] = {pid: table[pid][3] for pid in roots if pid in table and table[pid][2] not in ("Z", "X") and pid != os.getpid()}
    groups = {table[pid][1] for pid in known} - {os.getpgrp()}      # (never the worker's own process group: the supervisor is started in a session of its own)
    while known and time.monotonic() < deadline:
        for pid, start in list(known.items()):
            _signal(pid, start, signal.SIGSTOP)
        table = _process_table()
        new = {pid: entry[3] for pid, entry in table.items() if entry[0] in known and pid not in known and entry[2] not in ("Z", "X")}
        if not new:
            break
        known.update(new)
    while True:
        if cgroup is not None:
            JobGroups.kill(cgroup)      # (PX-R7: every member of the job's cgroup at once, a descendant that left its process group or session included)
        for pid, start in known.items():
            _signal(pid, start, signal.SIGKILL)
        for group in groups:
            try:
                os.killpg(group, signal.SIGKILL)
            except OSError:
                pass
        table = _process_table()
        alive = [pid for pid, start in known.items() if pid in table and table[pid][3] == start and table[pid][2] not in ("Z", "X")]
        alive += [pid for pid, entry in table.items() if entry[1] in groups and entry[2] not in ("Z", "X") and pid not in known]
        if cgroup is not None:
            try:
                alive += [pid for pid in members_of(cgroup) if pid in table and pid not in alive]
            except GroupUnreadable:
                alive += [-1] if -1 not in alive else []      # (a group that cannot be read is never proof of an empty job)
        if not alive:
            if cgroup is not None:
                JobGroups.remove(cgroup)
            return True
        for pid in alive:
            if pid in table:
                known.setdefault(pid, table[pid][3])
        if time.monotonic() >= deadline:
            if survivors is not None:
                survivors.update({pid: table[pid][3] for pid in alive if pid in table})
            return False
        time.sleep(_POLL_SECONDS)
