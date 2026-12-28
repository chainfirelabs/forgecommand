"""The worker's service loop (Stage 18a, D-037, D-043): ask the controller for work, run it, keep the lease alive, send the activity, report health, renew the certificate.

Everything here is outbound: the worker connects to the controller and never listens.  Time is the controller's: a heartbeat gets the lease set to the controller's clock plus 120
seconds, and this worker **fences itself** - it stops its agent, keeping the working copy - when it has had no successful heartbeat for as long as the lease lasts, measured on a
monotonic clock.  The controller opens at most two connections per machine, so one long wait for work and one other request are all that run at a time; bulk transfers pause the wait.
"""
from __future__ import annotations

import json
import logging
import os
import random
import re
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from ..activity import read_events
from ..database import utc_now
from ..runtime_questions import RuntimeQuestions
from ..errors import ConductorError, ConfigurationError
from ..machine_ca import FRONT_LIFETIME_DAYS, MachineAuthorityError, canonical_pem, fingerprint_of, run_openssl
from ..worker_protocol import HEARTBEAT_SECONDS, job_id_ok, NEXT_PATH, REPORT_PATH, REPORT_INTERVAL_SECONDS, RENEW_PATH
from .client import ControllerClient, ControllerUnreachable
from .config import ENROLL_HINT, WorkerConfig
from .executor import REBASE_FILE, JobExecution, JobFailed, boottime
from .front_identity import FrontIdentity, parse_front_reply
from .grants import GrantFacts, parse_grants
from .identity import WorkerIdentity
from .ledger import WorkerLedger
from . import reflink
from .project_cache import CacheIdentity, ProjectCache
from .selftest import build_report, run_self_test
from .services import ServiceRunner
from .job_group import JobGroups
from .optin import ProcessGroupOptIn, own_key_fingerprint
from .guard_state import valid_retention_id
from .placement import MEMORY, TMPFS_MAGIC, filesystem_type, memory_root
from .folders_report import folders_report
from . import swap_facts
from .snapshots import SNAPSHOT_DIRECTORY, SnapshotRoot, attach_held, attach_removed, attach_tombstones, remove_copy as remove_folder_copy, retry_held as retry_held_snapshots, sweep_at_start as sweep_snapshots_at_start, take_acks, take_report_acks
from .space_guard import OLD_PROTOCOL, REQUEST_EXPIRED, SpaceGuard, guard_off_report
from .space_ledger import SpaceLedger
from .tls_front import TlsFront
from .user_unit import PLANNED_STOP_SECONDS

LOG = logging.getLogger("forgecommand.worker")
CACHE_PASS_SECONDS = 6 * 3600     # FC-PX-11: the project cache's own cap pass (and, when idle, its weekly check) runs every six hours, besides after every cache update
POLL_WAIT_SECONDS = 25     # how long one request for work may wait at the controller (the controller caps it at 30)
SELF_TEST_SECONDS = 900
RENEW_BEFORE_SECONDS = 7 * 86_400
CLEANUP_SECONDS = 3600
COMMAND_FOLLOW_UP_SECONDS = 5     # after a command's result, a second report this much later (the controller verifies the endpoint from a report that comes after the result)
FINAL_STATES = ("DONE", "STOPPED", "RELEASED", "FAILED")
RECORDED_END_STATES = (*FINAL_STATES, "RECOVERABLE", "STOPPED_UNDELIVERED", "FENCED")      # (PX-R8 S3: a job in one of these has its end recorded: no reset after a planned stop)
RECONNECT_CAP_SECONDS = 30
REMOVE_COPY_COMMAND = "remove-folder-copy"      # RC-F2b
FORGET_COMMAND = "forget_projects"      # PX-11 W3 (D9 r1)
W3_CACHE_VERSION = 2      # PX-11 W3 (C9): the cache version that advertises forget_projects
FORGET_LOCK_SECONDS = 5.0      # how long one project's lock is waited for when forgetting (a busy one is tombstoned: no longer advertised or used, deleted later; the answer is not terminal)
HANDLED_KEPT = 256     # PX-R9 S6: the in-memory set of handled (command, command_id) keys keeps the latest this many


FRONT_SILENCE_SECONDS = 300.0     # FC-CERTWD: with no report answered 200 for this long, the controller (the front's only client) is taken as gone and the front closes
FRONT_WATCHDOG_SECONDS = 15.0     # FC-CERTWD r1: how often the front watchdog thread looks at the silence (it does nothing else)
FRONT_IDENTITY_REFUSALS = frozenset({"certificate_required", "certificate_unknown", "certificate_expired", "certificate_not_yet_valid", "certificate_replaced", "machine_revoked", "machine_refused"})
# ^ the codes the controller gives a machine whose identity it does not accept (the values of worker_routes.REFUSALS; that module is the controller's, so the worker keeps this copy and a test holds the two equal).
#   Only these close the front at once; any other 401/403 (a proxy, the generic "refused", an unknown code) counts as silence.
FRONT_REGRANT_RETRY_SECONDS = 300.0     # P5-02: a request made because the controller does not list the kept certificate is not repeated sooner than this when it brought no acceptance
FRONT_UPSTREAM_ADDRESS = "127.0.0.1"     # the model server stays on this machine's own loopback; the front is the only way in from the network
_CHALLENGE = re.compile(r"[0-9a-f]{64}")


def _refusal_of(answer: Any) -> tuple[str, str]:
    """The error code and message of a refusal; ("", "") when the body is missing or is not the controller's JSON (a proxy's page), never an exception."""
    try:
        return answer.error()
    except (ConductorError, ValueError, AttributeError):
        return "", ""


def _reconnect_delay(attempt: int) -> float:
    """The wait before asking for work again after the controller could not be reached: doubling to a cap, then drawn from the upper half so machines that lost it together (a controller restart) do not all return in the same second."""
    return min(2 ** attempt, RECONNECT_CAP_SECONDS) * random.uniform(0.5, 1.0)


def read_swap_encrypted() -> str:
    """RC-F2h: ``yes``, ``no`` or ``unknown`` for this machine's swap.  A read that fails says ``unknown`` and the report goes without stopping."""
    try:
        value = swap_facts.swap_encrypted()
    except Exception:  # noqa: BLE001 - the report goes with unknown
        LOG.warning("whether swap is encrypted could not be read")
        return swap_facts.UNKNOWN
    return value if value in swap_facts.VALUES else swap_facts.UNKNOWN


@dataclass(frozen=True)
class SingleJob:
    """A pod's one job (Stage 18b): the connection it made with its job certificate and the grant the controller gave it for redeeming its token."""

    client: Callable[[], ControllerClient]
    grant: dict[str, Any]


def snapshot_root_stat(path: Path) -> os.stat_result:
    """F-25: the one stat call the snapshot-root check makes.  A test replaces ``runner.snapshot_root_stat`` by name to fake ``st_dev``."""
    return os.stat(path)


def _nearest_existing(path: Path) -> Path:
    """The path itself, or its nearest folder that exists (the snapshot folder and jobs/ are made later, under the worker's root)."""
    while not path.exists() and path.parent != path:
        path = path.parent
    return path


def check_snapshot_roots(roots: list[SnapshotRoot], jobs_dir: Path) -> None:
    """F-25: a disk folder for shared-folder copies must sit on the same filesystem as the jobs folder, unless it is on a memory filesystem.  A memory root was checked
    already (``check_memory_dir``).  Anything else raises ``ConfigurationError`` and the worker does not start."""
    jobs = _nearest_existing(Path(jobs_dir))
    jobs_device = snapshot_root_stat(jobs).st_dev
    for root in roots:
        if root.storage == MEMORY:
            continue
        place = _nearest_existing(Path(root.directory))
        if snapshot_root_stat(place).st_dev == jobs_device:
            continue
        try:
            in_memory = filesystem_type(str(place)) == TMPFS_MAGIC
        except OSError:
            in_memory = False
        if not in_memory:
            raise ConfigurationError(f"The folder for shared-folder copies ({root.directory}) is on a different filesystem from the jobs folder ({jobs_dir}), so the worker did not start. "
                                     "Put both on the same filesystem, or put the copies folder on tmpfs.")


class _GuardOff(Exception):
    """PX-R9 B4: internal, the runtime stop guard is off."""


class WorkerRunner:
    def __init__(self, config: WorkerConfig, *, quick_self_test: bool = False, single: SingleJob | None = None, pod_only: Any = None, services: ServiceRunner | None = None, stop_guard_enabled: bool = False) -> None:
        self.config = config
        self.stop_guard_enabled = bool(stop_guard_enabled)      # PX-R9 B4 (ECO-D-157): the runtime stop guard is OFF by default (a code/test seam only: no config key, no environment variable)
        self.transport: Any = None           # Stage 18c: the StdioClient of an SSH machine's session (None for a worker that connects out over TLS)
        self.services = services             # the model services this machine's own file allows to be restarted (None when there are none)
        self._command_results: dict[tuple[str, int], dict[str, Any]] = {}      # (PX-R9 S6: keyed by (command, command_id))
        self._handled_commands: dict[tuple[str, int], None] = {}      # (the latest HANDLED_KEPT keys, oldest first)
        self._command_lock = threading.Lock()
        self._challenge_lock = threading.Lock()
        self._telemetry_challenge: str | None = None    # FC-46a2b: the newest challenge the controller sent, echoed in the next report
        self.single = single                 # a Kubernetes pod runs this one job and ends (the same heartbeat, fence and activity loops; no polling for work)
        self.single_job = single is not None
        self.pod_only = pod_only             # the attestation of the pod-only runtime (runtime/pod_only.py): only a pod that made one has it
        self.ledger = WorkerLedger(config.ledger_path)
        self.snapshot_roots = [SnapshotRoot(config.root / SNAPSHOT_DIRECTORY)]      # RC-F2: the copies of shared folders, beside jobs/ and never in it
        memory = memory_root(config)      # (a bad snapshot_memory_dir raises ConfigurationError: the worker does not start)
        if memory is not None:
            self.snapshot_roots.append(memory)
        check_snapshot_roots(self.snapshot_roots, config.jobs_dir)      # (F-25: a disk root on another filesystem than jobs/ stops the worker from starting)
        self.space = SpaceLedger(config.root)      # FC-PX-11 S2: the free-space reservations of the jobs being taken up (one lock for the whole worker)
        self.job_groups = JobGroups(config.root, sandboxed_agents=pod_only is None, probe=self.stop_guard_enabled)      # PX-R7 (ECO-D-145): each guarded job's process identity (a per-job cgroup, else the fail-closed fallback), before its agent starts
        self.draining = threading.Event()      # PX-R8 S3: a planned stop (SIGTERM from the user unit) is under way: no new job is taken, running ones are stopped and their ends recorded
        self.drained = threading.Event()
        self._key_fingerprint: tuple[tuple[int, int, int] | None, str | None] = (None, None)
        self.process_group_optin = ProcessGroupOptIn(config.root, machine_id=lambda: self.config.machine_id, fingerprint=self.own_key_fingerprint)      # PX-R9 S1 (ECO-D-148)
        self.space_guard = SpaceGuard(self)      # FC-PX-11 P2 (ECO-D-133): the runtime free-space guard over the running steps (its loop: _space_guard_loop)
        self.ledger.migrate()
        self.identity = WorkerIdentity(config.identity_dir)
        self.stopping = threading.Event()
        self.cache_epoch: str | None = None      # FC-PX-11: set from the controller's report answer by the capability negotiation (negotiate_cache); None until then, so no job uses the project cache
        self.cache_cap_bytes: int | None = None      # (the controller's cap for this machine's cache, for the eviction slice)
        self.cache_version: int | None = None      # PX-11 W3 (C9): the cache version chosen from the offer (2 when offered: this worker takes forget_projects), reported as the inventory version
        self.project_cache: ProjectCache | None = None      # (a shared store object; the executor makes its own when this is None)
        self.cache_evict_all = False      # the controller offered version 1 with a cap of 0: every store that no job store references is deleted (no cache is used)
        self.cache_pass_seconds: float = CACHE_PASS_SECONDS
        self.workspace_mode: str | None = None      # FC-PX-11 4a: "reflink" or "full", probed at start and when the root changes (probe_workspace); a wire field for W2 (not in this branch's report schema)
        self.workspace_root: Path | None = None
        self.reflink_ioctl: reflink.Ioctl | None = None      # (a test makes the probe's clone fail)
        self.cache_wake = threading.Event()
        self.jobs: dict[str, JobExecution] = {}
        self.lock = threading.RLock()
        self.quick_self_test = quick_self_test
        self.access_problem: str | None = None
        self._self_test: dict[str, Any] | None = None
        self._self_test_at = 0.0
        self.threads: list[threading.Thread] = []
        self._interrupted = False
        self._single_execution: JobExecution | None = None
        # SOL-MAX H-05 h05d2b2: the model host's TLS front (only when worker.json names its address).  One lock: the report loop and a command's follow-up report both come through here.
        self._front_lock = threading.RLock()
        self._front_refusal_epoch = 0     # FC-CERTWD W1r2: counts identity refusals; a report whose 200 reply was obtained before one must not reopen the front (read and changed under _front_lock)
        self._front_identity: FrontIdentity | None = FrontIdentity(config.root / "front") if config.front_address else None
        self._front: TlsFront | None = None
        self._front_ack_armed = False     # a reply named a staged client serial the front applied: the next report says which serials the front accepts, once
        self._front_port = 0
        self._front_grant: GrantFacts | None = None     # the grant the last 200 reply showed, while it has not ended
        self._front_accepted: frozenset[str] | None = None     # P5-02: the certificate digests the last 200 reply said the controller accepts (None: it said nothing, as an older controller)
        self._front_regrant_asked: float | None = None         # when a request was last sent only because the kept certificate was not listed (cleared once it is)
        self._monotonic: Callable[[], float] = time.monotonic     # (a test replaces it)
        self._last_report_ok = self._monotonic()               # FC-CERTWD: when a report last had a 200 reply (the worker's start until then)
        self._front_noted: dict[str, str] = {}         # the last plain message logged per kind, so a repeated refusal is logged once, not every report
        self.clock: Callable[[], datetime] = lambda: datetime.now(UTC)

    def interrupt(self) -> None:
        """A pod's order to end (the cluster's SIGTERM, or its own deadline coming): stop the one job's agent as an interrupt, so the partial work is handed over before the pod goes."""
        self._interrupted = True
        job = self._single_execution
        if job is not None:
            job.request_stop("interrupt")

    # ---- the connection
    def client(self) -> ControllerClient:
        if self.transport is not None:
            return self.transport
        if self.single is not None:
            return self.single.client()
        host, port = self.config.host_and_port()
        return ControllerClient(host, port, authority_path=self.identity.authority_path, certificate_path=self.identity.certificate_path, key_path=self.identity.key_path,
                                server_name=self.config.server_name)

    def cache_identity(self) -> CacheIdentity | None:
        """What the project cache needs from this enrollment, or None: the cache is used only over the mutual-TLS listener (contract r3c H1), so a worker on an SSH/stdio session, a pod
        (single job or pod-only) and a worker whose controller has not offered a cache epoch never get one, whatever else they have."""
        if self.transport is not None or self.single_job or self.pod_only is not None or not self.cache_epoch:
            return None
        digest, machine = self.enrolled_authority_digest(), self.config.machine_id
        if not digest or not machine:
            return None
        return CacheIdentity(digest, str(machine), self.cache_epoch)

    # ---- the project cache capability (FC-PX-11 S7: the controller speaks first; r3c H1: TLS only)
    def _cache_transport_allowed(self) -> bool:
        return self.transport is None and not self.single_job and self.pod_only is None

    def _clear_cache_negotiation(self) -> None:
        self.cache_epoch = None
        self.cache_cap_bytes = None
        self.cache_version = None
        self.cache_evict_all = False

    def probe_workspace(self) -> str:
        """Probe whether ``cache/`` and ``jobs/`` of this worker's root can share file extents (FICLONE); again whenever the root is not the one probed last."""
        return reflink.workspace_mode(self, self.config.root, self.config.jobs_dir)

    def _cache(self) -> ProjectCache:
        if self.project_cache is None:
            self.project_cache = ProjectCache(self.config.root, self.config.jobs_dir)
        return self.project_cache

    def negotiate_cache(self, body: Any) -> None:
        """Read ``capabilities.project_cache`` of a 200 report answer (tolerantly: an older controller has none, and anything not understood means no cache).  Version 1 offered on the TLS
        listener sets the epoch and the cap; anything else clears both, so no inventory is sent and no job uses the cache.  PX-11 W3 (C9, S5): when the offer also lists version 2 this worker
        chooses 2 and says so in its inventory, which is how the controller learns that it takes the command ``forget_projects``; an offer of 1
        alone (an older controller) keeps version 1."""
        offered = body.get("capabilities") if isinstance(body, dict) else None
        offered = offered.get("project_cache") if isinstance(offered, dict) else None
        versions = offered.get("versions") if isinstance(offered, dict) else None
        epoch = offered.get("cache_epoch") if isinstance(offered, dict) else None
        cap = offered.get("cap_bytes") if isinstance(offered, dict) else None
        usable = (self._cache_transport_allowed() and isinstance(versions, list) and any(item == 1 and not isinstance(item, bool) for item in versions)
                  and isinstance(epoch, str) and re.fullmatch(r"[0-9a-f]{32}", epoch) is not None and isinstance(cap, int) and not isinstance(cap, bool) and cap > 0)
        zero = (self._cache_transport_allowed() and isinstance(versions, list) and any(item == 1 and not isinstance(item, bool) for item in versions)
                and isinstance(epoch, str) and re.fullmatch(r"[0-9a-f]{32}", epoch) is not None and isinstance(cap, int) and not isinstance(cap, bool) and cap == 0)
        if usable:
            self.cache_epoch, self.cache_cap_bytes, self.cache_evict_all = epoch, cap, False
            self.cache_version = W3_CACHE_VERSION if any(item == W3_CACHE_VERSION and not isinstance(item, bool) for item in versions) else 1
        else:
            self._clear_cache_negotiation()
            if zero and not self.cache_evict_all:
                self.cache_evict_all = True      # (cap 0: nothing is cached, and what is on disk goes unless a job store references it; the cache loop does it now)
                self.cache_wake.set()

    def cache_inventory(self) -> dict[str, Any] | None:
        """The report's ``project_cache`` member: only when the last answer offered version 1 on the TLS listener (an empty list still says this worker speaks the chosen version)."""
        identity = self.cache_identity()
        if identity is None:
            return None
        try:
            projects = self._cache().inventory(identity)[:64]
        except Exception:  # noqa: BLE001 - an unreadable cache is an empty one for the report; it never stops the report
            LOG.warning("the project cache could not be listed for the report")
            projects = []
        return {"version": self.cache_version or 1, "projects": projects}

    def cache_maintenance_once(self) -> dict[str, Any]:
        """One housekeeping pass of the project cache: the cap pass (stale and unreadable stores always; the cap and free-space floor only while a cache is negotiated; a cap of 0 evicts
        everything no job store references), then, when no job is running, the weekly check of the stores.  Each deletion takes that project's lock itself."""
        cache = self._cache()
        cache.cap_bytes = self.cache_cap_bytes
        cap = 0 if self.cache_evict_all else self.cache_cap_bytes
        found: dict[str, Any] = {"enforce": cache.enforce(cap, epoch=self.cache_epoch)}
        found["integrity"] = cache.integrity_pass(idle=not self.active_jobs())
        return found

    def _cache_loop(self) -> None:
        while not self.stopping.is_set():
            try:
                found = self.cache_maintenance_once()
                if found["enforce"]["evicted"] or found["enforce"]["stale_deleted"] or found["integrity"]["deleted"]:
                    LOG.info("the project cache pass removed %d store(s)", len(found["enforce"]["evicted"]) + len(found["enforce"]["stale_deleted"]) + len(found["integrity"]["deleted"]))
            except Exception:  # noqa: BLE001 - housekeeping never stops the worker
                LOG.warning("the project cache pass failed")
            self.cache_wake.wait(self.cache_pass_seconds)
            self.cache_wake.clear()

    def active_jobs(self) -> list[JobExecution]:
        with self.lock:
            return [job for job in self.jobs.values() if job.alive()]

    # ---- life
    def _loops(self) -> list[tuple[str, Callable[[], None]]]:
        """The background loops of a worker that reports (the front watchdog only when a front address is set)."""
        loops: list[tuple[str, Callable[[], None]]] = [("heartbeat", self._heartbeat_loop), ("fence", self._fence_loop), ("activity", self._activity_loop), ("report", self._report_loop),
                                                       ("project-cache", self._cache_loop)]
        if self.config.front_address is not None:
            loops.append(("front-watchdog", self._front_watchdog_loop))
        if not self.single_job and getattr(self, "stop_guard_enabled", True):
            loops.append(("space-guard", self._space_guard_loop))      # (a pod's single step has its storage sized by the cluster: no ledger, no guard)
        return loops

    def _space_guard_loop(self) -> None:
        self.space_guard.run(self.stopping)

    def run_forever(self) -> None:
        if not self.identity.has_certificate() or not self.config.machine_id:
            raise ConductorError(f"This machine is not enrolled yet. {ENROLL_HINT}")
        self.config.jobs_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.resume_jobs()
        for name, target in self._loops():
            thread = threading.Thread(target=target, name=f"worker-{name}", daemon=True)
            thread.start()
            self.threads.append(thread)
        try:
            self._poll_loop()
        finally:
            if self.draining.is_set():
                self.drained.wait(PLANNED_STOP_SECONDS + 5.0)      # (the planned stop records every job's end before the loops end)
            self.stopping.set()
            self.cache_wake.set()
            self._close_front("this worker is stopping")

    def planned_stop(self, why: str = "the worker service was stopped (a planned stop or restart)", *, bound: float = PLANNED_STOP_SECONDS) -> list[str]:
        """PX-R8 S3 (ECO-D-146): the user unit's SIGTERM (``KillMode=mixed``: only this process is signalled).  No job survives the worker and none is reattached: admission ends at once,
        every running agent is stopped by this worker (as an ``interrupt``, so its partial work is handed over and the controller gets the stop notice) and each job's end is recorded
        in the ledger (kept folder or released), all within ``bound`` seconds; then the loops end.  systemd kills whatever is left after ``TimeoutStopSec``; a job whose end was not
        recorded by then is held after the restart (PX-R7 C1).  Returns the jobs whose end was NOT recorded in time."""
        self.draining.set()
        deadline = time.monotonic() + max(0.0, bound)
        try:
            jobs = self.active_jobs()
            for job in jobs:
                if job.state in ("FETCHING", "STARTING", "RUNNING") and not job.stop_requested.is_set():
                    LOG.warning("job %s: %s; stopping the agent and recording its end", job.job_id, why)
                    job.shutdown_why = why
                    job.request_stop("interrupt")
            late = []
            for job in jobs:
                while job.state not in RECORDED_END_STATES and job.thread.is_alive() and time.monotonic() < deadline:
                    job.thread.join(timeout=0.1)
                if job.state not in RECORDED_END_STATES:
                    late.append(job.job_id)
                    LOG.error("job %s: its end was not recorded within the planned stop's %g s (state %s); after the restart it is held until the audited reset", job.job_id, bound, job.state)
            return late
        finally:
            self.drained.set()
            self.stop()

    def stop(self) -> None:
        self.stopping.set()
        self.cache_wake.set()
        self._close_front("this worker is stopping")

    def run_stdio(self, transport: Any, *, settle_seconds: float = 90.0) -> str:
        """One SSH session (Stage 18c, D-046): the same loops as ``run_forever`` over the standard streams.  There is no certificate and nothing to renew.

        **A dropped session fences at once**: when the stream ends the agent of every running step is stopped (the working copy is kept) and the process ends; the next session resumes the jobs
        from the ledger, tells the controller they were fenced, and the existing recovery runs.  Returns why it ended."""
        self.transport = transport
        self.config.jobs_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.resume_jobs()
        for name, target in self._loops():
            thread = threading.Thread(target=target, name=f"worker-{name}", daemon=True)
            thread.start()
            self.threads.append(thread)
        watcher = threading.Thread(target=self._watch_session, args=(transport,), name="worker-session-watch", daemon=True)
        watcher.start()
        try:
            self._poll_loop()
        finally:
            self.stopping.set()
            self._close_front("this worker is stopping")
        reason = transport.reason or "the session ended"
        self.fence_all("the SSH session ended", settle_seconds=settle_seconds)
        return reason

    def _watch_session(self, transport: Any) -> None:
        transport.ended.wait()
        self.stopping.set()
        self.fence_all("the SSH session ended", settle_seconds=0.0)

    def fence_all(self, why: str, *, settle_seconds: float = 90.0) -> None:
        """Stop the agent of every running job at once, keeping its working copy, and give the stops a little time to finish."""
        jobs = self.active_jobs()
        for job in jobs:
            if job.state in ("FETCHING", "STARTING", "RUNNING") and not job.stop_requested.is_set():
                LOG.warning("job %s: %s; stopping the agent and keeping the working copy", job.job_id, why)
                job.request_stop("fence")
        deadline = time.monotonic() + settle_seconds
        for job in jobs:
            job.thread.join(timeout=max(0.0, deadline - time.monotonic()))

    def run_single(self) -> int:
        """Run the one job of a pod and end.  The lease is kept by the same heartbeat, fenced by the same fence and reported by the same activity loop as any worker's; there is nothing to
        poll for and nothing to renew.  0 when the controller has what the job produced (a result, or a stop with its proof), 1 otherwise."""
        assert self.single is not None
        self.config.jobs_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        for name, target in (("heartbeat", self._heartbeat_loop), ("fence", self._fence_loop), ("activity", self._activity_loop)):
            thread = threading.Thread(target=target, name=f"worker-{name}", daemon=True)
            thread.start()
            self.threads.append(thread)
        try:
            job = JobExecution(self, dict(self.single.grant))
        except (JobFailed, KeyError, TypeError, ValueError) as exc:
            # The grant the controller sent is not one this pod will act on: the controller is told once, with the reason, so it does not wait for a pod that has already given up.
            self._tell_controller_grant_refused(str(exc) if isinstance(exc, ConductorError) else "the grant could not be read")
            self.stopping.set()
            return 1
        with self.lock:
            self.jobs[job.job_id] = job
        self._single_execution = job
        if self._interrupted:
            job.request_stop("interrupt")
        try:
            job.start()
            job.thread.join()
        finally:
            self.stopping.set()
        return 0 if job.state in ("DONE", "STOPPED", "RECOVERABLE", "RELEASED") and not job.failed_before_running else 1

    def _tell_controller_grant_refused(self, why: str) -> None:
        job_id = str((self.single.grant if self.single else {}).get("job_id") or "")
        if not job_id_ok(job_id):
            return
        try:
            self.client().post_json(f"/worker/v1/jobs/{job_id}/stopped", {"proof": ("this pod would not act on its grant: " + why)[:380], "kind": "failed"})
        except Exception:  # noqa: BLE001 - best effort: a pod that cannot reach the controller just ends
            LOG.info("job %s: the controller could not be told that the grant was refused", job_id)

    def resume_jobs(self) -> None:
        """After a restart: jobs the ledger says were unfinished are picked up again (an agent keeps running without this process; a job that had not yet been accepted is let go)."""
        try:
            self.probe_workspace()
        except Exception:  # noqa: BLE001 - no probe means no reflink: jobs take the full checkout
            LOG.warning("the workspace mode could not be probed at start; jobs use full checkouts")
        try:
            ProjectCache(self.config.root, self.config.jobs_dir).reconcile()      # (a no-op unless a cache exists: re-pins or removes the records a crash left, under each project's lock)
        except Exception:  # noqa: BLE001
            LOG.warning("the project cache could not be reconciled at start")
        guard_released: set[str] = set()
        guard_stopped: set[str] = set()
        guard_held: set[str] = set()
        try:
            if not getattr(self, "stop_guard_enabled", True):
                raise _GuardOff
            self.space_guard.ensure_reconciled()      # (P4 S1, ECO-D-142: the space guard's DEGRADED survivors and kept folders are taken over BEFORE any job is resumed or admitted)
            guard_released = set(self.space_guard.released_ids()) if self.space_guard.reconciled() else set()
            guard_stopped = set(self.space_guard.stopped_ids()) if self.space_guard.reconciled() else set()
            guard_held = set(self.space_guard.held_ids())      # (PX-R7 C1: computed even when the reconciliation failed closed)
        except _GuardOff:      # (PX-R9 B4: the guard is off: nothing is read, reconciled or held)
            pass
        except Exception:  # noqa: BLE001 - fail closed: the ledger stays DEGRADED and every reservation is refused
            LOG.exception("the space guard could not reconcile its recovery state at start")
            self.space.set_degraded("DEGRADED: the space guard could not reconcile its recovery state; no new job is taken")
            guard_released = set()
            guard_stopped = set()
            guard_held = set()
        sweep_snapshots_at_start(self, not_resumed=guard_held | guard_released | guard_stopped)      # (RC-F2: copies of shared folders whose agent cannot be alive go before any job is taken; guard on or off)
        for row in self.ledger.query("SELECT job_id,state,grant_json FROM jobs WHERE state NOT IN ('DONE','STOPPED','RELEASED','FAILED') ORDER BY started_at"):
            if row["job_id"] in guard_held and row["job_id"] not in guard_released:
                # PX-R7 C1 (ECO-D-145): this boot shows the job ended (its supervisor is gone, its run row still active) and nothing recorded how: a guard stop whose record was not
                # saved looks exactly like this.  It is never resumed and its row is left as found; admission stays closed until the audited space-guard-reset keeps its folder.
                LOG.error("job %s: ended without a recorded end (this boot or an earlier one); it is not resumed (the audited space-guard-reset retains its folder)", row["job_id"])
                continue
            if row["job_id"] in guard_released:
                with self.ledger.transaction() as connection:      # (P4 S2, R6 S4: the guard released, or was releasing, this kept folder: whatever the row says, the job is never resumed)
                    connection.execute("UPDATE jobs SET state='RELEASED',note='the space guard released the kept folder',updated_at=? WHERE job_id=?", (utc_now(), row["job_id"]))
                continue
            try:
                job = JobExecution(self, json.loads(row["grant_json"]), resume=True)
            except (JobFailed, KeyError, TypeError, ValueError):
                LOG.error("job %s: the stored grant cannot be read; the job is left alone", row["job_id"])
                with self.ledger.transaction() as connection:
                    connection.execute("UPDATE jobs SET state='FAILED',note='the stored job could not be read',updated_at=? WHERE job_id=?", (utc_now(), row["job_id"]))
                continue
            if row["state"] == "FETCHING" and (job.directory / REBASE_FILE).is_file():
                # FC-PX-11 r2-S4: a restart in the middle of an inputs/full exchange keeps the job; its stored request id (or grant 2) is used again before anything is accepted
                job.state, job.resume = "FETCHING", False      # (the fetch runs again, not the resume of a running agent)
                job.reserve_on_resume()      # (S2-FIX: here, before the poll loop takes any new work)
                with self.lock:
                    self.jobs[job.job_id] = job
                job.start()
                continue
            if row["state"] == "FETCHING":
                with self.ledger.transaction() as connection:
                    connection.execute("UPDATE jobs SET state='RELEASED',note='the worker restarted before the job was accepted' WHERE job_id=?", (row["job_id"],))
                job.cleanup_files()
                continue
            job.state = "STOPPED_UNDELIVERED" if row["job_id"] in guard_stopped else row["state"]      # (R6 S1: a guard-stopped job is held, its agent never started again)
            proof = self.space_guard.unreported_proof(row["job_id"]) if row["job_id"] in guard_stopped else None
            if proof is not None:      # (PX-R7: a guard stop the controller never answered: its notice is sent again, idempotently, on the guard's kept-work path)
                job.space_stop = proof
                job.space_stop_confirmed = row["job_id"] not in self.space_guard.degraded()
            if row["job_id"] in guard_stopped and row["state"] != "STOPPED_UNDELIVERED":
                with self.ledger.transaction() as connection:
                    connection.execute("UPDATE jobs SET state='STOPPED_UNDELIVERED',note='stopped by the space guard before a restart',updated_at=? WHERE job_id=?", (utc_now(), row["job_id"]))
            job.reserve_on_resume()      # (S2-FIX: its on-disk size or estimate is held before the poll loop takes any new work; a RUNNING job that no longer fits is failed by its thread)
            with self.lock:
                self.jobs[job.job_id] = job
            job.start()

    # ---- asking for work
    def _poll_loop(self) -> None:
        delay = 0
        while not self.stopping.is_set() and not self.draining.is_set():
            active = self.active_jobs()
            free = self.config.concurrency - len(active)
            if free <= 0 or self.access_problem:
                self.stopping.wait(1.0 if free <= 0 else 15.0)
                continue
            if any(job.transfers for job in active):
                self.stopping.wait(1.0)     # a bulk transfer is using this machine's connections; a long wait for work would starve the heartbeat
                continue
            wait = POLL_WAIT_SECONDS if not self.active_jobs() else min(5, POLL_WAIT_SECONDS)
            with self.lock:
                holding = sorted(self.jobs)
            try:
                answer = self.client().post_json(NEXT_PATH, {"free_slots": free, "wait_seconds": wait, "holding": holding[:64]}, timeout=wait + 15)
            except ControllerUnreachable as exc:
                LOG.warning("the controller could not be reached: %s", exc)
                delay = min(delay + 1, 6)
                self.stopping.wait(_reconnect_delay(delay))
                continue
            if answer.status in (401, 403):
                code, message = _refusal_of(answer)
                self._front_refused(code)
                self._access_problem(code, message)
                continue
            if answer.status != 200:
                delay = min(delay + 1, 6)
                self.stopping.wait(_reconnect_delay(delay))
                continue
            delay = 0
            self.access_problem = None
            self.process_group_optin.observe(answer.json())      # (PX-R9 S1: every answer, before its job is taken up)
            self.handle_commands(answer.json().get("commands") or [])
            self.keep_challenge(answer.json())
            grant = answer.json().get("job")
            if grant and self.draining.is_set():
                LOG.warning("a job came in while the worker is stopping; it is not taken (the controller grants it again)")
                break
            if grant:
                try:
                    job = JobExecution(self, grant)
                except (JobFailed, KeyError, TypeError, ValueError) as exc:
                    LOG.error("the controller sent a job this worker cannot use, so it was not run: %s", exc)
                    self.stopping.wait(5.0)
                    continue
                with self.lock:
                    self.jobs[job.job_id] = job
                job.start()

    def _access_problem(self, code: str, message: str) -> None:
        self.access_problem = message or code or "the controller refused this machine"
        LOG.error("the controller refused this machine (%s): %s", code, message)
        if code == "certificate_expired":
            LOG.error("this machine's certificate has ended (the machine was off or could not reach the controller during its last week). It cannot renew by itself. "
                      "An administrator revokes it (forgecommand machine revoke) and makes a code under a new machine name (forgecommand machine code create); then run forgecommand-worker setup again with a new folder (--root). "
                      "It checks again every 15 seconds.")
        elif code in ("machine_revoked", "machine_refused", "certificate_unknown", "certificate_replaced"):
            LOG.error("this machine will keep trying every 15 seconds; ask an administrator to enroll it again if access was withdrawn")
        self.stopping.wait(15.0)
        self.access_problem = None

    # ---- the lease
    def _heartbeat_loop(self) -> None:
        while not self.stopping.wait(HEARTBEAT_SECONDS):
            self.heartbeat_once()

    def heartbeat_once(self) -> None:
        retry_held_snapshots(self)      # (RC-F2: a copy the start-up sweep could not judge is looked at again on every tick)
        with self.lock:
            jobs = list(self.jobs.values())
        for job in jobs:
            if not job.needs_heartbeat():
                if job.finished.is_set():
                    with self.lock:
                        self.jobs.pop(job.job_id, None)
                continue
            acknowledged = sorted(job.pending_acks)
            body: dict[str, Any] = {"state": job.heartbeat_state()}
            if acknowledged:
                body["acknowledged"] = acknowledged
            if job.kind == "STEP" and job.state == "RUNNING" and job.live_questions and not job.stop_requested.is_set():   # (a controller that never said it relays questions is not sent one: FC-29 B-1)
                question = RuntimeQuestions(self.ledger).export(job.runner_id)
                if question is not None:
                    body["question"] = question
            attach_tombstones(self, job.job_id, body)      # (RC-F2: this job's unacknowledged copy-removal records, sent again until an answer lists them)
            answer = None
            for attempt in range(3):
                try:
                    answer = self.client().post_json(f"/worker/v1/jobs/{job.job_id}/heartbeat", body)
                except ControllerUnreachable:
                    answer = None
                    break
                if answer.status not in (429, 503) or self.stopping.wait(1.0 * (attempt + 1)):
                    break      # (a busy controller is asked again inside this tick; the lease is not allowed to lapse because of a full line)
            if answer is None:
                continue
            if answer.status == 404:
                job.last_ok = boottime()
                job.apply_commands([{"command": "recover"}]) if job.state in ("RUNNING", "STARTING", "FETCHING") else None
                continue
            if answer.status != 200:
                continue
            data = answer.json()
            take_acks(self, job.job_id, answer)
            job.live_questions = data.get("live_questions") is True     # (every answer decides: a controller that stops saying it relays questions, or an older one, is sent none)
            job.pending_acks -= set(acknowledged)
            job.last_ok = boottime()
            if data.get("lease") == "gone" and job.state in ("FETCHING", "STARTING", "RUNNING"):
                job.recover_requested.set()
                job.stop_requested.set()
            job.apply_commands(list(data.get("commands") or []))
            reply = data.get("question_reply")
            if reply is not None and data.get("lease") == "active" and not job.stop_requested.is_set() and body.get("question"):
                try:
                    if not isinstance(reply, dict) or set(reply) != {"question_id", "answer"} or reply["question_id"] != body["question"]["question_id"]:
                        raise ConductorError("The live question reply has the wrong identity.")
                    RuntimeQuestions(self.ledger).reply(reply["question_id"], reply["answer"], actor="controller", task_id=job.attempt_id and job.packet.get("task_id"))
                except ConductorError:
                    LOG.warning("job %s: live question reply was refused", job.job_id)
        self.fence_if_due()

    def _fence_loop(self) -> None:
        while not self.stopping.wait(1.0):
            self.fence_if_due()

    def fence_if_due(self) -> None:
        """No successful heartbeat for as long as the lease lasts: stop the agent (the working copy is kept) so it never runs on without the controller knowing."""
        now = boottime()
        for job in self.active_jobs():
            if job.state in ("STARTING", "RUNNING") and not job.stop_requested.is_set() and now - job.last_ok >= job.lease_seconds:
                LOG.warning("job %s: no contact with the controller for %s seconds; stopping the agent and keeping the working copy", job.job_id, job.lease_seconds)
                job.request_stop("fence")

    # ---- the activity feed
    def _activity_loop(self) -> None:
        while not self.stopping.wait(2.0):
            for job in self.active_jobs():
                self.flush_activity(job)

    def flush_activity(self, job: JobExecution) -> None:
        if job.kind != "STEP" or not job.attempt_id:
            return
        uploaded = job.uploaded_activity
        for _ in range(8):
            events = read_events(self.ledger, job.attempt_id, after=uploaded, limit=64)
            chunk = []
            for item in events:
                chunk.append(item)
                if item["type"] == "truncated":
                    break           # (the marker is the last event: it is sent, and nothing after it)
            if not chunk:
                return
            body = {"first_seq": chunk[0]["seq"], "events": [{"type": item["type"], "body": item["body"]} for item in chunk]}
            try:
                answer = self.client().post_json(f"/worker/v1/jobs/{job.job_id}/activity", body)
            except ControllerUnreachable:
                return
            if answer.status == 200:
                uploaded = chunk[-1]["seq"]
                job.uploaded_activity = uploaded
                continue
            if answer.status == 409:
                expected = answer.json().get("error", {}).get("expected_seq")
                if isinstance(expected, int) and expected - 1 != uploaded:
                    uploaded = max(0, expected - 1)
                    job.uploaded_activity = uploaded
                    continue
            return

    # ---- reporting, renewal and housekeeping
    def _report_loop(self) -> None:
        last_cleanup = 0.0
        while True:
            try:
                self.report_once()
                self.renew_if_due()
                if time.monotonic() - last_cleanup >= CLEANUP_SECONDS:
                    last_cleanup = time.monotonic()
                    self.cleanup_old_jobs()
            except Exception:  # noqa: BLE001 - housekeeping never stops the worker
                LOG.exception("worker housekeeping failed")
            if self.stopping.wait(REPORT_INTERVAL_SECONDS):
                return

    def space_guard_report(self) -> dict[str, Any] | None:
        """P3 (ECO-D-138): the space guard's own report field (None for a pod, which has no guard, or when there is nothing to say)."""
        if getattr(self, "single_job", False):
            return None
        if not getattr(self, "stop_guard_enabled", True):
            return guard_off_report()
        try:
            return self.space_guard.report()
        except Exception:  # noqa: BLE001 - the report goes without it
            LOG.warning("the space guard's report could not be made")
            return None

    def report_once(self) -> None:
        if self._self_test is None or time.monotonic() - self._self_test_at > SELF_TEST_SECONDS:
            self._self_test = run_self_test(self.config, quick=self.quick_self_test)
            self._self_test_at = time.monotonic()
        report = build_report(self.config, self_test=self._self_test, challenge=self.telemetry_challenge())
        sent_results: list[tuple[str, int]] = []
        folders = folders_report(self.config, pod=self.single_job)      # (RC-F2: None until the launch takes the copies; then where a new copy would be written)
        if folders is not None:
            report["snapshot_storage"] = folders.storage
            report["swap_encrypted"] = read_swap_encrypted()      # (RC-F2h: whether a copy kept in memory can be written to an unencrypted swap device)
            attach_held(self, report)      # (RC-F2g: the copies this worker holds, read from its records, so the controller can say a copy is present)
        attach_removed(self, report)      # (RC-F2b: tombstones the start-up sweep wrote for a job that is not resumed; sent with every report until an answer lists them)
        self._front_ended_check()
        request = self._front_request()
        if request is not None:
            report["front_certificate_request"] = request
        serials = self._take_front_ack()
        if serials:
            report["front_client_serials"] = serials
        if self.services is not None:
            report["services"] = self.services.states()
        inventory = self.cache_inventory()
        if inventory is not None:
            report["project_cache"] = inventory
        guard = self.space_guard_report()
        if guard is not None:
            report["space_guard"] = guard      # (P3, ECO-D-138: pressure, DEGRADED, released kept folders; sent only when there is something to say)
        with self._command_lock:          # (a result is always reported, whatever the services list says now)
            held = list(self._command_results.items())[:8]
        if held:
            report["command_results"] = [result for _key, result in held]
            sent_results = [key for key, _result in held]
        with self._front_lock:
            epoch = self._front_refusal_epoch       # (taken before the request goes out: a refusal while it is in flight makes its 200 reply stale for the front)
        try:
            answer = self.client().post_json(REPORT_PATH, report)
            if any(name in report for name in ("project_cache", "space_guard", "snapshot_removed", "snapshots")) and answer.status in (400, 422):
                # r2-S7: a strict controller refused the report for its shape.  The negotiated cache state is cleared and the report goes again at once, without the optional fields;
                # no inventory is sent until a later answer offers version 1 again.  (P3: the space guard field is optional the same way; an older controller is sent it again next time.)
                LOG.warning("the controller refused the report with its optional fields (status %s); it is sent again without them", answer.status)
                if "project_cache" in report:
                    self._clear_cache_negotiation()
                report.pop("project_cache", None)
                report.pop("space_guard", None)
                report.pop("snapshot_removed", None)      # (an older controller keeps the tombstones on disk; they are sent again next time)
                report.pop("snapshots", None)      # (RC-F2g: the same for the copies held; the next report lists them again)
                report.pop("snapshots_count", None)
                answer = self.client().post_json(REPORT_PATH, report)
        except ControllerUnreachable:
            self._front_silence_check()
            return
        if answer.status in (401, 403):
            code, message = _refusal_of(answer)
            LOG.error("the controller did not take this machine's report (%s): %s", code, message)
            self._front_refused(code)
            self._front_silence_check()
            return
        if answer.status == 200:
            # The front's part of a 200 reply is applied only if no identity refusal came in while the request was in flight.  The comparison and the reopen share one hold of the
            # lock that _front_refused takes to bump the epoch and close, so the refusal either comes first (this reply is stale and leaves the front closed) or after (and closes it).
            # Commands, results and the challenge are not front authority: the reply was the controller's own, and the controller repeats a command until it has its result.
            with self._front_lock:
                if epoch == self._front_refusal_epoch:
                    self._last_report_ok = self._monotonic()
                    for kind in [kind for kind in self._front_noted if kind.startswith("refused-")]:
                        self._front_noted.pop(kind, None)
                    current = True
                else:
                    current = False
                    LOG.info("A report's 200 reply arrived after the controller refused this machine, so it does not reopen the TLS front.")
                if current:
                    self._apply_front(answer.json())
            with self._command_lock:
                for key in sent_results:
                    self._command_results.pop(key, None)
            take_report_acks(self, answer)      # (RC-F2b: a tombstone file goes only when this answer lists it)
            self.process_group_optin.observe(answer.json())      # (PX-R9 S1: every report answer, with or without commands)
            try:
                self.negotiate_cache(answer.json())
            except ControllerUnreachable:
                self._clear_cache_negotiation()
            self.handle_commands(answer.json().get("commands") or [])
            self.keep_challenge(answer.json())
        else:
            self._front_silence_check()

    # ---- the model host's TLS front (SOL-MAX H-05 h05d2b2; contract T5, B3, S2)
    def _note(self, kind: str, message: str, *, error: bool = True) -> None:
        """Log ``message`` unless it is the same as the last one of this kind (a refusal that repeats every report is said once)."""
        if self._front_noted.get(kind) == message:
            return
        self._front_noted[kind] = message
        (LOG.error if error else LOG.info)("%s", message)

    def _front_grant_active(self) -> bool:
        grant = self._front_grant
        if grant is None:
            return False
        try:
            return datetime.fromisoformat(grant.expires_at) > self.clock()
        except ValueError:
            return False

    def _front_ended_check(self) -> None:
        """Before every report: a grant whose end has passed closes the front now, even when the controller cannot be reached to say so."""
        if self.config.front_address is None:
            return
        with self._front_lock:
            if self._front_grant is not None and not self._front_grant_active():
                self._front_grant = None
                self._close_front("the telemetry grant has ended")

    def _front_request(self) -> dict[str, str] | None:
        """The ``front_certificate_request`` for the next report: only with a configured address, a grant the last reply showed, and a certificate that is missing, wrong or in its last third of life."""
        address, front = self.config.front_address, self._front_identity
        if address is None or front is None:
            return None
        with self._front_lock:
            if not self._front_grant_active():
                return None
            if not front.needs_certificate(address, self.clock()) and not self._front_not_accepted(front):
                return None
            try:
                return front.make_request(address)
            except ConfigurationError as exc:
                self._note("request", f"No front certificate was asked for: {exc}")
                return None

    def _front_not_accepted(self, front: FrontIdentity) -> bool:
        """P5-02: true when the last reply listed the certificates the controller accepts and the one kept is not among them (it was signed under an earlier grant), so a new one is asked for.
        An older controller that lists nothing never makes this true.  A request that did not bring about acceptance is not repeated for ``FRONT_REGRANT_RETRY_SECONDS``."""
        accepted = self._front_accepted
        if accepted is None:
            return False
        digest = front.kept_digest()
        if digest is None or digest in accepted:
            self._front_regrant_asked = None
            return False
        now = time.monotonic()
        if self._front_regrant_asked is not None and now - self._front_regrant_asked < FRONT_REGRANT_RETRY_SECONDS:
            return False
        self._front_regrant_asked = now
        return True

    def enrolled_authority_digest(self) -> str | None:
        """The sha256 of the authority certificate this machine trusted at enrollment (None when it cannot be read: nothing is then stored)."""
        try:
            return fingerprint_of(canonical_pem(self.identity.authority_path.read_text(encoding="ascii")))
        except (OSError, UnicodeDecodeError, MachineAuthorityError):
            return None

    def _front_certificate_usable(self, address: str) -> bool:
        """A certificate kept for this key and address that has not ended.  (``needs_certificate`` also says yes during the last third of life, when the front must keep running, so it is asked
        about a moment a lifetime earlier, which leaves only the wrong key, address or chain; the end itself is checked by OpenSSL.)"""
        front = self._front_identity
        if front is None or front.needs_certificate(address, self.clock() - timedelta(days=FRONT_LIFETIME_DAYS)):
            return False
        try:
            return run_openssl(["x509", "-noout", "-checkend", "0", "-in", str(front.certificate_path)]).returncode == 0
        except MachineAuthorityError:
            return False

    def _front_refused(self, code: str) -> None:
        """FC-CERTWD: a 401/403 about this machine's identity closes the front at once; it reopens when a 200 reply shows a grant again.  Any other 401/403 (a proxy, the generic ``refused``, an
        unknown code, no readable body) is said plainly once and counts as silence: ``_last_report_ok`` does not move, so the front closes at ``FRONT_SILENCE_SECONDS``, never at once on one stray reply."""
        if code not in FRONT_IDENTITY_REFUSALS:
            shown = re.sub(r"[^A-Za-z0-9_.-]", "", code)[:40] or "no code"
            self._note(f"refused-other-{shown}", f"The controller's answer to this machine was a refusal that does not say its identity was rejected ({shown}), so the model host's secure front stays open for now. "
                                                 "It closes by itself if the controller does not accept a report within 5 minutes.")
            self._front_silence_check()
            return
        with self._front_lock:          # one hold for the epoch, the forgotten grant and the close: a stale 200 reply can neither slip in between nor reopen the front afterwards
            self._front_refusal_epoch += 1
            self._front_grant = None
            self._front_ack_armed = False
            self._close_front("the controller refused this machine")
        self._note(f"refused-{code}", f"The controller refused this machine ({code}), so the model host's secure front is closed and accepts no connections; "
                                       "it reopens by itself when the controller accepts this machine again.")

    def _front_silence_check(self) -> None:
        """FC-CERTWD: no 200 reply to a report for FRONT_SILENCE_SECONDS closes the front.  Called from the report loop and from the front watchdog thread, never from the TLS accept path."""
        with self._front_lock:
            if self._monotonic() - self._last_report_ok <= FRONT_SILENCE_SECONDS:
                return
            self._front_grant = None
            self._front_ack_armed = False
            self._close_front("the controller has not answered this machine's reports for 5 minutes, and the controller is the front's only client")       # same hold: a 200 reply cannot land between the decision and the close

    def _front_watchdog_loop(self) -> None:
        """FC-CERTWD r1: enforces the 300 s silence on its own thread, so a report that is blocked (a self-test, a stuck request) cannot keep the front open.  It reads ``_last_report_ok`` and closes; nothing else."""
        while not self.stopping.wait(FRONT_WATCHDOG_SECONDS):
            try:
                self._front_silence_check()
            except Exception:  # noqa: BLE001 - the watchdog never stops
                LOG.exception("the TLS front watchdog failed")

    def _close_front(self, why: str) -> None:
        """Close the front (stop listening, end live connections).  Closing is chosen over leaving a listener that answers nothing: with no grant there is no reason to hold the address and port,
        and a front that is not listening cannot be mistaken for a working one.  It is started again when a grant and a valid certificate are back."""
        with self._front_lock:
            front, self._front, self._front_port = self._front, None, 0
        if front is None:
            return
        try:
            front.close()
        except Exception:  # noqa: BLE001 - closing never stops the worker
            LOG.exception("the TLS front did not close cleanly")
        LOG.info("The TLS front on %s is closed: %s.", self.config.front_address, why)

    def _apply_front(self, body: Any) -> None:
        """After a 200 report reply: keep a certificate that came, start, restart or close the front by the grant, and tell it the controller's current client serial.  Never raises."""
        if self.config.front_address is None:
            return
        try:
            self._apply_front_locked(body)
        except Exception:  # noqa: BLE001 - the report loop goes on
            LOG.exception("the TLS front could not be updated from the controller's answer")

    def _take_front_ack(self) -> list[str]:
        """The one-shot acknowledgment: the serials the running front accepts, only when the last reply named a staged serial.  Disarmed here, so a refused report never repeats it."""
        with self._front_lock:
            if not self._front_ack_armed:
                return []
            self._front_ack_armed = False
            front = self._front
            return sorted(front.client_serials) if front is not None else []

    def _apply_front_locked(self, body: Any) -> None:
        address, front_identity = self.config.front_address, self._front_identity
        assert address is not None and front_identity is not None
        reply = parse_front_reply(body)
        with self._front_lock:
            if reply.accepted_malformed:
                self._note("accepted", "The controller's list of accepted front certificates was not understood, so it was ignored (the front certificate is renewed as before).")
            else:
                self._front_noted.pop("accepted", None)
            self._front_accepted = reply.accepted
            try:
                grants = parse_grants(body)
            except ConfigurationError as exc:
                grants = ()       # an unreadable grant is no grant: the front closes (fail closed)
                self._note("grants", f"The controller's grant could not be read, so the TLS front is closed: {exc}")
            self._front_grant = grants[0] if grants else None
            if not self._front_grant_active():
                self._front_grant = None
                self._close_front("the telemetry grant is gone or has ended")
                return
            grant = self._front_grant
            assert grant is not None
            renewed = False
            if reply.certificate is not None:
                digest = self.enrolled_authority_digest()
                if digest is None:
                    self._note("certificate", "A front certificate came but the authority this machine enrolled with cannot be read, so it was not kept. Check the identity folder.")
                else:
                    try:
                        front_identity.store(reply.certificate, address, authority_sha256=digest, now=self.clock())
                        renewed = True
                        self._front_noted.pop("certificate", None)
                    except ConfigurationError as exc:
                        self._note("certificate", f"The front certificate from the controller was not kept (the certificate already kept stays in use): {exc}")
            elif reply.refused:
                self._note("refused", f"The controller did not sign a front certificate: {reply.refused}", error=False)
            if self.stopping.is_set():
                return
            front = self._front
            if front is not None and self._front_port != grant.port:
                self._close_front(f"the grant's port changed to {grant.port}")
                front = None
            if front is None:
                if not self._front_certificate_usable(address):
                    return
                try:
                    front = TlsFront(address, grant.port, front_identity.certificate_path, front_identity.key_path, str(self.config.machine_id), ca_file=self.identity.authority_path,
                                     upstream_address=FRONT_UPSTREAM_ADDRESS, upstream_port=grant.port, clock=lambda: self._monotonic())
                    front.accept_until = self._last_report_ok + FRONT_SILENCE_SECONDS      # (before listening)
                    front.set_client_serials(reply.client_serial, reply.staged_serial)      # (before listening: no connection is judged without the controller's serial)
                    front.start()
                except ConfigurationError as exc:
                    self._note("start", f"The TLS front did not start: {exc}")
                    return
                self._front, self._front_port = front, grant.port
                self._front_noted.pop("start", None)
                LOG.info("The TLS front listens on %s port %s and passes to %s.", address, grant.port, FRONT_UPSTREAM_ADDRESS)
            elif renewed:
                try:
                    front.reload_certificate(front_identity.certificate_path, front_identity.key_path)
                except ConfigurationError as exc:
                    self._note("reload", f"The TLS front kept its old certificate: {exc}")
            front.accept_until = self._last_report_ok + FRONT_SILENCE_SECONDS      # every 200 reply moves the front's own deadline forward (it enforces it even if the watchdog thread did not run)
            front.set_client_serials(reply.client_serial, reply.staged_serial)      # every reply: an absent or unreadable serial leaves the front refusing every client
            if reply.staged_serial is not None and reply.client_serial is not None:
                self._front_ack_armed = True

    def own_key_fingerprint(self) -> str | None:
        """PX-R9 S1: this worker's own key fingerprint (``optin.own_key_fingerprint``), made again only when the key file changed (a renewal replaces it)."""
        try:
            found = self.identity.key_path.stat()
            stamp: tuple[int, int, int] | None = (found.st_ino, found.st_mtime_ns, found.st_size)
        except OSError:
            return None
        if stamp != self._key_fingerprint[0]:
            self._key_fingerprint = (stamp, own_key_fingerprint(self.identity.key_path))
        return self._key_fingerprint[1]

    def keep_challenge(self, body: Any) -> None:
        """Keep the newest well-formed telemetry challenge; a malformed one is dropped and an absent one leaves the stored one alone."""
        value = body.get("telemetry_challenge") if isinstance(body, dict) else None
        if isinstance(value, str) and _CHALLENGE.fullmatch(value):
            with self._challenge_lock:
                self._telemetry_challenge = value

    def telemetry_challenge(self) -> str | None:
        with self._challenge_lock:
            return self._telemetry_challenge

    # ---- commands for the machine (a model service restart a person asked for)
    def handle_commands(self, commands: list[dict[str, Any]]) -> None:
        """Run each command the controller sent once.  The controller repeats a command until it has the result, so one already handled is skipped; the result goes in the next report."""
        for item in commands:
            if not isinstance(item, dict) or isinstance(item.get("command_id"), bool) or not isinstance(item.get("command_id"), int) or not isinstance(item.get("command"), str):
                continue      # (PX-R9 S6: a command whose name is not a string is skipped)
            command_id = int(item["command_id"])
            key = (str(item["command"]), command_id)      # (PX-R9 S6: restart-service N and release-retained-folder N are two commands)
            with self._command_lock:
                if key in self._command_results:
                    continue
                repeated = key in self._handled_commands
                if not repeated:
                    self._handled_commands[key] = None
                    while len(self._handled_commands) > HANDLED_KEPT:
                        del self._handled_commands[next(iter(self._handled_commands))]
            if repeated:
                if key[0] == "release-retained-folder":      # (PX-R9 S2: a repeated release is answered from what the worker already did, never run again; no report is forced)
                    self._answer_repeated_release(command_id)
                continue
            threading.Thread(target=self._run_command, args=(dict(item),), name=f"worker-command-{command_id}", daemon=True).start()

    def _answer_repeated_release(self, command_id: int) -> None:
        guard = getattr(self, "space_guard", None)
        known = guard.release_outcome(command_id) if guard is not None and hasattr(guard, "release_outcome") else None
        if known is None:
            return      # (still running its first time: its own thread reports it)
        key = ("release-retained-folder", command_id)
        result = {"command_id": command_id, "job_id": str(known.get("job_id", ""))[:120], "command": key[0]} \
            | {name: value for name, value in known.items() if name in ("outcome", "detail", "released_at")} | {"detail": str(known.get("detail", ""))[:190]}
        with self._command_lock:
            self._command_results.setdefault(key, result)

    def _run_command(self, command: dict[str, Any]) -> None:
        command_id = int(command["command_id"])
        if command.get("command") == "release-retained-folder":
            result = self._release_retained(command)
        elif command.get("command") == FORGET_COMMAND:
            result = self._forget_projects(command)
        elif command.get("command") == REMOVE_COPY_COMMAND:
            valid = command.get("valid_for_seconds")
            outcome, detail = ("refused", "the request has expired, so nothing was removed") if not isinstance(valid, int) or isinstance(valid, bool) or valid < 1 \
                else remove_folder_copy(self, command.get("job_id"), command.get("manifest_digest"))      # (RC-F2b)
            result = {"command_id": command_id, "job_id": str(command.get("job_id") or "")[:120], "outcome": outcome, "detail": detail}
        elif self.services is None:
            result = {"command_id": command_id, "outcome": "refused", "detail": "this machine has no list of restartable model services, so nothing was run"}
        else:
            busy = {str(job.grant.get("endpoint")) for job in self.active_jobs()}
            try:
                result = self.services.restart(command, busy_endpoints=busy)
            except Exception as exc:  # noqa: BLE001
                LOG.exception("a command failed")
                result = {"command_id": command_id, "outcome": "failed", "detail": f"the worker could not run the command ({type(exc).__name__})"}
        result = dict(result, command=str(command.get("command"))[:60])      # (PX-R9 B1-a: every result names its command, so results with one command_id are told apart by (command, command_id))
        with self._command_lock:
            self._command_results[(str(command.get("command")), command_id)] = result
        try:
            self.report_once()           # the controller is waiting for the result: tell it now rather than at the next report
            if not self.stopping.wait(COMMAND_FOLLOW_UP_SECONDS):
                self.report_once()       # ... and again a few seconds later: the controller wants a report that comes *after* the result, showing the endpoint as it is now
        except Exception:  # noqa: BLE001
            LOG.exception("the report after a command failed")

    def _forget_projects(self, command: dict[str, Any]) -> dict[str, Any]:
        """PX-11 W3 (D9 r1): the controller's audited "forget the project copies on this machine" (claim C7(e)).  ``params.repository_ids`` is a list of up to 64 repository ids, or null for every project;
        anything else is refused and nothing is deleted.  The named stores (and their snapshots) are deleted, or, while a running job still references one, retired (never advertised or used for a
        new job, deleted by the next cap pass once the job ends).  Idempotent, so a repeated command is harmless.  The answer lists the ids forgotten and the ids this machine still advertises.
        PX11-W3 S1: a project whose lock stays busy is tombstoned (never advertised or opened again; deleted by whoever takes its lock next) but is not yet deleted, and a named project can
        still hold a store made after the last listing: then the outcome is ``failed`` (not the terminal ``forgotten``) and ``remaining`` names them, so the command is sent again."""
        command_id = int(command["command_id"])
        out: dict[str, Any] = {"command_id": command_id}
        params = command.get("params")
        ids = params.get("repository_ids") if isinstance(params, dict) and "repository_ids" in params else False
        if ids is not None and not (isinstance(ids, list) and len(ids) <= 64 and all(isinstance(item, str) and 1 <= len(item) <= 128 for item in ids)):
            return out | {"outcome": "refused", "detail": "the request names no list of up to 64 repository ids (or null for all), so nothing was deleted"}
        try:
            done = self._cache().forget(ids, timeout=FORGET_LOCK_SECONDS)
            identity = self.cache_identity()
            remaining = [item["repository_id"] for item in self._cache().inventory(identity)] if identity is not None else []
        except Exception as exc:  # noqa: BLE001
            LOG.exception("forgetting the project copies failed")
            return out | {"outcome": "failed", "detail": f"the worker could not forget the project copies ({type(exc).__name__}); nothing is reported as forgotten"}
        forgotten = done["forgotten"]
        asked = None if ids is None else set(ids)
        late = sorted(item for item in set(remaining) if asked is None or item in asked)      # (a store for a named project made after the last listing)
        complete = not done["held"] and not late
        words = [f"{len(forgotten)} project cop{'y' if len(forgotten) == 1 else 'ies'} forgotten"]
        if done["pinned"]:
            words.append(f"{len(done['pinned'])} still used by a running job: not advertised or used again, deleted when it ends")
        if done["held"]:
            words.append(f"{len(done['held'])} busy: no longer advertised or used, not deleted yet")
        if done["unreadable"]:
            words.append(f"{len(done['unreadable'])} unreadable removed")
        if late:
            words.append(f"{len(late)} made while forgetting, still here")
        if not complete:
            words.append("not complete: send again")
        return out | {"outcome": "forgotten" if complete else "failed", "detail": "; ".join(words)[:190], "forgotten": sorted(set(forgotten) - set(done["unreadable"]))[:64],
                      "remaining": sorted(set(remaining) | set(done["held"]))[:64]}

    def _release_retained(self, command: dict[str, Any]) -> dict[str, Any]:
        """PX-R8 S5 / PX-R9 S2, S3, S5: the controller's audited per-folder release of ONE RETAINED folder (contract: results/px11-r9-contract.md).  A command this worker already
        decided is answered with that decision (never run again); then, refused and not executed: ``retained_at`` without ``retention_id`` (the old protocol),
        ``valid_for_seconds`` absent, not an integer or < 1 (expired), no folder, retention_id or person."""
        command_id = int(command["command_id"])
        job_id, retention_id, person = command.get("job_id"), command.get("retention_id"), command.get("requested_by")
        out: dict[str, Any] = {"command_id": command_id, "job_id": str(job_id or "")[:120]}
        guard = getattr(self, "space_guard", None)
        if not getattr(self, "stop_guard_enabled", True):
            return out | {"outcome": "refused", "detail": "the stop guard is off on this worker, so nothing was deleted"}
        if guard is None or not hasattr(guard, "release_retained"):
            return out | {"outcome": "refused", "detail": "this worker has no space guard, so nothing was deleted"}
        reason = command.get("reason") if isinstance(command.get("reason"), str) else ""
        by = f"admin:{person.strip()}" if isinstance(person, str) and person.strip() and len(person) <= 120 else ""
        try:
            guard.ensure_reconciled()
            known = guard.release_outcome(command_id)
            if known is None:
                valid = command.get("valid_for_seconds")
                refusal = None
                if "retained_at" in command and "retention_id" not in command:
                    refusal = OLD_PROTOCOL
                elif not isinstance(valid, int) or isinstance(valid, bool) or valid < 1:
                    refusal = REQUEST_EXPIRED
                elif not isinstance(job_id, str) or not valid_retention_id(retention_id) or not by:
                    refusal = "the release names no folder, retention_id or person, so nothing was deleted"
                if refusal is not None:
                    known = guard.refuse_command(command_id, str(job_id or ""), refusal, by=by, retention_id=retention_id, reason=reason)
                else:
                    known = guard.release_retained(str(job_id), by=by, via="controller", retention_id=retention_id, command_id=command_id, reason=reason[:300])
        except Exception as exc:  # noqa: BLE001
            LOG.exception("the release of a retained folder failed")
            return out | {"outcome": "failed", "detail": f"the worker could not run the release ({type(exc).__name__}); admission stays as it was"}
        return out | {key: value for key, value in known.items() if key in ("outcome", "detail", "released_at")} | {"detail": str(known.get("detail", ""))[:190]}

    def renew_if_due(self) -> None:
        if self.transport is not None:
            return           # an SSH machine has no certificate
        left = self.identity.seconds_until_expiry()
        if left is None or left > RENEW_BEFORE_SECONDS:
            return
        request = self.identity.make_request(renewal=True)
        try:
            answer = self.client().post_json(RENEW_PATH, {"certificate_request": request})
        except ControllerUnreachable:
            return
        if answer.status == 200:
            self.identity.store_certificate(answer.json()["certificate_pem"], renewed=True)
            LOG.info("this machine's certificate was renewed")
        else:
            code, message = answer.error()
            LOG.error("the certificate could not be renewed (%s): %s", code, message)

    def cleanup_old_jobs(self) -> None:
        """Working copies of finished jobs go after the retention period.  Work that is waiting to be handed over (recoverable, fenced) is never removed here."""
        cutoff = (datetime.now(UTC) - timedelta(days=self.config.retention_days)).isoformat(timespec="seconds")
        for row in self.ledger.query("SELECT job_id,runner_id FROM jobs WHERE state IN ('DONE','STOPPED','RELEASED','FAILED') AND updated_at < ?", (cutoff,)):
            directory = self.config.jobs_dir / row["job_id"]
            if directory.exists():
                import shutil
                shutil.rmtree(directory, ignore_errors=True)

    # Public names for cross-module callers (tests); the private names stay for existing callers.
    loops = _loops
