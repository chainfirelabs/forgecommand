"""One job on the worker: fetch what the controller sent, run the agent in the controller's own sandbox, and hand back evidence (Stage 18a, D-037, D-043).

Everything that runs the agent is the controller's own runtime pointed at the worker's ledger: the same supervisor, the same sandbox (network only to the declared model endpoint,
only the working copy writable), the same inference forwarder and the same result packet.  This module only does what the controller's dispatch does on its own machine - make the
working copy, write the agent's configuration, start the supervisor, wait - and then delivers the outcome over the protocol:

* a finished result: the agent's own result packet, plus (when it changed files) one commit from the base as a bundle, then the result description;
* a stop (cancel, interrupt, or the worker fencing itself after losing the controller): the agent is stopped, whatever it had done is kept as partial work in the working copy, and
  the controller is told with a proof;
* a hand-over (``recover``): partial work uploaded as a bundle, which the controller keeps as quarantined evidence and never applies; the worker lets go of its copy only when the
  controller says ``release``.

A worker never destroys the only copy of a result: its working copy stays until the controller has confirmed it holds what was sent.
"""
from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import json
import logging
import os
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from ..database import utc_now
from ..errors import ConductorError
from ..packets import REPORTED_AGENT_TOOL_FIELD, validate_result_packet
from ..gitops import is_full_commit_sha
from ..security import redact_text
from ..runner_dirs import remove_runner_directory, runner_directory
from ..runtime.acp import (AGENT_VERSION_KEY, ACPProcessRunner, OMPACPLaunch, ProcessIdentity, RUNTIME_ADAPTER_ID, RuntimeRunStore, bind_run_configuration, process_absent,
                           process_identity, process_matches, publish_omp_acp_model_catalog, record_prepared_run, sha256 as acp_sha256, supervisor_configuration, write_omp_acp_configuration)
from ..runtime.agent_tool_store import AgentToolStore, AgentToolStoreError, StoredTool
from ..runtime.omp_natives import OmpNativesCache
from ..runtime.pod_only import build_launch as build_pod_only_launch, stop_every_other_process
from ..runtime.workspace_view import remove_view, view_directory
from ..worker_protocol import MAX_ARTIFACT_BYTES, MAX_DOCUMENT_BYTES, MAX_FOLDER_BYTES, MAX_INPUT_BUNDLE_BYTES, MAX_SKILLS_BYTES
from . import reflink
from .client import ACCESS_REMOVED_REASON, AccessRemovedByController, ControllerUnreachable, InputBusy
from .download_budget import DownloadWaitEnded
from .model_identity import default_observer
from .project_cache import RECORD_NAME, CacheContext, CacheHold, CacheIdentity, CacheMiss, ProjectCache, _read_json, _write_json_atomic
from .job_group import NO_CGROUP_NAMESPACE, NO_JOB_CGROUP, GroupUnreadable, agent_confined, remediation
from .space_guard import kill_process_tree
from .placement import MEMORY, STORAGE_NOT_MEMORY, WRITE_FAILED, PlacementError, memory_ready, place_snapshots
from .snapshots import SnapshotError, attach_tombstones, drop_everywhere, expected_of_folder, expected_of_packet, roots_of, take_acks
from .space_ledger import SpaceLedger, on_disk_bytes
from .workcopy import WorkCopy, WorkCopyError, skill_listing

LOG = logging.getLogger("forgecommand.worker")
START_SECONDS = 45
SUPERVISOR_LOG_TAIL_BYTES = 4096      # RC-S5f: the most of the supervisor log read when the agent does not start (its end)
SUPERVISOR_LOG_TAIL_LINES = 40      # RC-S5f: the most lines of that end that are logged
START_STATUS_REASON_CHARS = 300      # RC-S5g: the most characters of the run row's recorded reason that are logged when the agent does not start
STOP_SECONDS = 15
RETRY_SECONDS = (2, 5, 10, 20, 30)
#: PX-11 X2 (ECO-D-139): a single-job pod answered the controller's retryable 503 ``busy`` for an input asks again after a capped exponential wait (the first
#: ``POD_BUSY_FIRST_WAIT_SECONDS``, doubling, at most ``POD_BUSY_MAX_WAIT_SECONDS``, each scaled by a jitter in [0.5, 1)), for at most ``POD_BUSY_RETRY_SECONDS`` in all (and never past the
#: grant's accept window), then ends as a failed step.  An ordinary worker keeps today's uncharged re-offer at once.
POD_BUSY_FIRST_WAIT_SECONDS = 1.0
POD_BUSY_MAX_WAIT_SECONDS = 30.0
POD_BUSY_RETRY_SECONDS = 300.0
LAUNCHED_TOOL_FILE = "agent-tool-launched.json"      # in the job's folder: the triple of the stored copy this job launched
REBASE_FILE = "rebase.json"      # in the job's folder: the inputs/full requests (ids first, then grant 2), fsynced before they are used (FC-PX-11 r2-S4)
CACHE_GRANT_FIELDS = ("bundle_prerequisites", "input_generation", "accept_seconds")      # grant members only a controller that saw this worker's project_cache report sends
ESTIMATE_GRANT_FIELD = "workspace_estimate_default_bytes"      # FC-PX-11 S2b: an additive grant member (read with .get by the space ledger); a controller that sends it takes cause insufficient_space
SKILLS_CAUSE_GRANT_FIELD = "skills_cause_ok"      # RC-S4b: an additive grant member for a job staged with skills; a controller that sends it takes cause skills_mismatch
FOLDERS_CAUSE_GRANT_FIELD = "folders_cause_ok"      # RC-F3d: an additive grant member for a job staged with folders; a controller that sends it takes cause folders_mismatch
IDENTITY_KEYS = ("job_id", "kind", "dispatch_id", "runner_id", "attempt_id", "lease_id", "packet_sha256", "base_sha", "endpoint")      # what grant 2 must repeat from grant 1
MEMORY_FOLDERS_INPUT = "folders-input"      # (RC-F2l: a memory-only step's folders input, in <memory root>/<job_id>/ beside record.json and the g<n> trees, so every drop and sweep of the job removes it)
INPUT_CAPS = {"packet": MAX_ARTIFACT_BYTES["packet"], "bundle": MAX_INPUT_BUNDLE_BYTES, "documents": MAX_DOCUMENT_BYTES, "skills": MAX_SKILLS_BYTES, "folders": MAX_FOLDER_BYTES}


def input_cap(grant: dict[str, Any], name: str) -> int:
    """The most bytes this worker takes for one input: the fixed cap of INPUT_CAPS (the bundle's is 512 MiB, full and incremental alike; PX-11 W3 D6 is deferred, ECO-D-163).  The grant does not change it."""
    return INPUT_CAPS[name]


def boottime() -> float:
    """Seconds on a clock that keeps counting while the machine sleeps (a monotonic clock stops in suspend, which would let a woken worker believe it had only just lost contact)."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return time.clock_gettime(clock) if clock is not None else time.monotonic()


def log_supervisor_tail(job_id: str, path: Path) -> None:
    """RC-S5f: log at ERROR the end of the supervisor log of an agent that did not start, before the runner folder (and the log with it) is removed.  At most the last
    ``SUPERVISOR_LOG_TAIL_BYTES`` bytes, of which at most the last ``SUPERVISOR_LOG_TAIL_LINES`` lines, passed through ``redact_text``.  When the read starts past the beginning of the file, its first (partial) line is dropped, so a secret
    cut at that boundary is never logged as a fragment; a window with no newline logs as empty.  The file is opened without following a symbolic
    link and read only if it is a regular file; a missing, linked, special or unreadable log gives one line saying so.  Never raises."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            LOG.error("job %s: the agent did not start; its supervisor log is missing", job_id)
        elif exc.errno == errno.ELOOP:
            LOG.error("job %s: the agent did not start; its supervisor log is a symbolic link, so it was not followed", job_id)
        else:
            LOG.error("job %s: the agent did not start; its supervisor log could not be opened (%s)", job_id, type(exc).__name__)
        return
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            LOG.error("job %s: the agent did not start; its supervisor log is not a regular file, so it was not read", job_id)
            return
        offset = max(0, status.st_size - SUPERVISOR_LOG_TAIL_BYTES)
        os.lseek(descriptor, offset, os.SEEK_SET)
        data = b""
        while len(data) < SUPERVISOR_LOG_TAIL_BYTES:
            chunk = os.read(descriptor, SUPERVISOR_LOG_TAIL_BYTES - len(data))
            if not chunk:
                break
            data += chunk
    except (OSError, ValueError) as exc:
        LOG.error("job %s: the agent did not start; its supervisor log could not be read (%s)", job_id, type(exc).__name__)
        return
    finally:
        os.close(descriptor)
    if offset > 0:
        newline = data.find(b"\n")
        data = data[newline + 1:] if newline >= 0 else b""
    tail = "\n".join(data.decode("utf-8", errors="replace").splitlines()[-SUPERVISOR_LOG_TAIL_LINES:])
    if not tail.strip():
        LOG.error("job %s: the agent did not start; its supervisor log is empty", job_id)
        return
    LOG.error("job %s: the agent did not start; the end of the supervisor log follows:\n%s", job_id, redact_text(tail))


def _supervisor_end(returncode: int | None, timed_out: bool) -> str:
    if returncode is None:
        when = "at the deadline" if timed_out else "when the run row ended the wait"
        return f"the supervisor was still running {when} and the worker stopped it"
    if returncode < 0:
        try:
            name = signal.Signals(-returncode).name
        except ValueError:
            name = str(-returncode)
        return f"the supervisor was ended by signal {name} before the worker stopped it"
    return f"the supervisor exited with code {returncode} before the worker stopped it"


def _run_row_reason(row: Any) -> str:
    if row is None:
        return "no run row"
    if isinstance(row, Exception):
        return f"run row could not be read ({type(row).__name__})"
    try:
        state = " ".join(str(row["state"]).split())[:32]
        raw = row["evidence_json"]
    except Exception as exc:  # noqa: BLE001 - a row that cannot be read is said, never raised
        return f"run row could not be read ({type(exc).__name__})"
    try:
        evidence = json.loads(raw) if isinstance(raw, (str, bytes)) else None
    except ValueError:
        evidence = None
    reason = evidence.get("reason") if isinstance(evidence, dict) else None
    if reason is None or not str(reason).strip():
        return f"run row {state}, no recorded reason"
    return f"run row {state}, reason: " + " ".join(redact_text(str(reason)).split())[:START_STATUS_REASON_CHARS]


def log_start_status(job_id: str, returncode: int | None, timed_out: bool, waited: float, row: Any) -> None:
    """RC-S5g: log at ERROR, on one line, how the supervisor of an agent that did not start ended (``returncode`` is its ``poll()`` taken BEFORE the worker stopped it: a code, a
    signal, or ``None`` - still running, so the worker stopped it - at the deadline when ``timed_out``), the seconds waited, and the run row's state and recorded reason (read
    before the worker's own UPDATE overwrites it; passed through ``redact_text``, at most ``START_STATUS_REASON_CHARS`` characters).  Never raises."""
    try:
        LOG.error("job %s: the agent did not start; %s; waited %.1f s; %s", job_id, _supervisor_end(returncode, timed_out), waited, _run_row_reason(row))
    except Exception as exc:  # noqa: BLE001 - the start failure is reported whatever this line does
        LOG.error("job %s: the agent did not start; its exit status could not be described (%s)", job_id, type(exc).__name__)


class JobAborted(ConductorError):
    """The job ended before the agent ran (the controller no longer holds it, or the worker is stopping); nothing was started."""


def stop_notice_answer(reply: Any) -> tuple[bool, str]:
    """PX-R8 S8: (the controller has this stop notice, why not).  Only a 200 that is a first-time accept (``"stopped": true``) or the controller's duplicate answer to an identical
    repeated notice (``"duplicate": true``) counts; a 409 (a DIFFERENT notice for the same job, or a job already over) keeps the notice pending."""
    status = getattr(reply, "status", None)
    if status == 200:
        try:
            body = reply.json()
        except Exception:  # noqa: BLE001 - an answer that cannot be read is not an accept
            body = None
        if isinstance(body, dict) and (body.get("duplicate") is True or body.get("stopped") is True):
            return True, ""
        return False, "the controller answered 200 without accepting the stop notice"
    if status is None:
        return False, "the controller did not answer the stop notice"
    code = ""
    try:
        code, message = reply.error()
    except Exception:  # noqa: BLE001
        message = ""
    return False, f"the controller refused the stop notice ({status}{' ' + code if code else ''}: {str(message)[:120]})"


class WorkerStopping(ConductorError):
    """The worker process is being stopped.  Nothing is decided: the job's ledger row and its working copy stay exactly as they are, and the next start of the worker takes the job up
    from where it was."""


class JobFailed(ConductorError):
    """The job cannot run on this machine; the words are what the controller is told."""


class PrerequisiteFailed(JobFailed):
    """The job was accepted on an incremental bundle (the grant names ``bundle_prerequisites``) and this worker then could not make the job's repository or working copy from the project
    cache.  It is a failure of the machine's cache, not of the step: the stop notice carries ``cause: prerequisite`` so a controller that offered the cache does not charge the attempt."""


class ProcessIdentityRefused(PrerequisiteFailed):
    """PX-R9 S1 (ECO-D-148): this worker has no per-job cgroup identity and no CURRENT process-group opt-in names it, so the step is refused BEFORE its agent starts.  The stop
    notice carries ``cause: prerequisite`` (an uncharged release) and the reason's remediation text (``job_group.REMEDIATION``) as its words."""


class InsufficientSpace(JobFailed):
    """FC-PX-11 S2 (ECO-D-121): the job's inputs and workspace estimate do not fit in the free space above the floor less the other jobs' reservations.  The stop notice carries
    ``cause: insufficient_space`` (to a controller whose grant carried the estimate member) so the step is released uncharged."""


class JobExecution:
    snapshot_mounts: tuple[Any, ...] = ()      # (RC-F2: the GrantMount of each placed shared-folder copy, set by place_folders)

    def __init__(self, runner: Any, grant: dict[str, Any], *, resume: bool = False) -> None:
        self.runner = runner
        self.config = runner.config
        self.ledger = runner.ledger
        self.grant = grant
        self.job_id = str(grant["job_id"])
        self.kind = str(grant["kind"])
        self.runner_id = str(grant["runner_id"])
        self.base_sha = str(grant["base_sha"])
        self.directory = self.config.jobs_dir / self.job_id
        self.workcopy = WorkCopy(self.directory)
        self.lease_seconds = int(grant["lease_seconds"])
        self.state = "FETCHING"
        self.last_ok = boottime()
        self.attempt_id: str | None = grant.get("attempt_id")
        self.packet: dict[str, Any] = {}
        self.process: subprocess.Popen | None = None
        self.resume = resume
        self.stop_kind: str | None = None
        self.stop_requested = threading.Event()
        self.recover_requested = threading.Event()
        self.release_requested = threading.Event()
        self.finished = threading.Event()
        self.pending_acks: set[str] = set()
        self.shutdown_why: str | None = None      # (PX-R8 S3: the planned stop of the worker service stopped this job's agent)
        self.stop_acknowledged = False      # set when the controller accepted the stop notice and nothing is left to hand over: a stop command heard after that has nothing left to answer
        self._ack_lock = threading.Lock()      # (the heartbeat thread adds to pending_acks while the job thread records the accepted stop)
        self.uploaded_activity = 0
        self.transfers = 0               # bulk transfers of this job in flight (the worker does not wait for work while one runs)
        self.released = False
        self.end_evidence_taken = False      # the end-of-job byte evidence (workspace_exclusive_bytes_end) is taken once
        self.agent_configuration = False      # set only when the controller holding this lease said (in its accept answer) that this job's packet carries an agent configuration (FC-34.1)
        self.live_questions = False      # set only when the controller holding this lease said it can relay a live question (accept or heartbeat answer; FC-29 B-1)
        self.failed_before_running = False
        self.accepted = False      # (S2-FIX: set once the controller took the accept; a reservation refused after it ends the job as a failure, not an uncharged stop)
        self.space_refusal: str | None = None      # (S2-FIX: a resumed job whose re-reservation did not fit; its thread fails it before anything else)
        self.skills_mismatch = False      # (RC-S3b: the skills sent with the job could not be placed)
        self.folders_mismatch = False      # (RC-F3d: a folder copy sent with the job did not match its manifest)
        self.identity_refused = False      # (PX-R9 S1: refused before its agent started for want of per-job cgroup identity)
        self.space_stop: str | None = None      # (P2, ECO-D-133: the space guard's proof once it stopped this job's agent; the stop then goes the kept-work path, worker/space_guard.py)
        self.space_stop_confirmed = False
        self.space_stop_survivors: dict[int, str] = {}      # (P3 S4: the processes of the agent that outlived SIGKILL at the guard stop; the guard watches them, DEGRADED)
        self.space_released: str | None = None      # (P3 S1: the guard released this job's kept folder after the pressure interval; the job's own thread deletes it)
        validate_grant(grant, pod_only_allowed=getattr(runner, "pod_only", None) is not None)
        self.input_generation = int(grant.get("input_generation") or 1)      # (1, or 2 once the bundle was replaced by the full one: inputs/full)
        self._accept_deadline: float | None = None
        self.thread = threading.Thread(target=self._guarded, name=f"worker-job-{self.job_id[:24]}", daemon=True)

    # ---- control from the heartbeat thread
    def start(self) -> None:
        self.thread.start()

    def heartbeat_state(self) -> str:
        return {"FETCHING": "running", "STARTING": "running", "STOPPED_UNDELIVERED": "holding", "RUNNING": "running", "DELIVERING": "finishing", "STOPPING": "stopping", "FENCED": "fenced", "STOPPED": "holding", "RECOVERABLE": "holding",
                "DONE": "holding", "FAILED": "holding"}.get(self.state, "running")

    def needs_heartbeat(self) -> bool:
        """A job is heartbeated while it runs, while it delivers, while it is fenced and while its partial work waits to be released."""
        return self.state in ("FETCHING", "STARTING", "RUNNING", "DELIVERING", "STOPPING", "FENCED", "RECOVERABLE", "STOPPED_UNDELIVERED") or bool(self.pending_acks)

    def alive(self) -> bool:
        return self.thread.is_alive() and not self.finished.is_set()

    def request_stop(self, kind: str) -> None:
        """Ask the job to stop its agent: ``cancel`` and ``interrupt`` come from the controller, ``fence`` is the worker's own decision after losing contact."""
        if self.stop_kind is None or (self.stop_kind == "fence" and kind in ("cancel", "interrupt")):
            self.stop_kind = kind
        self.stop_requested.set()

    def guardable(self) -> bool:
        """P2: the space guard measures, and may stop, a step whose agent is starting or running (never a machine test, a pod's single job, or a job it already stopped)."""
        return self._space_ledger() is not None and self.state in ("STARTING", "RUNNING") and self.space_stop is None and not self.finished.is_set()

    def stop_for_space(self, proof: str) -> bool:
        """P2 (ECO-D-133), called by the space guard's thread: mark the stop (the job's own thread then reports it on the kept-work path), stop every process of the agent and confirm them
        gone (``kill_process_tree``, at most ``GUARD_KILL_GRACE_SECONDS``), and give the reservation back.  True when every process is confirmed gone; otherwise the survivors are in
        ``space_stop_survivors`` and the guard puts the worker in DEGRADED (P3 S4) until they are gone."""
        self.space_stop = proof
        self.stop_requested.set()
        survivors: dict[int, str] = {}
        groups = getattr(self.runner, "job_groups", None)
        folder = groups.folder(self.job_id) if groups is not None else None      # (PX-R7: the job's cgroup, made before its supervisor started: every member, setsid or not)
        self.space_stop_confirmed = kill_process_tree(self._agent_roots(), survivors=survivors, **({"cgroup": folder} if folder is not None and folder.exists() else {}))
        self.space_stop_survivors = survivors
        self._release_space()
        return self.space_stop_confirmed

    def release_for_space(self, why: str) -> None:
        """P3 S1 (ECO-D-138), called by the space guard's thread once the pressure outlasted ``PRESSURE_RELEASE_SECONDS`` after this job's stop: the kept folder is released (deleted) by
        the job's own thread, exactly as a controller ``release`` would; worker recovery wins over partial-work preservation.  The guard tells the controller in the health report."""
        self.space_released = why
        self.release_requested.set()

    def agent_roots(self) -> list[int]:
        """PX11-R6 S1: the agent's roots, recorded with their start ticks in the space guard's stop intent before the signal."""
        return self._agent_roots()

    def _agent_roots(self) -> list[int]:
        """The supervisor of this job's agent: the process this worker started, and the one its run row names (after a restart), each only while it is that same process."""
        roots: set[int] = set()
        if self.process is not None and self.process.poll() is None:
            roots.add(self.process.pid)
        try:
            row = self._run_row()
        except Exception:  # noqa: BLE001 - a ledger that cannot be read leaves the process this worker started
            row = None
        if row is not None and isinstance(row["pid"], int) and row["boot_id"] and row["process_start_ticks"] and process_matches(int(row["pid"]), row["boot_id"], row["process_start_ticks"]):
            roots.add(int(row["pid"]))
        return sorted(roots)

    def _space_critical(self) -> bool:
        space = self._space_ledger()
        return space is not None and space.pressure() is not None

    def apply_commands(self, commands: list[dict[str, Any]]) -> None:
        for item in commands:
            name = str(item.get("command"))
            if name == "release" and self.retained_release_refusal() is not None:
                continue      # (PX-R8 ruling: never acknowledged, so the controller never records the folder as released; the folder stays until the audited per-folder release)
            with self._ack_lock:
                if name in ("cancel", "interrupt") and (self.stop_acknowledged or self.state == "STOPPED"):
                    continue      # (a stop that was already carried out and told to the controller: its stop notice was the acknowledgement, and answering again would only start a heartbeat for a job with nothing left to say)
                self.pending_acks.add(name)
            if name in ("cancel", "interrupt"):
                self.request_stop(name)
            elif name == "recover":
                self.recover_requested.set()
                self.stop_requested.set()
            elif name == "release":
                self.release_requested.set()

    def note(self, state: str, text: str = "") -> None:
        self.state = state
        try:
            with self.ledger.transaction() as connection:
                connection.execute("UPDATE jobs SET state=?,updated_at=?,note=? WHERE job_id=?", (state, utc_now(), text[:300], self.job_id))
        except Exception:  # noqa: BLE001 - a failing note never stops the job
            LOG.warning("worker ledger note failed job=%s", self.job_id)

    # ---- the job's life
    def _guarded(self) -> None:
        try:
            self._life()
        except WorkerStopping as exc:
            LOG.info("job %s: the worker is stopping; the job is left as it is (%s)", self.job_id, exc)
        except JobAborted as exc:
            LOG.info("job %s ended before it ran: %s", self.job_id, exc)
            self.note("RELEASED", str(exc))
            self._forget()
            if getattr(self.runner, "single_job", False):
                self.failed_before_running = True
                self._tell_controller_it_failed(str(exc))
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, ProcessIdentityRefused):
                LOG.warning("job %s refused before its agent started: %s", self.job_id, exc)      # (PX-R9: an expected refusal, no traceback)
            else:
                LOG.exception("job %s failed", self.job_id)
            try:
                self.fail_job(str(exc) if isinstance(exc, ConductorError) else f"the worker could not run the job ({type(exc).__name__})", prerequisite=isinstance(exc, PrerequisiteFailed),
                              insufficient_space=isinstance(exc, InsufficientSpace))
            except WorkerStopping as stopping:
                LOG.info("job %s: the worker is stopping; the job is left as it is (%s)", self.job_id, stopping)
            except Exception:  # noqa: BLE001
                self.note("FAILED", "the worker could not report the failure")
        finally:
            self._release_space()      # (FC-PX-11 S2: whatever ended the thread, a crash included, the reservation goes back)
            self.finished.set()

    def _life(self) -> None:
        if not self.resume:
            self._fetch()
            self._prepare_and_start()
        else:
            self.packet = json.loads((self.directory / "run-packet.json").read_text(encoding="utf-8"))
            self.attempt_id = self.packet.get("attempt_id")
            if self.space_refusal is not None and self.state == "RUNNING":
                raise JobFailed(f"after the worker restarted, the job's working copy no longer fits above the free-space floor: {self.space_refusal}")
            if self.state in ("STARTING", "STOPPING", "FENCED", "RECOVERABLE", "STOPPED_UNDELIVERED"):
                # (an agent that was being started, or already stopped: it is stopped by its recorded identity before anything is cleaned up, and the controller's next answer says
                # whether to hand the work over or let it go)
                self.stop_kind = "fence"
                self.stop_requested.set()
            elif self.state == "DELIVERING":
                self.last_ok = boottime()
                self._deliver()
                return
        self.last_ok = boottime()
        if not self.stop_requested.is_set():
            self.note("RUNNING")
        self._monitor()
        if self.stop_requested.is_set() or self.state in ("STOPPING", "FENCED"):
            self._stopped_path()
            return
        self._deliver()

    # ---- fetching
    def _store_row(self) -> None:
        with self.ledger.transaction() as connection:
            connection.execute("INSERT OR IGNORE INTO jobs(job_id,kind,state,grant_json,attempt_id,runner_id,base_sha,started_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                               (self.job_id, self.kind, "FETCHING", json.dumps(self.grant, sort_keys=True), self.attempt_id, self.runner_id, self.base_sha, utc_now(), utc_now()))

    def boundary(self, name: str) -> None:
        """Named points of the pre-accept work where a test injects a crash (``rebase-id-persisted``, ``grant-persisted``, ``before-accept``); nothing in production sets it."""

    def download_inputs(self, client: Any, only: str | None = None) -> None:
        # (the grant's order is kept, but the folders input comes last: the packet, which says whether
        # the folders input must stay in memory, is then on disk before that decision)
        for item in sorted(self.grant["inputs"], key=lambda item: item["name"] == "folders"):
            if item["name"] not in INPUT_CAPS:
                raise JobAborted("the grant names an input this worker does not know")
            if only is not None and item["name"] != only:
                continue
            in_memory = item["name"] == "folders" and self._folders_memory_only()
            target = self._memory_folders_input(int(item["bytes"])) if in_memory else self.directory / "inputs" / item["name"]
            target.unlink(missing_ok=True)
            # FC-PX-11 S3: the budget key is the packet's repository once the packet is on disk; before that the job's own key, so unrelated jobs' packet fetches never queue behind one another
            # (the packet's hold is small: its stream credit is its granted size).
            pair = self._repository_id() or ("job-packet", self.job_id)
            self.transfers += 1
            received = False
            try:
                _download_one(self, client, item, target, pair)
                received = True
            except DownloadWaitEnded as exc:
                if self.runner.stopping.is_set():
                    raise WorkerStopping("the worker is stopping while an input waits for its repository's receive budget") from exc
                raise JobAborted(f"{exc}; the controller hands the job out again") from exc
            except AccessRemovedByController as exc:
                raise JobAborted(ACCESS_REMOVED_REASON) from exc
            except ControllerUnreachable as exc:
                raise JobAborted(f"an input could not be fetched ({exc}); the controller hands the job out again") from exc
            finally:
                self.transfers -= 1
                if in_memory and not received:
                    _drop_memory_input(target)

    def _folders_memory_only(self) -> bool:
        """RC-F2l: True when the packet lists a shared folder that must stay in memory.  A packet that cannot be read counts as memory-only (fail closed)."""
        packet = self.packet
        if not isinstance(packet, dict) or not packet:      # (before the accept the job has not loaded its packet yet: the one on disk is read)
            try:
                packet = json.loads((self.directory / "inputs" / "packet").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return True
        listed = packet.get("directory_snapshots") if isinstance(packet, dict) else None
        if not isinstance(listed, list):
            return not isinstance(packet, dict) or listed is not None
        return any(not isinstance(item, dict) or item.get("require_memory", False) is not False for item in listed)

    def _memory_folders_input(self, need: int | None) -> Path:
        """RC-F2l: the path of a memory-only step's ``folders`` input, inside this job's folder under the memory root, so the bytes never reach the jobs folder.  With
        ``need`` (the download), the memory folder must still be there, still tmpfs and have that much room, and the job's folder is made; otherwise the job fails
        with ``storage_not_memory`` before a byte is fetched."""
        root = next((root for root in roots_of(self.runner, self.config) if root.storage == MEMORY), None)
        if root is None or (need is not None and not memory_ready(root, need)):
            raise JobFailed(f"{STORAGE_NOT_MEMORY}: {PlacementError(STORAGE_NOT_MEMORY)}")
        folder = root.path(self.job_id)
        if need is not None:
            try:
                root.ensure()
                with contextlib.suppress(FileExistsError):
                    os.mkdir(folder, 0o700)
                if not stat.S_ISDIR(os.lstat(folder).st_mode):
                    raise OSError("the job's memory folder is not a folder")
            except (OSError, SnapshotError) as exc:
                raise JobFailed(f"{WRITE_FAILED}: {PlacementError(WRITE_FAILED)}") from exc
        return folder / MEMORY_FOLDERS_INPUT

    # PX-11 X2: the pod's busy backoff seams (tests replace them; production waits on the boot clock, ended early by a stop or a shutdown)
    busy_clock = staticmethod(boottime)
    busy_jitter = staticmethod(lambda: 0.5 + secrets.randbelow(1 << 20) / (2 << 20))

    @staticmethod
    def busy_wait(seconds: float, ended: Callable[[], bool]) -> bool:
        """Wait ``seconds``; True when ``ended`` became true first."""
        deadline = time.monotonic() + seconds
        while not ended():
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            time.sleep(min(0.2, left))
        return True

    def _repository_id(self) -> str | None:
        """The repository the packet names (FC-PX-11: the key of the receive budget an input download is held to); ``None`` until the packet itself has been fetched, which is the one download that cannot know it."""
        try:
            packet = json.loads((self.directory / "inputs" / "packet").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        repository_id = packet.get("repository_id") if isinstance(packet, dict) else None
        return repository_id if isinstance(repository_id, str) and repository_id else None

    def stop_waiting(self) -> bool:
        """A download waiting for its repository's receive budget gives up when the job is being stopped or the worker is shutting down."""
        return self.stop_requested.is_set() or self.runner.stopping.is_set()

    def _fetch(self) -> None:
        existed = os.path.lexists(self.directory)
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        groups = getattr(self.runner, "job_groups", None)
        if not existed and groups is not None and hasattr(groups, "note_folder"):
            groups.note_folder(self.job_id)      # (PX-R7 C2: this process made the folder; the space guard counts it as its own, never by a timestamp)
        (self.directory / "inputs").mkdir(mode=0o700, exist_ok=True)
        self._store_row()
        client = self.runner.client()
        self._start_accept_window()
        self._resume_rebase()      # (a restart in the middle of an inputs/full exchange: the stored request is sent again, or the stored grant 2 is taken up)
        self._reserve_space(inputs=True)
        self.download_inputs(client)
        packet = next(item for item in self.grant["inputs"] if item["name"] == "packet")
        if packet["sha256"] != self.grant["packet_sha256"]:
            raise JobAborted("the packet is not the one the grant described")
        self._reserve_space(inputs=False)      # (the inputs are on disk now, and the packet names the repository whose measured size, when known, gives the estimate)
        hold = self._cache_begin()      # (None, and nothing else done, unless this runner has a complete cache context: see cache_context)
        try:
            self.boundary("before-accept")
            if self._accept_deadline is not None and boottime() > self._accept_deadline:
                raise JobAborted("the accept window the controller stated has passed; the controller hands the job out again")
            accepted = client.post_json(f"/worker/v1/jobs/{self.job_id}/accept", {"inputs_verified": True})
            if accepted.status != 200:
                raise JobAborted("the controller no longer holds this job for this machine")
            self.accepted = True
            self._read_accept(accepted)
            if hold is not None:
                self._cache_clone(hold)
        finally:
            if hold is not None:
                hold.release()      # (F6: the project lock was held from the validation through the accept, the intent record, the clone and the pin)
        self.last_ok = boottime()
        self.note("FETCHING")

    def _space_ledger(self) -> SpaceLedger | None:
        """The runner's ledger for a step; none for a machine test (no project checkout), a single-job pod (its storage is sized by the cluster for this one step) or a runner without one."""
        space = getattr(self.runner, "space", None)
        return space if isinstance(space, SpaceLedger) and self.kind == "STEP" and not getattr(self.runner, "single_job", False) else None

    def _reserve_space(self, *, inputs: bool, only: str | None = None) -> None:
        """FC-PX-11 S2: reserve (granted input bytes while they are still to come; ``only`` one of them) + the workspace estimate, or refuse the job: ``InsufficientSpace`` (an uncharged stop)
        before the accept, a plain ``JobFailed`` (the mid-job failure path) after it."""
        space = self._space_ledger()
        if space is None:
            return
        coming = sum(int(item["bytes"]) for item in self.grant["inputs"] if only is None or item["name"] == only) if inputs else 0
        refusal = space.reserve(self.job_id, coming + space.estimate(self.grant, self._repository_id()), self.config.jobs_dir)
        if refusal is not None:
            raise (JobFailed if self.accepted else InsufficientSpace)(f"insufficient space: {refusal}")

    def reserve_on_resume(self) -> None:
        """S2-FIX (ECO-D-121): after a restart, before the worker takes new work, a job that resumes holds its on-disk size or its estimate (the larger).  A job whose fetch runs again
        reserves as a new one does (its fetch reserves again and refuses it uncharged).  Bytes that do not fit are held all the same; a RUNNING job is then failed by its thread."""
        space = self._space_ledger()
        if space is None:
            return
        if not self.resume:
            refusal = space.reserve(self.job_id, sum(int(item["bytes"]) for item in self.grant["inputs"]) + space.estimate(self.grant, self._repository_id()), self.config.jobs_dir)
            if refusal is not None:
                LOG.warning("job %s: after the restart its inputs do not fit (%s); its fetch refuses it", self.job_id, refusal)
            return
        needed = max(on_disk_bytes(self.directory), space.estimate(self.grant, self._repository_id()))
        self.space_refusal = space.reserve(self.job_id, needed, self.config.jobs_dir)
        if self.space_refusal is not None:
            space.hold(self.job_id, needed)
            LOG.warning("job %s: after the restart it does not fit above the free-space floor (%s)", self.job_id, self.space_refusal)

    def _release_space(self) -> None:
        space = getattr(self.runner, "space", None)
        if isinstance(space, SpaceLedger):
            space.release(self.job_id)

    def _start_accept_window(self) -> None:
        """The grant states the pre-accept allowance (600 s plus 1 s per MiB of the bundle); the window runs from now, and an accept after it is not sent."""
        seconds = self.grant.get("accept_seconds")
        self._accept_deadline = boottime() + int(seconds) if isinstance(seconds, int) and not isinstance(seconds, bool) else None

    # ---- the project cache (FC-PX-11; used only when the runner offers a complete context, which none does yet)
    def cache_context(self) -> CacheContext | None:
        identity_of = getattr(self.runner, "cache_identity", None)
        identity = identity_of() if callable(identity_of) else None
        if not isinstance(identity, CacheIdentity):
            return None
        repository_id = self._repository_id()
        if repository_id is None:
            return None
        context = identity.context(repository_id, "sha256" if len(self.base_sha) == 64 else "sha1")
        return context if context.valid() else None

    def _project_cache(self) -> ProjectCache:
        shared = getattr(self.runner, "project_cache", None)
        cache = shared if isinstance(shared, ProjectCache) else ProjectCache(self.config.root, self.config.jobs_dir, self.workcopy.git)
        cap = getattr(self.runner, "cache_cap_bytes", None)
        cache.cap_bytes = cap if isinstance(cap, int) and not isinstance(cap, bool) else None      # (the controller's cap; the cache's own housekeeping reads it)
        return cache

    def _workspace_mode(self) -> str:
        """``reflink`` or ``full`` for this worker's root (FC-PX-11 4a): probed once at start and again when the root changes; kept on the runner."""
        return reflink.workspace_mode(self.runner, self.config.root, self.config.jobs_dir)

    def _cache_begin(self) -> CacheHold | None:
        context = self.cache_context()
        if context is None:
            return None
        try:
            cache = self._project_cache()
            hold = cache.begin(context, self.directory, self.directory / "inputs" / "bundle", self.base_sha, list(self.grant.get("bundle_prerequisites") or []), workspace_mode=self._workspace_mode())
            if hold is None:
                cache.record_workspace_mode(self.directory, reflink.FULL)
            return hold
        except CacheMiss as miss:
            return self._after_miss(miss)
        except WorkCopyError as exc:
            if self.grant.get("bundle_prerequisites") or self.input_generation >= 2:
                # a bundle that does not match its grant: with prerequisites it is a miss; a refused grant 2 is a second miss (it is not one a full bundle's refusal can be told apart from)
                return self._after_miss(CacheMiss(str(exc), reason="bundle_refused"))
            # a FULL bundle the cache refused is wrong, not a miss: the job is accepted and today's WorkCopy.prepare refuses it with today's words and failure
            LOG.warning("job %s: the project cache refused the base bundle (%s); the job takes the full path", self.job_id, exc)
            return None

    def _after_miss(self, miss: CacheMiss) -> CacheHold | None:
        """The first miss asks for the full bundle and starts again with grant 2; a miss on grant 2 is the second one: the job is released, never accepted."""
        if self.input_generation >= 2:
            self._second_miss(str(miss))
        self.request_full_inputs_after_cache_miss(miss)
        if self.input_generation < 2:
            raise JobAborted(str(miss))      # (the request did not bring grant 2: the job is let go before it is accepted)
        return self._cache_begin()

    # ---- inputs/full (FC-PX-11 D4, r2-S4): one rebase request per job, idempotent on its id, persisted before it is sent
    def _rebase_state(self) -> dict[str, Any]:
        return _read_json(self.directory / REBASE_FILE) or {}

    def _save_rebase_state(self, state: dict[str, Any]) -> None:
        _write_json_atomic(self.directory / REBASE_FILE, state)

    @staticmethod
    def _request_of(value: Any) -> Any:
        ok = isinstance(value, dict) and isinstance(value.get("request_id"), str) and len(value["request_id"]) == 32 and value.get("input_generation") in (1, 2)
        return value if ok else None

    def _resume_rebase(self) -> None:
        state = self._rebase_state()
        if self._request_of(state.get("second")):
            self._second_miss("the worker restarted while the second request was being sent")      # (the same id again; always ends the job)
        stored = state.get("grant")
        if isinstance(stored, dict):
            try:
                if int(stored.get("input_generation") or 1) > self.input_generation:
                    self._adopt_rebase_grant(stored)
            except (JobFailed, ValueError, TypeError, KeyError):
                self._second_miss("the stored grant 2 did not pass its own validation")
        elif self._request_of(state.get("first")):
            self._finish_rebase(state)      # (the id was stored and no grant: the same id is sent again)

    def request_full_inputs_after_cache_miss(self, miss: CacheMiss) -> None:
        """A cache miss before accept asks the controller for the full bundle once and takes up grant 2 (the full bundle, downloaded here).  The request id is made and fsynced before the POST,
        so a restart sends the same id.  Returns with ``self.input_generation == 2`` or raises (JobAborted: the job is released before accept and not charged)."""
        LOG.info("job %s: the project cache cannot serve the incremental bundle (%s); the full project is requested", self.job_id, miss)
        state = self._rebase_state()
        if not self._request_of(state.get("first")):
            state = {"first": {"request_id": secrets.token_hex(16), "input_generation": self.input_generation}}
            self._save_rebase_state(state)
        self.boundary("rebase-id-persisted")
        self._finish_rebase(state)
        self._reserve_space(inputs=True, only="bundle")      # (S2-FIX: grant 2's full bundle is reserved in the same ledger before it is downloaded)
        self.download_inputs(self.runner.client(), only="bundle")
        self._reserve_space(inputs=False)      # (the full bundle is on disk now: the estimate only, as after the first downloads)

    def post_rebase(self, request: dict[str, Any]) -> Any:
        client = self.runner.client()
        body = {"input_generation": request["input_generation"], "rebase_request_id": request["request_id"]}
        for delay in (0, *RETRY_SECONDS):
            if delay and self.runner.stopping.wait(delay):
                raise WorkerStopping("the worker is stopping while the full project is requested")
            try:
                return client.post_json(f"/worker/v1/jobs/{self.job_id}/inputs/full", body)
            except ControllerUnreachable:
                continue      # (a lost response: the same id is sent again, and the controller answers the same grant 2)
        raise JobAborted("the controller could not be reached to send the full project; the controller hands the job out again")

    def _finish_rebase(self, state: dict[str, Any]) -> None:
        answer = self.post_rebase(state["first"])
        if answer.status != 200:
            code = ""
            try:
                code = answer.error()[0]
            except (ConductorError, ValueError, AttributeError):
                pass
            raise JobAborted(f"the controller did not send the full project ({answer.status} {code}); it hands the job out again".replace("  ", " "))
        try:
            body = answer.json()
            grant = body.get("grant") if body.get("schema_version") == "1.0" else None
            if not isinstance(grant, dict):
                raise JobFailed("the answer holds no grant")
            self._check_rebase_grant(grant)
        except (JobFailed, ConductorError, ValueError, TypeError, KeyError, AttributeError) as exc:
            self._second_miss(f"the controller's grant 2 did not pass validation ({exc})")
        assert isinstance(grant, dict)
        state["grant"] = grant
        self._save_rebase_state(state)      # (fsynced before anything is downloaded)
        self.boundary("grant-persisted")
        self._adopt_rebase_grant(grant)

    def _check_rebase_grant(self, grant: dict[str, Any]) -> None:
        validate_grant(grant, pod_only_allowed=getattr(self.runner, "pod_only", None) is not None)
        if any(grant.get(key) != self.grant.get(key) for key in IDENTITY_KEYS):
            raise JobFailed("grant 2 is not for this job's lease")
        generation = grant.get("input_generation")
        if not isinstance(generation, int) or isinstance(generation, bool) or generation <= self.input_generation:
            raise JobFailed("grant 2 does not carry a higher generation")
        if grant.get("bundle_prerequisites"):
            raise JobFailed("grant 2 is not a full bundle")
        others = lambda item: {entry["name"]: entry for entry in item["inputs"] if entry["name"] != "bundle"}  # noqa: E731
        if others(grant) != others(self.grant) or not any(entry["name"] == "bundle" for entry in grant["inputs"]):
            raise JobFailed("grant 2 changes inputs other than the bundle")

    def _adopt_rebase_grant(self, grant: dict[str, Any]) -> None:
        self._check_rebase_grant(grant)
        self.grant = grant
        self.input_generation = int(grant["input_generation"])
        self.lease_seconds = int(grant["lease_seconds"])
        with self.ledger.transaction() as connection:
            connection.execute("UPDATE jobs SET grant_json=? WHERE job_id=?", (json.dumps(grant, sort_keys=True), self.job_id))
        self._start_accept_window()

    def _second_miss(self, why: str) -> None:
        """Grant 2 failed its own validation: one more request, with a new id, naming generation 2.  The controller releases the job uncharged; the job is never accepted."""
        state = self._rebase_state()
        second: dict[str, Any] = state.get("second") or {}
        if not self._request_of(second):
            second = {"request_id": secrets.token_hex(16), "input_generation": 2}
            state["second"] = second
            self._save_rebase_state(state)
        self.post_rebase(second)      # (whatever it answers: the job ends here)
        raise JobAborted(f"the full project did not work out either ({why}); the step is released before it was accepted and is not charged")

    def _cache_clone(self, hold: CacheHold) -> None:
        try:
            hold.clone_into(self.workcopy.store, self.base_sha)
        except WorkCopyError:
            if not self.grant.get("bundle_prerequisites"):
                LOG.warning("job %s: the project cache could not be cloned; the job takes the full path", self.job_id)
                return
            # r2 S1: after accept a cache error falls back, uncharged, to a store of the job's own objects.  An incremental bundle cannot be unpacked without the cache, so the validated
            # base is copied out of the cache store by a plain fetch (still under the lock); only when that fails too is the job failed (see the result's finding on charging).
            LOG.warning("job %s: the hard-linked clone failed; the job's repository is copied from the project cache instead", self.job_id)
            try:
                hold.copy_into(self.workcopy.store, self.base_sha)
            except WorkCopyError as exc:
                raise PrerequisiteFailed(str(exc)) from exc
        self.workcopy.from_cache = True
        self._materialize(hold)

    def _materialize(self, hold: CacheHold) -> None:
        """Reflink mode (FC-PX-11 4a, S6): the working copy is made from the validated snapshot now, while the project lock is still held, so no pass can evict the snapshot under the copy.  Any
        failure deletes ``work/`` and the snapshot (under the lock) and leaves today's full checkout to ``prepare``; the job is not charged.  Either way the job's cache record says which mode
        the job used."""
        cache, used = hold.cache, reflink.FULL
        if hold.snapshot is not None and self.workcopy.store.is_dir():
            if self.workcopy.materialize(hold.snapshot, self.base_sha, ioctl=cache.ioctl, hook=cache.copy_hook):
                used = reflink.REFLINK
            else:
                LOG.warning("job %s: the working copy could not be made from the project cache snapshot (%s); the snapshot is deleted and the job takes the full checkout", self.job_id,
                            self.workcopy.materialize_failure)
                hold.drop_snapshot()
        fields: dict[str, Any] | None = None
        if used == reflink.REFLINK:
            fields = self._workspace_evidence(cache, "workspace_exclusive_bytes_materialized", logical=True)      # (right after materialize returned True)
        try:
            cache.record_workspace_mode(self.directory, used, fields)
        except OSError:
            LOG.warning("job %s: the workspace mode could not be recorded", self.job_id)

    def after_prepare(self) -> None:
        """Full mode (no snapshot, or a fallback): the same evidence fields from the same counter, once the checkout exists.  A reflink job recorded them in ``_materialize`` already."""
        if not self.workcopy.materialized:
            self._record_workspace_evidence("workspace_exclusive_bytes_materialized", logical=True)

    def _workspace_evidence(self, cache: ProjectCache, exclusive_field: str, *, logical: bool = False) -> dict[str, Any]:
        """Evidence fields for ``cache-ref.json`` (FC-PX-11 4a physical accounting): the exclusive bytes of ``work/`` (FIEMAP, extents not shared) and, once, its logical bytes.  Any error gives
        ``None`` for the number; this never raises and never fails the job.  Nothing reads these as authority."""
        status: dict[str, Any] = {}
        try:
            found, exclusive = reflink.measure_workspace_bounded(self.workcopy.work, ioctl=cache.fiemap, max_seconds=reflink.MEASURE_MAX_SECONDS, status=status)      # (a killable helper: hand-over never waits past its bound)
        except Exception:  # noqa: BLE001 - evidence only
            found, exclusive = None, None
        fields: dict[str, Any] = {exclusive_field: exclusive}
        if status.get("incomplete"):
            fields["workspace_evidence_incomplete"] = True      # (the walk hit its entry or time budget, or its helper was killed at the hard bound; the numbers are partial or null)
        if logical:
            fields["workspace_logical_bytes"] = found
            space = self._space_ledger()
            if space is not None and not status.get("incomplete"):
                space.note_size(self._repository_id(), found)      # (FC-PX-11 S2: the next job of this repository estimates twice this checkout)
        return fields

    def _record_workspace_evidence(self, exclusive_field: str, *, logical: bool = False) -> None:
        if not (self.directory / RECORD_NAME).is_file():
            return      # (no record: nothing to merge into, and none is made here)
        try:
            cache = self._project_cache()
            cache.record_workspace_mode(self.directory, None, self._workspace_evidence(cache, exclusive_field, logical=logical))
        except Exception:  # noqa: BLE001
            LOG.warning("job %s: the workspace byte evidence could not be recorded", self.job_id)

    def record_end_evidence(self) -> None:
        """``workspace_exclusive_bytes_end``: taken once per job, after the result or partial bundle is made and before the job folder can be cleaned (``_deliver`` after its bundle, ``_hand_over``
        after the partial bundle, and ``cleanup_files`` for any path that reaches the clean-up without either)."""
        if self.end_evidence_taken or not self.workcopy.work.is_dir():
            return
        self.end_evidence_taken = True
        self._record_workspace_evidence("workspace_exclusive_bytes_end")

    def _read_accept(self, accepted: Any) -> None:
        """What the controller's accept answer offers: live questions (FC-29 B-1) and the honouring of an agent configuration (FC-34.1).  Each is set only by an answer that says so, so an
        older controller, which says neither, gets exactly the earlier behaviour."""
        try:
            body = accepted.json()
            self.live_questions = body.get("live_questions") is True
            self.agent_configuration = body.get("agent_configuration") is True
        except (ValueError, AttributeError, ControllerUnreachable):
            self.live_questions = self.agent_configuration = False

    def _require_offered_configuration(self, packet: dict[str, Any]) -> None:
        """A packet whose instructions this worker was not told to honour is not run (it would otherwise run without them, silently)."""
        manifest = packet.get("agent_configuration")
        shown = manifest.get("instructions") if isinstance(manifest, dict) else None
        if isinstance(shown, dict) and shown.get("text") and not self.agent_configuration:
            raise JobFailed("The step carries agent configuration instructions that the controller did not offer to this worker, so it was not run without them.")

    # ---- preparing and starting
    def _local_packet(self) -> dict[str, Any]:
        packet = json.loads((self.directory / "inputs" / "packet").read_text(encoding="utf-8"))
        if not isinstance(packet, dict) or packet.get("base_sha") != self.base_sha or packet.get("dispatch_id") != self.grant["dispatch_id"]:
            raise JobFailed("The job's packet does not belong to its grant, so it was not run.")
        # the result goes to a path of this machine; everything else is exactly what the controller sent
        packet["result_path"] = str(self.directory / "result" / "result.json")
        return packet

    def _process_identity_gate(self) -> None:
        """PX-R9 S1 (ECO-D-148): a step on a worker WITHOUT per-job cgroup identity runs only under a CURRENT process-group opt-in that names this worker.  Decided once, here, before
        the working copy is made and the agent starts; the revision it runs under is recorded in its ledger row.  Otherwise ``ProcessIdentityRefused`` (an uncharged release)."""
        if not getattr(self.runner, "stop_guard_enabled", True):
            return      # (PX-R9 B4, ECO-D-157: the runtime stop guard is off: no identity gate, the agent starts as before it)
        groups = getattr(self.runner, "job_groups", None)
        if groups is None or self._space_ledger() is None or getattr(groups, "mechanism", None) == "cgroup":
            return      # (a per-job cgroup worker, a machine test, a pod: not judged here)
        optin = getattr(self.runner, "process_group_optin", None)
        try:
            revision = optin.decide() if optin is not None else None
        except Exception:  # noqa: BLE001 - an opt-in that cannot be judged is none (fail closed)
            LOG.exception("job %s: the process-group opt-in could not be judged; the step is refused", self.job_id)
            revision = None
        with self.ledger.transaction() as connection:
            connection.execute("UPDATE jobs SET process_group_optin_revision=? WHERE job_id=?", (revision, self.job_id))
        if revision is None:
            self.identity_refused = True
            reason = NO_CGROUP_NAMESPACE if getattr(groups, "bound_reason", None) == NO_CGROUP_NAMESPACE else NO_JOB_CGROUP
            raise ProcessIdentityRefused(str(remediation(reason)))
        LOG.warning("job %s runs on process-group identity under the Admin's opt-in revision %s (this worker stays unqualified)", self.job_id, revision)

    def _prepare_and_start(self) -> None:
        self.note("STARTING", "preparing the working copy and starting the agent")
        self._process_identity_gate()
        self.packet = self._local_packet()
        self._refuse_shared_directories(self.packet)      # (FC-32.2: before the working copy is even prepared)
        self._require_offered_configuration(self.packet)
        self.attempt_id = str(self.packet["attempt_id"])
        endpoint = self.config.endpoint(str(self.grant["endpoint"]))
        template = self.packet.get("result_template") or {}
        if endpoint.model_identity != template.get("model_identity"):
            raise JobFailed("The model this machine serves is not the one this step was qualified for, so it was not run.")
        if not self.config.agent_executable:
            raise JobFailed("This machine has no agent program configured, so the step was not run.")
        (self.directory / "result").mkdir(mode=0o700, exist_ok=True)
        try:
            self.workcopy.prepare(self.directory / "inputs" / "bundle", self.base_sha)
            self.after_prepare()
            documents = self.directory / "inputs" / "documents"
            listing = ((self.packet.get("request_context") or {}).get("documents") or [])
            if not documents.is_file() and listing:
                raise JobFailed("The step lists reference documents this machine was not sent, so it was not run.")
            skills = self.directory / "inputs" / "skills"
            skill_files = skill_listing(self.packet.get("capabilities"))      # (RC-S2: the frozen listing, every path checked)
            if skill_files and not skills.is_file():
                raise JobFailed("The step lists skills this machine was not sent, so it was not run.")
            if skills.is_file() and not skill_files:
                raise JobFailed("This machine was sent skills the step does not list, so it was not run.")
            if skills.is_file():
                try:
                    sent = json.loads(skills.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    raise WorkCopyError("The skills sent with the job cannot be read, so the job was not run.") from exc
                try:
                    self.workcopy.place_skills(sent, skill_files, documents=json.loads(documents.read_text(encoding="utf-8")) if documents.is_file() else None,
                                               document_listing=listing)      # (one pass: the reference folder is made once)
                except WorkCopyError as exc:
                    self.skills_mismatch = True      # (RC-S3b: the stop notice says so, to a controller that takes the cause)
                    raise JobFailed(str(exc)) from exc
            elif documents.is_file():
                self.workcopy.place_documents(json.loads(documents.read_text(encoding="utf-8")), listing)
        except WorkCopyError as exc:
            if self.grant.get("bundle_prerequisites"):
                raise PrerequisiteFailed(str(exc)) from exc      # (an incremental bundle after accept: the repository could not be made from the project cache)
            raise JobFailed(str(exc)) from exc
        self.place_folders()      # (RC-F2: before the agent starts; a failure here reaches stop_agent, which drops what was written)
        (self.directory / "run-packet.json").write_text(json.dumps(self.packet, sort_keys=True), encoding="utf-8")
        os.chmod(self.directory / "run-packet.json", 0o600)
        self._start_agent(endpoint)
        self.note("RUNNING")

    def place_folders(self) -> tuple[Any, ...]:
        """RC-F2: place the shared-folder copies the packet lists from the ``folders`` input and keep their mounts in ``snapshot_mounts``.  The input and the listing must
        come together.  Any refusal fails the job with its reason code before the agent starts."""
        listed = self.packet.get("directory_snapshots") or []
        in_memory = bool(listed) and self._folders_memory_only()
        source = self._memory_folders_input(None) if in_memory else self.directory / "inputs" / "folders"
        if listed and not source.is_file():
            raise JobFailed("The step lists shared folders this machine was not sent, so it was not run.")
        if source.is_file() and not listed:
            raise JobFailed("This machine was sent shared folders the step does not list, so it was not run.")
        if not listed:
            return ()
        try:
            self.snapshot_mounts = place_snapshots(source, listed, job_id=self.job_id, roots=roots_of(self.runner, self.config))
        except PlacementError as exc:
            self.folders_mismatch = exc.mismatch      # (RC-F3d: the stop notice says so, to a controller that takes the cause; a write failure or a missing root does not)
            raise JobFailed(f"{exc.code}: {exc}") from exc
        finally:
            if in_memory:
                source.unlink(missing_ok=True)      # (RC-F2l: the placed tree is the copy; the received input is not kept in memory beside it)
        return self.snapshot_mounts

    def folder_options(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """RC-F2c: what the launch and the supervisor configuration take for the copies placed for this job: ``({"grants": mounts}, {"snapshot_roots": ..., "directory_grants": mounts})``.
        The roots come from this worker's own runner and configuration, never from the packet.  A job with no copies gets two empty dicts, so its launch is built as before.
        A pod has no sandbox program to mount anything, so it gets two empty dicts too: its agent reaches a copy only through the reader."""
        if not self.snapshot_mounts or getattr(self.runner, "pod_only", None) is not None:
            return {}, {}
        roots = [str(root.directory) for root in roots_of(self.runner, self.config)]
        return {"grants": self.snapshot_mounts}, {"snapshot_roots": roots, "directory_grants": self.snapshot_mounts}

    @staticmethod
    def _refuse_shared_directories(packet: dict[str, Any]) -> None:
        """FC-32.2: a worker service (and its pods) cannot bind a shared directory, and a step is never run without one it was given, so it is refused before anything is built."""
        if packet.get("directory_grants"):
            raise JobFailed("This step carries directories shared by the project, and a worker service cannot mount them, so the step was not run. Run it on the controller's own machine, or ask the project's owner to revoke the directory.")

    def _qualified_agent_tool(self, packet: dict[str, Any]) -> StoredTool:
        """FC-48d1a (decision D5): the one agent program this machine may run for the step: its own stored copy of the tool the controller named by hash.

        The step must name a qualified tool.  The copy is looked up by hash and used only if intact; a missing one is copied once from the configured program, and used only if those bytes are
        the named ones.  A changed or incomplete copy is never repaired here.  The configured program path is only a source."""
        named = ((packet.get("result_template") or {}).get("worker_configuration") or {}).get("agent_tool")
        sha256 = named.get("sha256") if isinstance(named, dict) else None
        version = named.get("version") if isinstance(named, dict) else None
        if not isinstance(sha256, str) or not sha256 or not isinstance(version, str) or not version:
            raise JobFailed("The controller sent no qualified agent tool with this step, so it was not run. Nothing was started; ask the controller's operator to qualify the agent tool and send the step again.")
        if named.get("adapter_id") != RUNTIME_ADAPTER_ID:
            raise JobFailed("The agent tool named for this step is not one this machine runs, so it was not run.")
        store = AgentToolStore(self.config.root)
        try:
            try:
                return dataclasses.replace(store.lookup(sha256), version=version)
            except AgentToolStoreError as exc:
                if exc.code != "AGENT_TOOL_COPY_MISSING":
                    raise
            stored = store.store(Path(str(self.config.agent_executable)), adapter_id=RUNTIME_ADAPTER_ID, version=version)
        except AgentToolStoreError as exc:
            raise JobFailed(f"{exc} The step was not run.") from exc
        if stored.sha256 != sha256:
            raise JobFailed("AGENT_TOOL_CANDIDATE_UNAVAILABLE: this machine's agent program is not the qualified one (its bytes differ from the tool the controller qualified), so the step was not run. "
                            "Next: install the qualified agent tool here, or qualify the one this machine has.")
        return dataclasses.replace(stored, version=version)

    def _record_launched_tool(self, tool: StoredTool) -> None:
        """FC-48d1b: write down which stored copy this job launches, in a file of the job's own folder (it survives a worker restart, so a resumed job still reports what ran)."""
        path = self.directory / LAUNCHED_TOOL_FILE
        path.write_text(json.dumps({"adapter_id": RUNTIME_ADAPTER_ID, "version": tool.version, "sha256": tool.sha256}, sort_keys=True), encoding="utf-8")
        os.chmod(path, 0o600)

    def _launched_tool(self) -> dict[str, str] | None:
        """The triple of the copy this job launched, or None when none was recorded (a job that never started the agent)."""
        try:
            recorded = json.loads((self.directory / LAUNCHED_TOOL_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        keys = ("adapter_id", "version", "sha256")
        if not isinstance(recorded, dict) or not all(isinstance(recorded.get(key), str) and recorded[key] for key in keys):
            return None
        return {key: recorded[key] for key in keys}

    def _start_agent(self, endpoint: Any) -> None:
        packet = self.packet
        self._refuse_shared_directories(packet)
        tool = self._qualified_agent_tool(packet)
        omp, version, tool_sha256 = tool.program, tool.version, tool.sha256
        self._record_launched_tool(tool)
        runtime_dir = self.config.root / "runtime"
        runtime_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        policy = self.config.policy()
        policy_options = {} if policy is None else {"policy": policy}
        runner_dir = runner_directory(self.config.root, self.runner_id)
        config_dir, state_dir = runner_dir / "config", runner_dir / "state"
        control_socket = runner_dir / "control.sock"
        view = view_directory(runtime_dir, self.runner_id)
        pod_only = getattr(self.runner, "pod_only", None)
        launch_folders, configuration_folders = self.folder_options()
        natives = None
        if pod_only is not None:
            # A lower trust level (D-045): this pod cannot give the agent a user namespace, so the agent runs without the worker's sandbox.  The cluster's network policy is then its
            # only network restriction.  The runtime path is reachable only with the attestation a single-job pod makes (runtime/pod_only.py).
            launch = build_pod_only_launch(
                pod_only, job_id=self.job_id, omp_executable=omp, worktree=self.workcopy.work, configuration_root=config_dir, state_dir=state_dir, model_identity=endpoint.model_identity,
                runtime_limit=int(packet["runtime_limit"]), read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"], workspace_view=view)
        else:
            natives = OmpNativesCache(runtime_dir=runtime_dir, omp_executable=omp).mount_for(self.runner_id, version)
            launch = OMPACPLaunch.build(
                omp_executable=omp, worktree=self.workcopy.work, configuration_root=config_dir, state_dir=state_dir, model_identity=endpoint.model_identity,
                runtime_limit=int(packet["runtime_limit"]), read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"], workspace_view=view, network="isolated",
                inference_url=endpoint.url, forwarder_socket=runner_dir / "inf.sock", natives_mount=natives, **launch_folders, **policy_options)
        token = secrets.token_bytes(32)
        record_prepared_run(self.ledger, runner_id=self.runner_id, task_id=str(packet["task_id"]), attempt_id=str(packet["attempt_id"]), dispatch_id=str(packet["dispatch_id"]),
                            configuration_digest=acp_sha256({"arguments": list(launch.arguments)}), control_socket_path=str(control_socket), token_digest=acp_sha256(token))
        runner_dir.mkdir(mode=0o700, exist_ok=False)
        os.chmod(runner_dir, 0o700)
        if natives is not None:
            natives.prepare(runner_dir)
        state_dir.mkdir(mode=0o700)
        descriptor = os.open(runner_dir / "token", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(descriptor, token)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        write_omp_acp_configuration(
            root=config_dir, model_identity=endpoint.model_identity, inference_url=endpoint.url, supports_developer_role=endpoint.supports_developer_role,
            supports_multiple_system_messages=endpoint.supports_multiple_system_messages, context_capacity=endpoint.context_capacity, max_output_tokens=endpoint.max_output_tokens,
            required_checks=packet["required_checks"], direct=pod_only is not None, agent_version=version, **policy_options)
        publish_omp_acp_model_catalog(configuration_root=config_dir, state_dir=state_dir)
        digest = acp_sha256({"arguments": list(launch.arguments), "models_sha256": acp_sha256((config_dir / "models.yml").read_bytes()),
                             "base_sha256": acp_sha256((config_dir / "base.yml").read_bytes()), AGENT_VERSION_KEY: version})
        bind_run_configuration(self.ledger, runner_id=self.runner_id, agent_version=version, configuration_digest=digest)
        body = supervisor_configuration(
            runner_id=self.runner_id, database=str(self.config.ledger_path), ledger="worker", token_path=str(runner_dir / "token"), control_socket_path=str(control_socket),
            worktree=str(self.workcopy.work), worker_identity=template_identity(packet, "worker_identity"), model_identity=endpoint.model_identity, agent_executable=str(omp),
            agent_version=version, launch=launch, task_packet=packet, agent_tool_sha256=tool_sha256,
            activity={"attempt_id": str(packet["attempt_id"]), "source": "remote"} if self.kind == "STEP" else None,
            pod_only_nonce_sha256=None if pod_only is None else pod_only.nonce_sha256, live_questions=self.live_questions,
            agent_configuration=self.agent_configuration, **configuration_folders)
        config_path = runner_dir / "supervisor.json"
        descriptor = os.open(config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(descriptor, json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        command = [sys.executable, "-P", "-m", "forgecommand.runtime.acp_supervisor", "--config", str(config_path)]
        groups = getattr(self.runner, "job_groups", None)
        if groups is not None and self._space_ledger() is not None and getattr(self.runner, "stop_guard_enabled", True):
            if getattr(groups, "mechanism", None) == "cgroup" and not agent_confined(launch.arguments):
                # PX-R8 S1 (ECO-D-146): an agent in a job group runs only in a cgroup namespace rooted at that group (bwrap --unshare-user --unshare-cgroup), or it could leave it
                raise JobFailed("The agent's sandbox on this machine would not keep it inside its job's process group, so the step was not run.")
            # PX-R7 (ECO-D-145): the job's process identity BEFORE its agent starts: the supervisor joins the job's own cgroup in a trampoline and only then is exec'd (the agent is
            # started by the supervisor, later).  No group, no step: a failed join ends the trampoline before the supervisor runs.
            try:
                command = groups.trampoline(groups.create(self.job_id), command)
            except (OSError, GroupUnreadable) as exc:
                raise JobFailed(f"The job's process identity could not be established on this machine ({type(exc).__name__}), so the step was not run.") from exc
        log = os.open(runner_dir / "supervisor.log", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        store = RuntimeRunStore(self.ledger)
        if not store.transition(self.runner_id, "PREPARED", "STARTING", evidence={"launch_intent": True}):
            os.close(log)
            raise JobFailed("The agent's run could not be recorded, so the step was not run.")
        try:
            self.process = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, close_fds=True,
                start_new_session=True, env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(Path(__file__).resolve().parents[2]), "PYTHONDONTWRITEBYTECODE": "1",
                                             **({} if pod_only is None else pod_only.supervisor_environment())})
        finally:
            os.close(log)
        identity = process_identity(self.process.pid)
        if identity is None or not store.bind_starting_process(self.runner_id, identity):
            self._kill_group()
            raise JobFailed("The agent's supervisor could not be identified, so the step was stopped.")
        started = time.monotonic()
        deadline = started + START_SECONDS
        timed_out = True
        while time.monotonic() < deadline:
            row = self._run_row()
            if row is not None and row["state"] == "RUNNING" and row["session_id"]:
                return
            if row is None or row["state"] in ("FAILED", "LOST", "EXITED") or self.process.poll() is not None:
                timed_out = False
                break
            time.sleep(0.1)
        waited = round(time.monotonic() - started, 1)
        returncode = self.process.poll()      # RC-S5g: before _kill_group, which changes it
        self._kill_group()
        try:
            row = self._run_row()      # RC-S5g: before the UPDATE below overwrites its evidence
        except Exception as exc:  # noqa: BLE001 - the status line is best effort; it says the row could not be read
            row = exc
        log_start_status(self.job_id, returncode, timed_out, waited, row)
        with self.ledger.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET state='FAILED',completed_at=?,evidence_json=? WHERE runner_id=? AND state IN ('PREPARED','STARTING','READY','RUNNING')",
                               (utc_now(), json.dumps({"reason": "the agent did not reach its running state", "runner_shutdown_proven": True}), self.runner_id))
        log_supervisor_tail(self.job_id, runner_dir / "supervisor.log")
        raise JobFailed("The agent did not start on this machine, so the step was not run.")

    def _kill_group(self) -> None:
        if self.process is not None and self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
                self.process.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                    self.process.wait(timeout=3)
                except Exception:  # noqa: BLE001
                    pass

    def _run_row(self) -> Any:
        rows = self.ledger.query("SELECT * FROM runtime_runs WHERE runner_id=?", (self.runner_id,))
        return rows[0] if rows else None

    # ---- watching
    def _monitor(self) -> None:
        while not self.stop_requested.is_set():
            row = self._run_row()
            if row is None:
                raise JobFailed("The agent's run is not in this worker's ledger.")
            if row["state"] in ("EXITED", "FAILED", "LOST"):
                return
            if self.process is not None and self.process.poll() is not None and row["state"] in ("STARTING", "READY", "RUNNING"):
                time.sleep(3.0)   # the supervisor writes its own end; give it a moment before calling the run lost
                row = self._run_row()
                if row is not None and row["state"] in ("STARTING", "READY", "RUNNING"):
                    with self.ledger.transaction() as connection:
                        connection.execute("UPDATE runtime_runs SET state='LOST',completed_at=?,evidence_json=? WHERE runner_id=? AND state IN ('STARTING','READY','RUNNING')",
                                           (utc_now(), json.dumps({"reason": "the supervisor ended without recording an end"}), self.runner_id))
                return
            if self.process is None and not _supervisor_alive(row):
                with self.ledger.transaction() as connection:
                    connection.execute("UPDATE runtime_runs SET state='LOST',completed_at=?,evidence_json=? WHERE runner_id=? AND state IN ('STARTING','READY','RUNNING')",
                                       (utc_now(), json.dumps({"reason": "the supervisor is gone (the worker restarted)"}), self.runner_id))
                return
            self.stop_requested.wait(1.0)

    def stop_agent(self) -> bool:
        """Stop the agent (see ``_stop_agent_process``), then remove the copies of shared folders it could read (RC-F2).  Every path that ends an agent passes through here or ``cleanup_files``."""
        try:
            return self._stop_agent_process()
        finally:
            self.drop_snapshots()

    def drop_snapshots(self) -> bool:
        """RC-F2: remove this job's copies of shared folders from every snapshot root, tombstones first.  Once per job; never raises (a copy that cannot be removed is swept at the next start)."""
        if getattr(self, "_snapshots_dropped", False):
            return True
        try:
            roots = roots_of(self.runner, self.config)
            expected = expected_of_packet(self.packet) or expected_of_folder(self.directory)
            self._snapshots_dropped = drop_everywhere(roots, self.job_id, expected)
        except Exception:  # noqa: BLE001
            LOG.warning("job %s: the copies of shared folders could not be removed; the next start removes them", self.job_id)
            return False
        return self._snapshots_dropped

    def _stop_agent_process(self) -> bool:
        """Stop the agent exactly as the controller stops a local one (an authenticated request to its supervisor, then proof that the process is gone).  True when it is proven stopped."""
        row = self._run_row()
        if row is None or row["state"] in ("EXITED", "FAILED", "LOST"):
            self._collect_supervisor()
            return self._terminals_stopped()
        runner_dir = runner_directory(self.config.root, self.runner_id)
        if isinstance(row["pid"], int) and row["boot_id"] and row["process_start_ticks"]:
            expected = ProcessIdentity(int(row["pid"]), str(row["boot_id"]), str(row["process_start_ticks"]))
            if process_identity(expected.pid) == expected:
                try:
                    token = (runner_dir / "token").read_bytes()
                    with self.ledger.transaction() as connection:
                        connection.execute("UPDATE runtime_runs SET state='CANCEL_REQUESTED' WHERE runner_id=? AND state IN ('PREPARED','STARTING','READY','RUNNING')", (self.runner_id,))
                    ACPProcessRunner.request_control(path=Path(str(row["control_socket_path"])), token=token, runner_id=self.runner_id, expected=expected, operation="cancel")
                except Exception as exc:  # noqa: BLE001
                    LOG.warning("job %s: the authenticated stop failed (%s); stopping the supervisor's process group", self.job_id, type(exc).__name__)
                    self._signal_group(expected)
                deadline = time.monotonic() + STOP_SECONDS
                while time.monotonic() < deadline and process_matches(expected.pid, expected.boot_id, expected.start_ticks):
                    if self.process is not None:
                        self.process.poll()
                    time.sleep(0.1)
                if process_matches(expected.pid, expected.boot_id, expected.start_ticks):
                    self._signal_group(expected, hard=True)
                    time.sleep(0.5)
            if self.process is not None:
                self.process.poll()
        with self.ledger.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET state='EXITED',completed_at=?,evidence_json=? WHERE runner_id=? AND state IN ('PREPARED','STARTING','READY','RUNNING','CANCEL_REQUESTED')",
                               (utc_now(), json.dumps({"reason": "stopped by this worker"}), self.runner_id))
            connection.execute("UPDATE terminal_operations SET state='KILLED',completed_at=?,termination_reason='the agent was stopped' WHERE runner_id=? AND state IN ('PREPARED','RUNNING')",
                               (utc_now(), self.runner_id))
        self._collect_supervisor()
        if getattr(self.runner, "pod_only", None) is not None and getattr(self.runner, "contain_processes", False):
            stop_every_other_process()          # (a pod-only agent can leave its process group; the pod is the only thing that contains it)
        row = self._run_row()
        return row is not None and (not isinstance(row["pid"], int) or process_absent(int(row["pid"])) or not process_matches(int(row["pid"]), row["boot_id"], row["process_start_ticks"]))

    def _collect_supervisor(self) -> None:
        """Collect the supervisor this job started once it is done, so it is not left as a zombie."""
        if self.process is not None:
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass

    @staticmethod
    def _signal_group(expected: ProcessIdentity, *, hard: bool = False) -> None:
        try:
            if process_identity(expected.pid) == expected:
                os.killpg(expected.pid, signal.SIGKILL if hard else signal.SIGTERM)
        except OSError:
            pass

    def _terminals_stopped(self) -> bool:
        return not self.ledger.query("SELECT 1 FROM terminal_operations WHERE runner_id=? AND state IN ('PREPARED','RUNNING') LIMIT 1", (self.runner_id,))

    # ---- the transport helper
    def _call(self, what: str, action: Callable[[], Any], *, give_up: Callable[[], bool] = lambda: False) -> Any:
        """Repeat a call to the controller until it answers (a worker never gives up on delivering evidence while it is running); the answer is returned whatever its status."""
        delay = 0
        while True:
            if self.runner.stopping.is_set():
                raise WorkerStopping(f"the worker is stopping before {what} was delivered; the work stays here")
            if give_up():
                raise JobAborted(f"{what} was not delivered")
            try:
                answer = action()
            except ControllerUnreachable:
                answer = None
            if answer is not None and answer.status not in (429, 500, 502, 503, 504):
                self.last_ok = boottime()
                return answer
            time.sleep(RETRY_SECONDS[min(delay, len(RETRY_SECONDS) - 1)])
            delay += 1

    def _upload(self, name: str, source: Path, digest: str) -> Any:
        def once() -> Any:
            self.transfers += 1
            try:
                return self.runner.client().upload(f"/worker/v1/jobs/{self.job_id}/artifacts/{name}", source, sha256=digest)
            finally:
                self.transfers -= 1
        return self._call(f"the {name}", once)

    def _end_identity(self) -> dict[str, Any] | None:
        """FC-43g: what this machine's model server shows now, observed after the agent has stopped.  It never blocks or fails the finish: no identity is sent when it cannot be built."""
        try:
            return default_observer().observe(self.config, self.config.endpoint(str(self.grant["endpoint"])))
        except Exception:  # noqa: BLE001
            return None

    # ---- delivering a result
    def _deliver(self) -> None:
        self.note("DELIVERING")
        result_path = Path(self.packet["result_path"])
        if not result_path.is_file():
            self.stop_agent()
            self._hand_over("failed", "the agent ended without publishing a result")
            return
        raw = result_path.read_bytes()
        if len(raw) > MAX_ARTIFACT_BYTES["packet"]:
            self._hand_over("failed", "the agent's result is larger than the controller takes")
            return
        try:
            result = json.loads(raw.decode("utf-8"))
            validate_result_packet(result)
        except (ValueError, ConductorError):
            self._hand_over("failed", "the agent's result is not a valid result packet")
            return
        # FC-48d1b: what this machine launched is reported by the worker service, never by the agent's own result: any such field the agent wrote is replaced.  It is evidence the controller
        # compares with the tool it named; it grants nothing.
        result.pop(REPORTED_AGENT_TOOL_FIELD, None)
        launched = self._launched_tool()
        if launched is not None:
            result[REPORTED_AGENT_TOOL_FIELD] = launched
        raw = json.dumps(result, sort_keys=True).encode("utf-8")
        if len(raw) > MAX_ARTIFACT_BYTES["packet"]:
            self._hand_over("failed", "the agent's result is larger than the controller takes")
            return
        if not self.stop_agent():
            self._hand_over("failed", "the agent could not be proven stopped, so its result is not delivered as a result")
            return
        changed = list(result.get("changed_files") or [])
        candidate_sha = tree_sha = bundle_digest = None
        bundle_bytes = None
        bundle_path = self.directory / "result" / "result.bundle"
        if result.get("status") == "SUCCESS" and changed:
            try:
                candidate_sha, tree_sha = self.workcopy.make_candidate(base_sha=self.base_sha, changed_files=changed, allowed_scope=self.packet["allowed_write_scope"],
                                                                       message=f"forgecommand candidate {self.attempt_id}")
                bundle_digest, bundle_bytes = self.workcopy.make_bundle(candidate_sha=candidate_sha, base_sha=self.base_sha, target=bundle_path)
            except (ConductorError, OSError) as exc:
                self._hand_over("failed", f"the working copy is not exactly the change the agent's result lists ({str(exc)[:200]})")
                return
        self.record_end_evidence()      # (the job-end point of the success path: the candidate and its bundle exist, the folder is not yet cleaned)
        self.runner.flush_activity(self)
        packet_digest = hashlib.sha256(raw).hexdigest()
        stored = self.directory / "result" / "packet.json"
        stored.write_bytes(raw)
        os.chmod(stored, 0o600)
        if self.recover_requested.is_set():
            self._hand_over("recovered", "the controller asked for the work as recovered evidence")
            return
        answer = self._upload("packet", stored, packet_digest)
        if answer.status == 409:
            self._hand_over("recovered", "the controller no longer holds this step")
            return
        if bundle_digest is not None:
            answer = self._upload("bundle", bundle_path, bundle_digest)
            if answer.status == 409:
                self._hand_over("recovered", "the controller no longer holds this step")
                return
        manifest = {
            "dispatch_id": self.grant["dispatch_id"], "source_runner_id": self.runner_id, "source_worktree_id": f"worktree-{self.attempt_id}", "packet_sha256": packet_digest,
            "packet_bytes": len(raw), "base_sha": self.base_sha, "object_format": self.workcopy.object_format(), "bundle_sha256": bundle_digest, "bundle_bytes": bundle_bytes,
            "candidate_sha": candidate_sha, "tree_sha": tree_sha}
        end_identity = self._end_identity()
        if end_identity is not None:
            manifest["end_identity"] = end_identity
        attach_tombstones(self.runner, self.job_id, manifest)      # (RC-F2: this job's unacknowledged copy-removal records)
        finished = self._call("the result description", lambda: self.runner.client().post_json(f"/worker/v1/jobs/{self.job_id}/finish", manifest))
        take_acks(self.runner, self.job_id, finished)
        if finished.status == 200:
            self.note("DONE", "the controller has the result")
            return
        if finished.status == 409:
            self._hand_over("recovered", "the controller no longer holds this step")
            return
        code, message = finished.error()
        self._hand_over("failed", f"the controller did not take the result ({code or finished.status}): {message[:160]}")

    # ---- stopping, fencing and handing over partial work
    def _stopped_path(self) -> None:
        if self.space_stop is not None:
            self.note("STOPPING", "space guard")
            proven = self.stop_agent()
            self._hand_over("failed", self.space_stop, proven=proven and self.space_stop_confirmed, insufficient_space=True, space_guard=True)
            return
        kind = self.stop_kind or ("recover" if self.recover_requested.is_set() else "cancel")
        self.note("STOPPING", kind)
        proven = self.stop_agent()
        if kind == "fence" and not self.recover_requested.is_set():
            self.note("FENCED", "stopped by this worker after losing contact; the working copy is kept")
            if getattr(self.runner, "single_job", False):
                return    # (a pod that lost the controller stops its agent and ends; its working storage goes with it, and the controller records the loss)
            while not (self.recover_requested.is_set() or self.release_requested.is_set() or self.runner.stopping.is_set()):
                self.recover_requested.wait(1.0)
            if self.release_requested.is_set() and not self.recover_requested.is_set():
                self._release()
                return
            if self.runner.stopping.is_set():
                return
        if self.stop_kind == "interrupt" and self.shutdown_why is not None:
            self._hand_over("interrupt", f"{self.shutdown_why}; the agent was stopped by the worker" if proven else f"{self.shutdown_why}; the agent could not be proven stopped", proven=proven)
        elif self.stop_kind in ("cancel", "interrupt"):
            self._hand_over(self.stop_kind, "the agent was stopped as the controller asked" if proven else "the controller asked for a stop but the agent could not be proven stopped", proven=proven)
        else:
            self._hand_over("recovered", "the agent was stopped; the controller asked for the work as recovered evidence", proven=proven)

    def _stop_cause(self, kind: str, prerequisite: bool, insufficient_space: bool = False) -> str | None:
        """``prerequisite`` for a failed job that was accepted on an incremental bundle, else None.  ``bundle_prerequisites`` is a grant member only a controller that offered this machine the
        project cache sends, and only such a controller's schema takes ``cause`` on a stop notice (the member is additional-properties-false: an older controller refuses it), so the cause
        is never sent without it.  Never with a stop the controller asked for, and never for a job that is not a step.  ``insufficient_space`` (FC-PX-11 S2) likewise only to a controller whose
        grant carried ``workspace_estimate_default_bytes`` (the member and the cause came together, ECO-D-121): an older controller is told a plain failure."""
        if kind != "failed" or (self.stop_requested.is_set() and self.space_stop is None) or self.kind != "STEP":
            return None
        if insufficient_space and ESTIMATE_GRANT_FIELD in self.grant:
            return "insufficient_space"
        if self.skills_mismatch and (ESTIMATE_GRANT_FIELD in self.grant or self.grant.get(SKILLS_CAUSE_GRANT_FIELD) is True):
            return "skills_mismatch"      # (RC-S3b: skills that could not be placed; only to a controller that sends the estimate member or skills_cause_ok, and so takes this cause)
        if self.folders_mismatch and self.grant.get(FOLDERS_CAUSE_GRANT_FIELD) is True:
            return "folders_mismatch"      # (RC-F3d: a folder copy that did not match its manifest; only to a controller that sends folders_cause_ok, and so takes this cause)
        if prerequisite and self.identity_refused and self._controller_takes_cause():
            return "prerequisite"      # (PX-R9 S1: the pre-execution refusal for want of per-job cgroup identity)
        return "prerequisite" if prerequisite and self.grant.get("bundle_prerequisites") else None

    def _controller_takes_cause(self) -> bool:
        """A controller whose stop-notice schema takes ``cause``: one that offered the project cache or the space estimate (grant members), or one that speaks the opt-in contract."""
        optin = getattr(self.runner, "process_group_optin", None)
        return ("bundle_prerequisites" in self.grant or ESTIMATE_GRANT_FIELD in self.grant or self.grant.get(SKILLS_CAUSE_GRANT_FIELD) is True
                or self.grant.get(FOLDERS_CAUSE_GRANT_FIELD) is True or bool(getattr(optin, "seen_member", False)))

    def _hand_over(self, kind: str, why: str, *, proven: bool = True, prerequisite: bool = False, insufficient_space: bool = False, space_guard: bool = False) -> None:
        """Keep what the agent did as partial work (one commit on the base inside the write scope), upload it, and say the agent is stopped.  P2 (ECO-D-133): no partial commit or bundle is
        made while the space guard holds the ledger under pressure, nor for a guard stop: the work stays in place (``_hand_over_kept``); a ``recovered`` hand-over waits for the pressure
        to clear."""
        self.stop_agent()
        if kind == "recovered" and self._space_critical() and not self._wait_for_space():
            return
        if space_guard or (self._space_critical() and self.workcopy.work.exists()):
            self._hand_over_kept(kind, why, proven=proven, insufficient_space=insufficient_space or space_guard)
            return
        partial = None
        unprepared = False      # (EXEC-04: "changes exist but could not be prepared" is not "nothing changed": the working copy is then the only copy and is kept)
        try:
            partial = self.workcopy.make_partial(base_sha=self.base_sha, allowed_scope=self.packet.get("allowed_write_scope") or [], message=f"forgecommand partial work {self.attempt_id}")
        except (ConductorError, OSError, subprocess.SubprocessError):
            # (a prerequisite refusal stops the job before the agent starts, and a job with no working copy has nothing of the agent's to keep)
            unprepared = not prerequisite and self.workcopy.work.exists()
            LOG.warning("job %s: partial work could not be prepared%s", self.job_id, "; the working copy is kept on this machine" if unprepared else "")
            if unprepared:
                why = why + "; the partial work could not be prepared and is kept on the worker machine"
        digest = None
        if partial is not None:
            target = self.directory / "result" / "partial.bundle"
            try:
                target.unlink(missing_ok=True)
                digest, _size = self.workcopy.make_bundle(candidate_sha=partial[0], base_sha=self.base_sha, target=target)
                answer = self._upload("partial", target, digest)
                if answer.status not in (200,):
                    digest = None
            except (ConductorError, OSError, subprocess.SubprocessError):
                digest = None
        self.record_end_evidence()      # (the job-end point of every stopped or failed path: the partial bundle exists, the folder is not yet cleaned)
        body: dict[str, Any] = {"proof": (why + ("" if proven else " (not proven)"))[:380], "kind": kind}
        cause = self._stop_cause(kind, prerequisite, insufficient_space)
        if cause is not None:
            body["cause"] = cause
        if digest is not None:
            body["partial_sha256"] = digest
            with self.ledger.transaction() as connection:
                connection.execute("UPDATE jobs SET partial_sha256=? WHERE job_id=?", (digest, self.job_id))
        attach_tombstones(self.runner, self.job_id, body)      # (RC-F2: this job's unacknowledged copy-removal records)
        reply = self._call("the stop notice", lambda: self.runner.client().post_json(f"/worker/v1/jobs/{self.job_id}/stopped", body))
        self.last_ok = boottime()
        if digest is None and partial is None and not unprepared and reply is not None and reply.status == 200:
            with self._ack_lock:
                self.stop_acknowledged = True      # (first, so a stop command heard from here on is not taken up again)
                self.pending_acks.difference_update({"cancel", "interrupt"})      # (the notice that the agent is stopped is the answer to a stop command: no heartbeat is needed for a stop with nothing to hand over)
        take_acks(self.runner, self.job_id, reply)
        if digest is None:
            # Nothing was handed over.  If there was partial work in the working copy, it is still only here, so it is kept (and not removed by the retention clean-up); a stop
            # with nothing to hand over is an ordinary STOPPED.
            self.note("STOPPED_UNDELIVERED" if partial is not None or unprepared else "STOPPED", why)
            return
        self.note("RECOVERABLE", "the controller holds a copy of the partial work only after it confirms the import; this machine keeps its own until then")
        if getattr(self.runner, "single_job", False):
            return        # (a pod ends with its step: the controller has the partial work it was sent, and the pod's own storage goes with the pod)
        while not self.release_requested.is_set() and not self.runner.stopping.is_set():
            self.release_requested.wait(1.0)
        if self.release_requested.is_set():
            self._release()
        return

    def _wait_for_space(self) -> bool:
        """True once the space guard's pressure has cleared; False when the controller released the job meanwhile (its folder is then removed) or the worker is stopping."""
        while self._space_critical():
            if self.release_requested.is_set():
                self._release()
                return False
            if self.runner.stopping.is_set():
                return False
            self.release_requested.wait(1.0)
        return True

    def _hand_over_kept(self, kind: str, why: str, *, proven: bool, insufficient_space: bool) -> None:
        """P2 (ECO-D-133): the stop notice WITHOUT a partial bundle, while space is critical.  Nothing large is written: the job's folder (``work/`` with the agent's partial changes, its
        inputs, its ledger row) stays exactly in place, state ``STOPPED_UNDELIVERED`` (heartbeated as holding; the retention clean-up never removes it).  Its reservation goes back.  Then
        ``release`` removes the folder, and ``recover`` (once the pressure has cleared) builds and hands over the partial bundle as ``recovered``."""
        self._release_space()
        body: dict[str, Any] = {"proof": (why + ("" if proven else " (not proven)"))[:380], "kind": kind}
        cause = self._stop_cause(kind, False, insufficient_space)
        if cause is not None:
            body["cause"] = cause
        attach_tombstones(self.runner, self.job_id, body)
        reply = self._call("the stop notice", lambda: self.runner.client().post_json(f"/worker/v1/jobs/{self.job_id}/stopped", body))
        take_acks(self.runner, self.job_id, reply)
        guard = getattr(self.runner, "space_guard", None)
        if self.space_stop is not None and guard is not None:
            answered, refusal = stop_notice_answer(reply)
            if answered:
                guard.note_reported(self.job_id)      # (PX-R7, R8 S8: a first-time accept or the controller's duplicate answer: a restart does not send it again)
            else:
                guard.note_notice_pending(self.job_id, refusal)      # (R8 S8: a 409 or any other answer keeps the notice pending, sent again after a restart, and the report says so)
        self.last_ok = boottime()
        self.note("STOPPED_UNDELIVERED", why)
        if getattr(self.runner, "single_job", False):
            return
        while not self.runner.stopping.is_set():
            if self.release_requested.is_set():
                self._release()
                return
            if self.recover_requested.is_set() and not self._space_critical():
                self._hand_over("recovered", "the agent was stopped while space was critical; the controller asked for the work as recovered evidence")
                return
            self.release_requested.wait(1.0)

    def retained_release_refusal(self) -> str | None:
        """PX-R8 ruling (ECO-D-146): the plain reason the job-level ``release`` is refused for this job, whose folder is RETAINED (or held) after the audited reset; None otherwise.
        Only the audited per-folder release (CLI ``space-guard-release`` or the controller's ``release-retained-folder``) deletes such a folder."""
        guard = getattr(self.runner, "space_guard", None)
        if guard is None or not hasattr(guard, "job_release_refusal"):
            return None
        try:
            return guard.job_release_refusal(self.job_id)
        except Exception:  # noqa: BLE001 - fail closed: a guard that cannot answer keeps the folder
            LOG.exception("job %s: the space guard could not say whether its folder is RETAINED; the release is refused", self.job_id)
            return "the space guard could not say whether this job's folder is RETAINED; the folder stays"

    def _release(self) -> None:
        """The controller confirmed it holds the work: now (and only now) this machine lets go of its copy."""
        if self.space_released is None and (refusal := self.retained_release_refusal()) is not None:
            self.release_requested.clear()      # (defence in depth: a RETAINED folder is never deleted on this path; the job keeps waiting as it was)
            LOG.warning("job %s: the folder is kept: %s", self.job_id, refusal)
            return
        self.released = True
        self.note("RELEASED", self.space_released[:300] if self.space_released else "released by the controller")
        self.cleanup_files()

    def cleanup_files(self) -> None:
        self.drop_snapshots()      # (RC-F2: a path that never ran an agent, a release, or the FETCHING restart)
        self.record_end_evidence()      # (a path that reached the clean-up without a bundle step; a no-op when the end evidence was already taken)
        self._release_space()
        runner_dir = runner_directory(self.config.root, self.runner_id)
        try:
            remove_view(view_directory(self.config.root / "runtime", self.runner_id))
        except Exception:  # noqa: BLE001
            pass
        try:
            if runner_dir.exists():
                remove_runner_directory(runner_dir, self.runner_id)
        except Exception:  # noqa: BLE001
            pass
        self.workcopy.remove()

    def _forget(self) -> None:
        self.cleanup_files()

    def _tell_controller_it_failed(self, why: str) -> None:
        """A pod's step that cannot run says so once, with the reason, so the controller does not wait for it (best effort: a pod that cannot reach the controller just ends)."""
        try:
            body = attach_tombstones(self.runner, self.job_id, {"proof": why[:380] or "the pod could not run the step", "kind": "failed"})
            take_acks(self.runner, self.job_id, self.runner.client().post_json(f"/worker/v1/jobs/{self.job_id}/stopped", body))
        except Exception:  # noqa: BLE001
            LOG.info("job %s: the controller could not be told why the step did not run", self.job_id)

    def fail_job(self, why: str, *, prerequisite: bool = False, insufficient_space: bool = False) -> None:
        """The job cannot run here: tell the controller the agent is not running (with the reason), keep any partial work, and stop."""
        if self.space_stop is not None:
            self._hand_over("failed", self.space_stop, proven=self.space_stop_confirmed, insufficient_space=True, space_guard=True)      # (P2: a start the space guard cut short)
            return
        if self.stop_requested.is_set() and self.stop_kind in ("cancel", "interrupt"):
            self._hand_over(self.stop_kind, why)
            return
        self.stop_agent() if self._run_row() is not None else None
        self._hand_over("failed", why, prerequisite=prerequisite, insufficient_space=insufficient_space)

    # Public names for cross-module callers (tests); the private names stay for existing callers.
    fetch = _fetch
    guarded = _guarded
    prepare_and_start = _prepare_and_start
    hand_over = _hand_over
    guarded_stop = _stopped_path
    reserve_space = _reserve_space
    workspace_evidence = _workspace_evidence


def validate_grant(grant: Any, *, pod_only_allowed: bool = False) -> dict[str, Any]:
    """A grant is the controller's word, but it becomes folder names and file names here, so it is checked against the protocol before anything is created."""
    from ..worker_protocol import ProtocolError, validate
    try:
        # (the three project-cache members are judged below, so a protocol schema that does not list them yet still takes a grant that carries them)
        validate("grant", {key: value for key, value in grant.items() if key not in (*CACHE_GRANT_FIELDS, ESTIMATE_GRANT_FIELD, SKILLS_CAUSE_GRANT_FIELD, FOLDERS_CAUSE_GRANT_FIELD)} if isinstance(grant, dict) else grant)
    except ProtocolError as exc:
        raise JobFailed(f"The controller sent a job this worker cannot read ({exc}), so it was not run.") from exc
    prerequisites, generation, seconds = grant.get("bundle_prerequisites", []), grant.get("input_generation", 1), grant.get("accept_seconds", 1)
    if (not isinstance(prerequisites, list) or len(prerequisites) > 4 or not all(is_full_commit_sha(item) for item in prerequisites) or generation not in (1, 2) or isinstance(generation, bool)
            or not isinstance(seconds, int) or isinstance(seconds, bool) or not 1 <= seconds <= 86400):
        raise JobFailed("The controller sent a job this worker cannot read (its project cache fields are not valid), so it was not run.")
    if grant.get("isolation") == "pod-only" and not pod_only_allowed:
        raise JobFailed("The controller sent a job for the pod-only runtime (no sandbox), which only a single-job pod may run, so it was not run.")
    if any(item["name"] not in INPUT_CAPS for item in grant["inputs"]):
        raise JobFailed("The controller sent a job with an input this worker does not know, so it was not run.")
    return grant


def template_identity(packet: dict[str, Any], key: str) -> str:
    return str((packet.get("result_template") or {})[key])


def _supervisor_alive(row: Any) -> bool:
    return isinstance(row["pid"], int) and bool(row["boot_id"]) and bool(row["process_start_ticks"]) and process_matches(int(row["pid"]), row["boot_id"], row["process_start_ticks"])


def _drop_memory_input(target: Path) -> None:
    """RC-F2l: a memory-only ``folders`` input that did not arrive whole is deleted, and so is the job's memory folder when nothing else is in it."""
    with contextlib.suppress(OSError):
        target.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        os.rmdir(target.parent)


def _download_one(job: Any, client: Any, item: dict[str, Any], target: Path, pair: Any) -> None:
    """One input of ``job`` (a module function: a test drives ``download_inputs`` on a stand-in job).  X2: a single-job pod answered ``InputBusy`` asks again with the capped exponential backoff (``POD_BUSY_*``); an ordinary worker, and every other error, is
    unchanged (``InputBusy`` is a ``ControllerUnreachable``: the uncharged re-offer)."""
    attempt, deadline = 0, None
    while True:
        try:
            client.download(f"/worker/v1/jobs/{job.job_id}/inputs/{item['name']}", target, expected_sha256=item["sha256"], expected_bytes=int(item["bytes"]), max_bytes=input_cap(job.grant, item["name"]),
                            pair=pair, cancel=job.stop_waiting)
            return
        except InputBusy as exc:
            if not getattr(job.runner, "single_job", False):
                raise
            now = getattr(job, "busy_clock", JobExecution.busy_clock)()
            if deadline is None:
                accept = getattr(job, "_accept_deadline", None)
                deadline = now + POD_BUSY_RETRY_SECONDS if accept is None else min(now + POD_BUSY_RETRY_SECONDS, accept)
            wait = min(POD_BUSY_MAX_WAIT_SECONDS, POD_BUSY_FIRST_WAIT_SECONDS * 2 ** attempt) * getattr(job, "busy_jitter", JobExecution.busy_jitter)()
            if now + wait > deadline:
                raise JobAborted(f"the controller stayed busy for the input {item['name']} ({exc.reason or 'busy'}) through the pod's retries ({attempt + 1} tries)") from exc
            attempt += 1
            LOG.info("job %s: the controller is busy for the input %s (%s); asking again in %.1f s", job.job_id, item["name"], exc.reason or "busy", wait)
            if getattr(job, "busy_wait", JobExecution.busy_wait)(wait, job.stop_waiting):
                if job.runner.stopping.is_set():
                    raise WorkerStopping("the worker is stopping while an input waits for a busy controller") from exc
                raise JobAborted("the job was stopped while an input waited for a busy controller") from exc
            target.unlink(missing_ok=True)
