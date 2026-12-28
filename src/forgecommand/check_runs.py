"""Controller-owned background check jobs (P6-02).

``verify_attempt`` used to run the required checks inline, under the controller's execution lock, so one long check froze the controller.  The checks now run
on a daemon thread owned by this service.  The thread is evidence only: it calls the ``run_checks`` seam and writes its results into the attempt's
``verification_json.check_job`` by compare-and-set on the job id.  It never takes the execution lock, never changes a task state and never raises.  The next
tick (under the lock) decides, in :meth:`CheckRunService.decide`, whether the result may be used; a result that is stale in any way is discarded and re-run,
never passed.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from datetime import UTC, datetime
from typing import Any, Callable

from .controller_seams import run_checks
from .verification import CatalogCheck, CheckResult, CheckStopped, command_of

CHECK_JOB_CONCURRENCY = 2
CHECK_TIMEOUT_SECONDS = 900          # the per-command limit ``run_checks`` applies
BOUND_SLACK_SECONDS = 120
TIMEOUT_WORDS = "the checks did not finish in time"
ATTEMPTS = "attempts"                # the two places a check job's evidence lives: an attempt (verification) or an integration job (post-integration checks)
INTEGRATION_JOBS = "integration_jobs"
_TARGETS = {ATTEMPTS: ("attempts", "attempt_id", ""), INTEGRATION_JOBS: ("integration_jobs", "integration_job_id", " AND status='RUNNING'")}


def _key(target: str, target_id: str) -> str:
    return target_id if target == ATTEMPTS else f"integration:{target_id}"


def encode_checks(checks: "list[str | CatalogCheck]") -> list[Any]:
    """The job's checks JSON: a task's check stays a string, a catalog check is ``{"check_id", "argv"}``."""
    return [item if isinstance(item, str) else {"check_id": item.check_id, "argv": list(item.argv)} for item in checks]


def checks_digest(commands: "list[str | CatalogCheck]") -> str:
    # The prefix versions the structured form and the inspection (P8-04 O13): a DONE job written before it never matches, so its checks run again with inspection.
    # checks-v3 (b1a-1b Sol repair S2): a checks-v2 DONE record stored by the Kubernetes fallback before the in-pod inspection (result schema 2) carries no attestation, so it must rerun.
    return hashlib.sha256(b"checks-v3:" + json.dumps(encode_checks(list(commands)), separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()


def bound_seconds(commands: list[Any]) -> int:
    """How long a job may stay RUNNING: the sum of the per-command limits plus 120 seconds."""
    return CHECK_TIMEOUT_SECONDS * max(1, len(commands)) + BOUND_SLACK_SECONDS


def _now() -> datetime:
    return datetime.now(UTC)


def _encode(check: CheckResult) -> dict[str, Any]:
    return {"command": check.command, "passed": check.passed, "returncode": check.returncode, "output": check.output[-20000:], "timed_out": check.timed_out,
            **({"sandbox_unavailable": True} if check.sandbox_unavailable else {})}


def _decode(items: Any) -> list[CheckResult] | None:
    if not isinstance(items, list):
        return None
    out = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("command"), str) or not isinstance(item.get("passed"), bool) or not isinstance(item.get("returncode"), int):
            return None
        out.append(CheckResult(item["command"], item["passed"], item["returncode"], str(item.get("output", "")), bool(item.get("timed_out", False)), item.get("sandbox_unavailable") is True))
    return out


def _matches_commands(results: list[CheckResult], checks: "list[str | CatalogCheck]") -> bool:
    """A result is usable only when it is what ``run_checks`` would have produced for exactly these commands: a non-empty, in-order prefix of them, every entry but the last
    passed, and either all of them ran and passed or the last one failed (``run_checks`` stops at the first failure)."""
    commands = [command_of(item) for item in checks]
    if not results or len(results) > len(commands):
        return False
    if [r.command for r in results] != commands[:len(results)]:
        return False
    if not all(r.passed for r in results[:-1]):
        return False
    return len(results) == len(commands) or not results[-1].passed


class CheckRunService:
    """Runs required checks on background threads and writes their results by compare-and-set.  ``start_thread`` runs a callable in the background (tests run it inline or hold it)."""

    def __init__(self, controller_provider: Callable[[], Any], *, start_thread: Callable[[Callable[[], None]], None] | None = None,
                 concurrency: int = CHECK_JOB_CONCURRENCY, clock: Callable[[], datetime] | None = None) -> None:
        self._controller_provider = controller_provider
        self._start = start_thread          # None: the service starts its own named threads (under the lock, see _submit)
        self._clock = clock or _now
        self._slots = threading.BoundedSemaphore(concurrency)
        self._lock = threading.Lock()
        self._shutdown = False                       # set by stop(): nothing further is started
        self._threads: dict[str, threading.Thread] = {}       # job id -> its started thread (the service's own threads only; stop() joins them)
        self._inflight: dict[str, threading.Event] = {}        # job id -> stop event (in-memory de-dup and liveness)
        self._acquired: dict[str, datetime] = {}     # job id -> when it got a concurrency slot (a queued job has no entry)
        self._by_attempt: dict[str, str] = {}       # target key -> job id.  The key is the attempt id for an attempt's job and "integration:<id>" for an integration job, so they never collide.
        self.instance = uuid.uuid4().hex

    @property
    def db(self) -> Any:
        return self._controller_provider().db

    def is_live(self, job_id: str) -> bool:
        with self._lock:
            return job_id in self._inflight

    # ---- start
    def submit(self, attempt_id: str, job: dict[str, Any], worktree: Any, commands: list[str | CatalogCheck]) -> bool:
        """Start ``job`` for an attempt unless its id is already running here.  Returns whether a thread was started."""
        return self._submit(ATTEMPTS, attempt_id, job, worktree, commands)

    def submit_integration(self, integration_job_id: str, job: dict[str, Any], worktree: Any, commands: list[str | CatalogCheck]) -> bool:
        """Start ``job`` as the post-integration checks of an integration job (P6-02 part 3)."""
        return self._submit(INTEGRATION_JOBS, integration_job_id, job, worktree, commands)

    def _submit(self, target: str, target_id: str, job: dict[str, Any], worktree: Any, commands: list[str | CatalogCheck]) -> bool:
        job_id = str(job["id"])
        key = _key(target, target_id)
        stop = threading.Event()

        def work() -> None:
            try:
                with self._slots:
                    if stop.is_set():
                        return
                    with self._lock:
                        self._acquired[job_id] = self._clock()
                    try:
                        results = [_encode(check) for check in run_checks(worktree, commands, stop=stop)]
                        record: dict[str, Any] = {"state": "DONE", "results": results}
                    except CheckStopped:
                        return
                    except Exception as exc:  # noqa: BLE001 - a controller-side failure is reported as the checks not having run, never raised
                        record = {"state": "DONE", "results": [{"command": command_of(commands[0]) if commands else "", "passed": False, "returncode": 1,
                                                                   "output": f"the checks could not be run: {type(exc).__name__}", "timed_out": False}]}
                    if not stop.is_set():
                        self._write(target, target_id, job_id, record)
            except Exception:  # noqa: BLE001
                pass
            finally:
                with self._lock:
                    self._inflight.pop(job_id, None)
                    self._acquired.pop(job_id, None)
                    self._threads.pop(job_id, None)
                    if self._by_attempt.get(key) == job_id:
                        self._by_attempt.pop(key, None)

        with self._lock:
            if self._shutdown or job_id in self._inflight:
                return False        # (after stop(), the row keeps its RUNNING job: the next controller finds its controller gone and runs it again, as after a crash)
            old = self._by_attempt.get(key)
            if old is not None and old in self._inflight:
                self._inflight[old].set()               # a superseded job is told to stop; its late write fails the compare-and-set
            if self._start is None:
                thread = threading.Thread(target=work, name="check-runs", daemon=True)
                thread.start()      # (started under the lock, then recorded: stop() never sees a recorded thread that is not started; work() takes the lock only in its finally)
                self._threads[job_id] = thread
            self._inflight[job_id] = stop
            self._by_attempt[key] = job_id
        if self._start is not None:
            self._start(work)       # (an injected starter may run work inline, so it is called outside the lock)
        return True

    def stop(self, timeout: float = 3.0) -> list[str]:
        """Start nothing further, tell every job here to stop and wait up to ``timeout`` seconds in all for their threads to end (serve() calls this at shutdown).  Returns the names of
        the threads still running.  A stopped job writes nothing: its row keeps its RUNNING check job, which the next controller runs again exactly as after a crash."""
        with self._lock:
            self._shutdown = True
            for event in self._inflight.values():
                event.set()
            threads = list(self._threads.values())
        deadline = time.monotonic() + timeout
        late: list[str] = []
        for thread in threads:
            if thread is threading.current_thread():
                continue
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                late.append(thread.name)
        return late

    def _write(self, target: str, target_id: str, job_id: str, record: dict[str, Any]) -> bool:
        """Compare-and-set: the row changes only while its ``check_job.id`` is still ``job_id`` (an integration job's row also only while it is RUNNING)."""
        table, column, running = _TARGETS[target]
        try:
            with self.db.transaction() as connection:
                row = connection.execute(f"SELECT verification_json FROM {table} WHERE {column}=?{running}", (target_id,)).fetchone()
                try:
                    evidence = json.loads(row["verification_json"] or "null") if row is not None else None
                except (TypeError, json.JSONDecodeError):
                    return False
                if not isinstance(evidence, dict) or not isinstance(evidence.get("check_job"), dict) or evidence["check_job"].get("id") != job_id:
                    return False
                evidence["check_job"] = {**evidence["check_job"], **record, "finished_at": self._clock().isoformat()}
                cursor = connection.execute(
                    f"UPDATE {table} SET verification_json=? WHERE {column}=?{running} AND json_extract(verification_json,'$.check_job.id')=?",
                    (json.dumps(evidence, sort_keys=True), target_id, job_id))
                return cursor.rowcount == 1
        except Exception:  # noqa: BLE001
            return False

    # ---- stop
    def mark_stopped(self, target: str, target_id: str) -> bool:
        """After a stop whose thread has ended: compare-and-set the row's RUNNING check job to STOPPED (same job id, still RUNNING).  ``decide`` starts a new job for STOPPED evidence."""
        table, column, _running = _TARGETS[target]
        try:
            with self.db.transaction() as connection:
                row = connection.execute(f"SELECT verification_json FROM {table} WHERE {column}=?", (target_id,)).fetchone()
                try:
                    evidence = json.loads(row["verification_json"] or "null") if row is not None else None
                except (TypeError, json.JSONDecodeError):
                    return False
                job = evidence.get("check_job") if isinstance(evidence, dict) else None
                if not isinstance(job, dict) or job.get("state") != "RUNNING" or not isinstance(job.get("id"), str):
                    return False
                evidence["check_job"] = {**job, "state": "STOPPED", "finished_at": self._clock().isoformat()}
                cursor = connection.execute(
                    f"UPDATE {table} SET verification_json=? WHERE {column}=? AND json_extract(verification_json,'$.check_job.id')=? AND json_extract(verification_json,'$.check_job.state')='RUNNING'",
                    (json.dumps(evidence, sort_keys=True), target_id, job["id"]))
                return cursor.rowcount == 1
        except Exception:  # noqa: BLE001
            return False

    def stop_attempt(self, attempt_id: str) -> bool:
        """Tell the attempt's running job to stop (cancel).  Returns whether one was running here."""
        return self._stop(_key(ATTEMPTS, attempt_id))

    def stop_integration(self, integration_job_id: str) -> bool:
        """Tell the integration job's running check job to stop.  Returns whether one was running here."""
        return self._stop(_key(INTEGRATION_JOBS, integration_job_id))

    def _stop(self, key: str) -> bool:
        with self._lock:
            job_id = self._by_attempt.get(key)
            event = self._inflight.get(job_id) if job_id else None
        if event is None:
            return False
        event.set()
        return True

    def wait_stopped(self, attempt_id: str, timeout: float = 5.0) -> bool:
        """Wait (bounded) until the attempt's job thread has ended; True when none is left."""
        return self._wait(_key(ATTEMPTS, attempt_id), timeout)

    def wait_stopped_integration(self, integration_job_id: str, timeout: float = 5.0) -> bool:
        return self._wait(_key(INTEGRATION_JOBS, integration_job_id), timeout)

    def _wait(self, key: str, timeout: float) -> bool:
        deadline = time.monotonic() + timeout          # (a real clock: the injectable one may be fixed in tests)
        while time.monotonic() < deadline:
            with self._lock:
                if key not in self._by_attempt:
                    return True
            threading.Event().wait(0.05)
        return False

    # ---- decide (called by verify_attempt under the execution lock)
    def new_job(self, *, head_sha: str, commands: list[str | CatalogCheck], integration_head: str | None = None, target: str | None = None, target_id: str | None = None) -> dict[str, Any]:
        return {**({"target": target, "target_id": target_id} if target is not None else {}), "id": uuid.uuid4().hex, "state": "RUNNING", "head_sha": head_sha, "checks_digest": checks_digest(commands), "commands": encode_checks(commands),
                "started_at": self._clock().isoformat(), "controller_instance": self.instance,
                **({"integration_head": integration_head} if integration_head is not None else {})}

    def decide(self, job: Any, *, head_sha: str, commands: list[str | CatalogCheck], integration_head: str | None = None, target: str | None = None,
               target_id: str | None = None) -> tuple[str, Any]:
        """What the tick does with the evidence it finds: ``("collect", [CheckResult])``, ``("wait", None)``, ``("timeout", None)`` or ``("start", why)``.

        A stored result is trusted only when its recorded head and checks digest are what apply now (the caller has already re-run the Git, scope and clean-worktree
        validation of the candidate).  Anything else starts a new job; nothing here ever passes a check.
        """
        if not isinstance(job, dict) or not isinstance(job.get("id"), str):
            return "start", "no job"
        if target is not None and (job.get("target") != target or job.get("target_id") != target_id):
            return "start", "the job belongs to a different target"
        if job.get("head_sha") != head_sha:
            return "start", "the working copy moved"
        if integration_head is not None and job.get("integration_head") != integration_head:
            return "start", "the integration head changed"
        if job.get("checks_digest") != checks_digest(commands):
            return "start", "the required checks changed"
        if job.get("state") == "DONE":
            results = _decode(job.get("results"))
            if results is None:
                return "start", "the stored result was unreadable"
            if not _matches_commands(results, commands):
                return "start", "the stored result did not match the required checks"
            return "collect", results
        if job.get("state") != "RUNNING":
            return "start", "unknown job state"
        if job.get("controller_instance") != self.instance or not self.is_live(job["id"]):
            return "start", "the job's controller is gone"
        with self._lock:
            acquired = self._acquired.get(job["id"])
        if acquired is None:
            return "wait", None          # still queued for a slot: the bound runs from the moment it starts running
        started = acquired
        if (self._clock() - started).total_seconds() > bound_seconds(list(job.get("commands") or commands)):
            return "timeout", None
        return "wait", None
