"""Asking the approval recommender, storing its advice and showing it on the card (Stage 17b.1, D-027, D-038).

``approval_advice`` holds the pure contract.  This module is the controller's side:

* **When.**  Work that is waiting for a person (the state ``task.approve`` acts on) with a verified candidate gets advice once per exact candidate.  The controller's maintenance
  cycle finds such work and asks the ``approval_recommender`` list on a background thread; a request never waits for it and the person never waits for it.
* **What is asked.**  The request and plan step, the candidate diff (bounded and screened exactly as the reviewer's evidence is), the verification results, the reviewer's findings and
  the person's directions.  A cloud entry gets the same text with secrets redacted, and only while the cloud decision for the project, read fresh, allows it; an entry whose model
  did the work itself is skipped.
* **What it may do.**  Nothing.  The advice is a stored row and a labelled block on the card.  It never changes task state, never approves or rejects, and never blocks, delays or hides
  the Approve and Reject buttons; high- and critical-risk work shows it labelled "High risk: a person must decide".  Text is stored bounded and shown as text.
* **Audit.**  One row per piece of advice with the recommendation and the first reason, bounded; the full text is only in the advice row.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime
from typing import Any, Callable

from . import __version__
from . import approval_advice as advice_module
from .approval_advice import candidate_digest, _loads
from .agent_routing import NoRoute
from .errors import ConductorError
from .job_routes import JobRoutes
from .security import redact_text
from .states import TaskState
from .structured_agents import StructuredAgentError

POLICY = "approval-advice-1"
MAX_SCAN_PER_CYCLE = 5


def redact_value(value: Any) -> Any:
    """The same value with every string redacted (secrets removed) before it can reach a cloud route."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {key: redact_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    return value


class ApprovalAdviceService:
    """Find work awaiting a decision, ask the recommender list, store the advice.  ``start_thread`` runs a callable in the background (tests run it inline)."""

    def __init__(self, controller_provider: Callable[[], Any], *, jobs: JobRoutes | None = None, start_thread: Callable[[Callable[[], None]], None] | None = None,
                 clock: Callable[[], datetime] | None = None) -> None:
        self._controller_provider = controller_provider
        self._jobs = jobs
        self._start = start_thread          # None: the service starts its own named threads (under the lock, see advise_pending)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._inflight: set[str] = set()
        self._shutdown = threading.Event()          # set by stop(): nothing further is started
        self._threads: dict[str, threading.Thread] = {}      # task id -> its started thread (the service's own threads only; stop() joins them)

    def stop(self, timeout: float = 3.0) -> list[str]:
        """Start nothing further and wait up to ``timeout`` seconds in all for the running threads to end (serve() calls this at shutdown).  Returns the names of the threads still running.
        Advice is visibility only and written in one transaction: a task left without it is asked about again by the next controller."""
        with self._lock:
            self._shutdown.set()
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

    @property
    def controller(self) -> Any:
        return self._controller_provider()

    @property
    def jobs(self) -> JobRoutes:
        if self._jobs is None:
            self._jobs = self.controller.job_routes()
        return self._jobs

    # ---- finding the work
    def _row(self, task_id: str) -> Any | None:
        rows = self.controller.db.query(
            """SELECT a.attempt_id,a.task_id,a.base_sha,a.result_commit_sha,a.result_packet_json,a.verification_json,t.state,t.risk_class,t.repository_id,t.objective,w.worktree_path
                 FROM attempts a JOIN tasks t ON t.task_id=a.task_id LEFT JOIN worktrees w ON w.attempt_id=a.attempt_id
                WHERE t.task_id=? ORDER BY a.attempt_number DESC LIMIT 1""", (task_id,))
        return rows[0] if rows else None

    def pending(self, limit: int = MAX_SCAN_PER_CYCLE) -> list[str]:
        """Task ids waiting for a person's decision with a verified candidate and no advice recorded for it yet."""
        db = self.controller.db
        found = []
        for task in db.query("SELECT task_id FROM tasks WHERE state=? ORDER BY updated_at,task_id LIMIT 200", (TaskState.HUMAN_APPROVAL_REQUIRED,)):
            row = self._row(str(task["task_id"]))
            if row is None or not row["result_commit_sha"] or not row["base_sha"]:
                continue
            verification = _loads(row["verification_json"], {})
            if verification.get("status") != "VERIFIED" or verification.get("candidate_sha") != row["result_commit_sha"]:
                continue
            digest = candidate_digest(str(row["task_id"]), str(row["attempt_id"]), str(row["base_sha"]), str(row["result_commit_sha"]))
            if db.query("SELECT 1 FROM approval_advice WHERE task_id=? AND candidate_digest=?", (row["task_id"], digest)):
                continue
            found.append(str(row["task_id"]))
            if len(found) >= limit:
                break
        return found

    def advise_pending(self, *, background: bool = True) -> int:
        """Start advice for every waiting task that has none.  Returns how many were started.  Never raises (advice is visibility only)."""
        started = 0
        try:
            tasks = self.pending()
        except Exception:  # noqa: BLE001
            return 0
        for task_id in tasks:
            def work(task_id: str = task_id) -> None:
                try:
                    self.advise(task_id)
                except Exception:  # noqa: BLE001 - a failure here only leaves the card without advice
                    pass
                finally:
                    with self._lock:
                        self._inflight.discard(task_id)
                        self._threads.pop(task_id, None)

            with self._lock:
                if self._shutdown.is_set():
                    break
                if task_id in self._inflight:
                    continue
                if background and self._start is None:
                    thread = threading.Thread(target=work, name="approval-advice", daemon=True)
                    thread.start()      # (started under the lock, then recorded: stop() never sees a recorded thread that is not started; work() takes the lock only in its finally)
                    self._threads[task_id] = thread
                self._inflight.add(task_id)
            started += 1
            if not background:
                work()
            elif self._start is not None:
                self._start(work)       # (an injected starter may run work inline, so it is called outside the lock)
        return started

    # ---- asking
    def _request(self, row: Any, *, redact: bool) -> tuple[dict[str, Any], str, str]:
        """``(the bounded request, the executor's identity, the derived risk)`` from controller-verified evidence only; raises ``ConductorError`` when it cannot be built safely."""
        controller = self.controller
        # For a cloud route every text is redacted BEFORE it is cut to its bound, so a secret that straddles the cut cannot survive as a fragment.
        cut = (lambda text, limit: redact_text(str(text))[:limit]) if redact else (lambda text, limit: str(text)[:limit])
        executor, evidence = controller._review_evidence(row, redact=redact)
        risk = controller._derived_risk(row["risk_class"], evidence["changed_files"])
        review = controller.db.query("SELECT decision,findings_json FROM review_decisions WHERE attempt_id=?", (row["attempt_id"],))
        context = controller._reviewer_context(str(row["task_id"]), redact=redact, local_only=redact is False)
        if redact and not controller.request_material_cloud_ok(str(row["task_id"])):
            context = None   # D-041: the request's directions and documents stay off every cloud route unless every member of its group allows it (read now)
        findings = [cut(item, 300) for item in _loads(review[0]["findings_json"], [])][:8] if review else []
        request = {"request": {"text": cut(row["objective"], 2000), "risk_class": risk, "plan_step": {"title": cut(row["objective"], 200), "objective": cut(row["objective"], 2000)}},
                   "evidence": evidence, "review": {"decision": str(review[0]["decision"]) if review else "not reviewed", "findings": findings,
                                                     "directions": (context or {}).get("directions", []) if isinstance(context, dict) else []},
                   "documents": (context or {}).get("documents", []) if isinstance(context, dict) else [], "executor_model_identity": executor}
        return (redact_value(request) if redact else request), executor, risk

    def advise(self, task_id: str) -> dict[str, Any] | None:
        """Ask the list for advice on this task's current candidate and record it (or the plain reason there is none).  Idempotent per candidate."""
        controller = self.controller
        row = self._row(task_id)
        if row is None or row["state"] != TaskState.HUMAN_APPROVAL_REQUIRED or not row["result_commit_sha"]:
            return None
        digest = candidate_digest(str(row["task_id"]), str(row["attempt_id"]), str(row["base_sha"]), str(row["result_commit_sha"]))
        if controller.db.query("SELECT 1 FROM approval_advice WHERE task_id=? AND candidate_digest=?", (row["task_id"], digest)):
            return None
        repository_id = str(row["repository_id"])
        routes = self.jobs
        risk = str(row["risk_class"])
        try:
            raw_request, executor, risk = self._request(row, redact=False)
            plain = raw_request
        except ConductorError as exc:
            return self._record_none(row, digest, risk, f"the candidate could not be summarized safely ({str(exc)[:160]})")
        # The attempt's own plan mode: work that was planned for local models only is advised on by local models only (the reviewer honours it the same way).
        gate = JobRoutes.combine(JobRoutes.local_only_gate() if self._planned_local_only(str(row["task_id"])) else None, routes.policy_gate(repository_id), routes.cloud_gate(repository_id, task_id=str(row["task_id"])))   # (the text is rebuilt redacted for a cloud entry, so only the plan's own mode is added)

        def ask(entry: Any) -> Any:
            if entry.cloud:
                # Each entry gets a fresh shared-material decision, including after an earlier cloud adviser failed.
                return entry.adapter.advise(self._request(row, redact=True)[0])
            return entry.adapter.advise(plain)

        try:
            outcome = self._walk(routes, ask, executor, gate)
        except NoRoute as exc:
            routes.record_evidence(exc.trace, "ADVICE", f"{row['task_id']}:{row['attempt_id']}", repository_id)
            return self._record_none(row, digest, risk, self._none_reason(exc))
        except StructuredAgentError as exc:
            return self._record_none(row, digest, risk, str(exc)[:300])
        routes.record_evidence(outcome.trace, "ADVICE", f"{row['task_id']}:{row['attempt_id']}", repository_id)
        return self._record_advice(row, digest, risk, outcome)

    def _planned_local_only(self, task_id: str) -> bool:
        """Whether the plan this task came from was made in the local-only mode (a plan made while the cloud route was not allowed, or on request).  A task with no recorded planner invocation counts as no; evidence that cannot be read counts as yes (the safe side)."""
        try:
            from . import dependency_state
            with self.controller.db.transaction(immediate=False) as connection:
                if dependency_state.set_member(connection, task_id) is not None:
                    return False   # Stage 17b.3b (D-041): a step of work across a group follows ITS OWN repository's cloud decision (the gate below), not the strictest member that decided the plan
            rows = self.controller.db.query(
                """SELECT si.mode FROM plan_nodes pn JOIN structured_invocations si ON si.resulting_plan_id=pn.plan_id
                    WHERE pn.task_id=? AND si.invocation_kind='PLANNER' AND si.status='SUCCEEDED' ORDER BY si.created_at DESC LIMIT 1""", (task_id,))
        except Exception:  # noqa: BLE001 - unreadable evidence is treated as local-only (the safe side)
            return True
        return bool(rows) and rows[0]["mode"] == "LOCAL_ONLY"

    @staticmethod
    def _walk(routes: JobRoutes, ask: Callable[[Any], Any], executor: str, gate: Any) -> Any:
        from .agent_routing import walk, self_review_refusal
        return walk("approval_recommender", routes.entries("approval_recommender"), ask, gate=gate, extra=lambda entry: self_review_refusal(entry, executor))

    @staticmethod
    def _none_reason(exc: NoRoute) -> str:
        text = str(exc)
        return text[len(advice_module.NO_ADVICE_PREFIX):] if text.startswith(advice_module.NO_ADVICE_PREFIX) else text

    # ---- storing
    def _record_none(self, row: Any, digest: str, risk: str, note: str) -> dict[str, Any]:
        now = self._clock().astimezone(UTC).isoformat(timespec="seconds")
        with self.controller.db.transaction() as connection:
            inserted = connection.execute(
                """INSERT OR IGNORE INTO approval_advice(task_id,attempt_id,candidate_sha,candidate_digest,risk_class,status,recommendation,reasons_json,risks_json,connection_id,list_position,cloud_route,note,created_at)
                   VALUES(?,?,?,?,?,'NONE',NULL,'[]','[]',NULL,NULL,NULL,?,?)""",
                (row["task_id"], row["attempt_id"], row["result_commit_sha"], digest, risk if risk in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} else "HIGH", note[:600] or "no reason was recorded", now))
            if inserted.rowcount:
                self.controller.db.audit(connection, actor="controller", event_type="APPROVAL_ADVICE_UNAVAILABLE", reason=f"no approval advice: {note[:200]}", controller_version=__version__,
                                         policy_version=POLICY, repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                                         details={"candidate_digest": digest, "note": note[:300]})
        return {"status": "NONE", "note": note}

    def _record_advice(self, row: Any, digest: str, risk: str, outcome: Any) -> dict[str, Any]:
        advice, entry = outcome.value, outcome.entry
        now = self._clock().astimezone(UTC).isoformat(timespec="seconds")
        with self.controller.db.transaction() as connection:
            inserted = connection.execute(
                """INSERT OR IGNORE INTO approval_advice(task_id,attempt_id,candidate_sha,candidate_digest,risk_class,status,recommendation,reasons_json,risks_json,connection_id,list_position,cloud_route,note,created_at)
                   VALUES(?,?,?,?,?,'ADVICE',?,?,?,?,?,?,NULL,?)""",
                (row["task_id"], row["attempt_id"], row["result_commit_sha"], digest, risk if risk in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} else "HIGH", advice.recommendation,
                 json.dumps(list(advice.reasons)), json.dumps(list(advice.risks_checked)), entry.connection_id, entry.position, int(bool(entry.cloud)), now))
            if inserted.rowcount:
                self.controller.db.audit(connection, actor="controller", event_type="APPROVAL_ADVICE_RECORDED", reason="approval advice recorded; a person still decides", controller_version=__version__,
                                         policy_version=POLICY, repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                                         details={"candidate_digest": digest, "summary": advice_module.bounded_summary(advice), "connection_id": entry.connection_id,
                                                  "list_position": entry.position, "cloud_route": bool(entry.cloud)})
        return {"status": "ADVICE", "recommendation": advice.recommendation, "connection_id": entry.connection_id}
