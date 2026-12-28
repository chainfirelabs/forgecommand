"""Automated review: context, reviewer routing, independence proofs, decision records, and the post-verification pipeline (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import hashlib
import inspect
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import __version__
from .adapter_ledger import AdapterEvidenceLedger
from .assistant_invocations import AssistantInvocationRunner, PendingAssistantInvocation
from .database import utc_now
from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConfigurationError, ConductorError
from .failures import FailureClass
from .policy import RISK_ORDER, classify_risk
from .review_policy import canonical_evidence_bytes, ModelFacts, check_model_independence, check_session_independence, profile_permits_no_model_review, resolve_policy, same_model_identity_text, session_id_for, validate_review_packet
from .review_rules import ESCALATE, NO_MODEL, ReviewInputs, reason_words, review_decision
from .review_selector import ReviewerCandidate, ReviewerSelector
from .controller_support import new_id
from .profiles import OperatingPolicyRefusal
from .qualification_gate import trust_refusal
from .security import redact_text, scan_candidate_diff
from .states import TaskState
from .legacy_translation import PERSISTED_FALLBACK_MODE, PERSISTED_PRIMARY_MODE
from . import agent_configurations, agent_routing
from .adapter_builtins import PLANNER_REVIEWER_ADAPTER_ID
from .agent_routing import NoRoute, ReviewRouter
from .job_routes import JobRoutes
from .cloud_access import CloudAccess, adapter_is_cloud
from .documents import Documents
from .steering import Directions
from .structured_agents import ReviewRequest, StructuredAgentError, StructuredReview, rework_text_is_unsafe, validate_review_response


class ReviewPipelineMixin:
    def _automated_review_context(self, attempt_id: str) -> Any | None:
        """Return the immutable run-owned context eligible for MVP automation.

        Legacy/manual objectives deliberately have no matching planner evidence
        and retain the existing explicit finalization/review path.  Only the
        task's current attempt is eligible: an older attempt's records are
        history, and a review, verification or decision for it must never act
        on the task (REL-01).
        """
        rows = self.db.query(
            """SELECT a.attempt_id,a.task_id,a.base_sha,a.result_commit_sha,a.result_packet_json,
                      a.verification_json,t.state,t.risk_class,t.repository_id,
                      pn.plan_id,pn.task_type,si.mode,w.worktree_path
                 FROM attempts a JOIN tasks t ON t.task_id=a.task_id
                 JOIN worktrees w ON w.attempt_id=a.attempt_id
                 JOIN plan_nodes pn ON pn.task_id=t.task_id
                 JOIN structured_invocations si ON si.resulting_plan_id=pn.plan_id
                WHERE a.attempt_id=? AND a.attempt_number=t.current_attempt
                  AND si.invocation_kind='PLANNER' AND si.status='SUCCEEDED'
                  AND t.risk_class IN ('LOW','MEDIUM')
                ORDER BY si.created_at DESC LIMIT 1""",
            (attempt_id,),
        )
        return rows[0] if rows else None

    def _attempt_trust_refusal(self, attempt_id: str) -> str | None:
        """D-013 trust invariant (not configurable): ``unqualified_capability:<reason_code>`` when this attempt's capability had no valid
        qualification at dispatch (a pre-schema-42 attempt counts as unqualified) or its record was revoked or overtaken by a later
        FAIL since.  Such output is never reviewed automatically, never auto-accepted, and always stops at a human.  One read snapshot."""
        with self.db.transaction(immediate=False) as connection:
            return trust_refusal(connection, attempt_id)

    def _needs_automated_review(self, attempt_id: str) -> bool:
        return self._automated_review_context(attempt_id) is not None

    def _review_evidence(self, row: Any, *, redact: bool = False) -> tuple[str, dict[str, Any]]:
        """Build review input from verified controller evidence only.  With ``redact`` (text that a cloud route may carry) secrets are removed from the diff **before** the bounded preview
        is cut, so a secret that straddles the cut cannot survive as a fragment."""
        try:
            packet = json.loads(row["result_packet_json"] or "{}")
            verification = json.loads(row["verification_json"] or "{}")
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("review requires valid bounded result and verification evidence") from exc
        executor = packet.get("model_identity")
        candidate = row["result_commit_sha"]
        changed = verification.get("changed_files")
        checks = verification.get("checks")
        if not isinstance(executor, str) or not executor or not isinstance(candidate, str) or len(candidate) != 40:
            raise ConductorError("review identity or candidate evidence is incomplete")
        if verification.get("status") != "VERIFIED" or verification.get("candidate_sha") != candidate:
            raise ConductorError("review requires an exact VERIFIED controller candidate")
        if not isinstance(changed, list) or not all(isinstance(path, str) and len(path) <= 500 for path in changed):
            raise ConductorError("review changed-file evidence is invalid")
        if not isinstance(checks, list) or len(checks) > 32:
            raise ConductorError("review deterministic-check evidence is invalid")
        safe_checks: list[dict[str, Any]] = []
        for check in checks:
            if not isinstance(check, dict) or not isinstance(check.get("command"), str) or len(check["command"]) > 500:
                raise ConductorError("review check evidence is invalid")
            safe_checks.append({"command": check["command"], "passed": bool(check.get("passed")), "returncode": check.get("returncode")})
        worktree = Path(row["worktree_path"])
        try:
            full_diff = self.git.review_diff_bytes(worktree, row["base_sha"], candidate)
            full_text = full_diff.decode("utf-8")
        except (ConductorError, UnicodeDecodeError) as exc:
            raise ConductorError("safe review evidence is unavailable") from exc
        # Scan controller-generated commit evidence before emitting even a
        # bounded preview.  Do not read the mutable candidate worktree.
        if scan_candidate_diff(changed, full_text):
            raise ConductorError("safe review evidence is unavailable")
        shown_diff = redact_text(full_text).encode("utf-8") if redact else full_diff
        preview_bytes = shown_diff[:self.MAX_REVIEW_DIFF_PREVIEW_BYTES]
        # Preserve valid UTF-8 at the byte cap without widening the preview.
        while preview_bytes:
            try:
                preview = preview_bytes.decode("utf-8")
                break
            except UnicodeDecodeError as exc:
                preview_bytes = preview_bytes[:exc.start]
        else:
            preview = ""
        diff_evidence = {
            "sha256": hashlib.sha256(full_diff).hexdigest(),
            "byte_count": len(full_diff),
            "preview": preview,
            "truncated": len(shown_diff) > len(preview_bytes),
        }
        return executor, {
            "base_sha": row["base_sha"], "candidate_sha": candidate,
            "changed_files": changed, "checks": safe_checks,
            "candidate_diff": diff_evidence,
        }

    def _reviewer_routes_read_images(self, local_only: bool) -> bool:
        try:
            routes = [entry for entry in self._review_router().entries() if not (local_only and entry.cloud)]
            return bool(routes) and all(getattr(entry.adapter, "accepts_images", False) is True for entry in routes)
        except Exception:  # noqa: BLE001 - not knowing means no pictures
            return False

    def _reviewer_configuration(self, row: Any, *, redact: bool) -> tuple[Any, dict[str, Any] | None]:
        """FC-34.1 (D-089): ``(the chosen agent configuration, its labelled lower-priority instructions section)`` for this review, or ``(None, None)``.  The switch is read first: off returns here and
        the review is exactly what it was.  The instruction text is redacted whenever a cloud route could be used, like the person's own context."""
        record = agent_configurations.active_record(self.db)
        if record is None:
            return None, None
        task_id = str(row["task_id"])
        selection = agent_configurations.resolve(record.values, adapter=PLANNER_REVIEWER_ADAPTER_ID, role="reviewer", repository_id=str(row["repository_id"]), task_id=task_id,
                                                 request_id=Documents(self.db, lambda: self.settings).request_for_task(task_id), task_type=row["task_type"])[0]
        if selection is None:
            return None, None
        block = agent_configurations.prompt_section(selection, redact=redact)
        applied = {**({"instructions": "sent as a labeled, lower-priority section of the review input"} if block is not None else {}),
                   **({"model_ref": selection.configuration["model_ref"]} if "model_ref" in selection.configuration else {})}
        agent_configurations.record_selected(self.db, agent_configurations.build_manifest(selection, role="reviewer", applied=applied), repository_id=str(row["repository_id"]), task_id=task_id,
                                             attempt_id=str(row["attempt_id"]))
        return selection, block

    def _reviewer_context(self, task_id: str, *, redact: bool, local_only: bool = False) -> dict[str, Any] | None:
        """What the reviewer is given besides the evidence: the request's directions and a bounded view of its documents.  Never fails a review.

        Pictures are included only when every reviewer route that could be used declares image input (``accepts_images`` on the adapter object); none does by default."""
        try:
            documents = Documents(self.db, lambda: self.settings)
            request_id = documents.request_for_task(task_id)
            if request_id is None:
                return None
            return documents.reviewer_context(request_id, Directions(self.db).for_request(request_id), redact=redact, image_capable=self._reviewer_routes_read_images(local_only))
        except Exception:  # noqa: BLE001 - a reviewer that cannot be given the extras still reviews the evidence
            return None

    def request_material_cloud_ok(self, task_id: str) -> bool:
        """Whether the request's own material (its directions and attached documents) may go to a cloud route together with this step's evidence (D-041).

        For a step of work across a group that material belongs to the whole request, so it may leave this machine only when EVERY member's cloud decision allows it, read now.  The
        step's own change and evidence keep following its own repository.  Any step that is not part of such a set is judged by its own repository alone (``True`` here)."""
        try:
            from . import change_sets, dependency_state
            with self.db.transaction(immediate=False) as connection:
                member = dependency_state.set_member(connection, task_id)
                if member is None:
                    return True
                row = change_sets.set_row(connection, member["set_id"])
            if row is None:
                return False
            members = change_sets.snapshot_members(row)
            access = CloudAccess(self.db)
            request_id = access.request_for_task(task_id)
            if request_id is None or request_id != str(row["request_id"]):
                return False
            return bool(members) and all(access.decision(repository, request_id=request_id).allowed for repository in members)
        except Exception:  # noqa: BLE001 - unreadable evidence is the safe side: the material stays on this machine
            return False

    def job_routes(self) -> JobRoutes:
        """The job lists as the controller reads them (Stage 17b.1); built once, it reads the stored settings at every call."""
        if getattr(self, "_job_routes", None) is None:
            self._job_routes = JobRoutes(lambda: self)
        return self._job_routes

    def approval_advice(self) -> Any:
        """The approval recommender's service (Stage 17b.1): finds work waiting for a person and records advice for it; built once."""
        if getattr(self, "_approval_advice", None) is None:
            from .approval_advice_service import ApprovalAdviceService
            self._approval_advice = ApprovalAdviceService(lambda: self)
        return self._approval_advice

    def assessment_runs(self) -> Any:
        """The security-assessment runner (FC-27.2): finds verified work whose confirmed plan names assessment steps and advances them; built once, it reads the stored connections at every call."""
        if getattr(self, "_assessment_runs", None) is None:
            from .assessment_runs import AssessmentRunService
            self._assessment_runs = AssessmentRunService(lambda: self)
        return self._assessment_runs

    def check_runs(self) -> Any:
        """The background check runner (P6-02): runs a verifying attempt's required checks off the execution lock; built once."""
        if getattr(self, "_check_runs", None) is None:
            from .check_runs import CheckRunService
            self._check_runs = CheckRunService(lambda: self)
        return self._check_runs

    def _review_router(self) -> ReviewRouter:
        if self.review_router is not None:
            return self.review_router
        return self.job_routes().review_router(image_source=lambda digest, size: Documents(self.db, lambda: self.settings).read_picture(digest, size))

    def _persist_automated_review(
        self, row: Any, request: ReviewRequest, *, status: str, decision: str | None,
        review: StructuredReview | None = None, mode: str | None = None,
        reviewer_model_identity: str | None = None, failure_class: str | None = None,
        decision_record: dict[str, Any] | None = None, next_state: tuple[TaskState, str] | None = None,
    ) -> None:
        """Save the review row; with ``next_state`` (state, reason) the task moves in the same transaction, so a crash cannot leave a saved review with an unmoved task (P8-05)."""
        feedback = None
        output_digest = None
        if review is not None:
            feedback = {"summary": review.summary, "findings": list(review.findings),
                        "rework_instructions": list(review.rework_instructions)}
            output_digest = hashlib.sha256(json.dumps({"decision": review.decision, **feedback}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        now = utc_now()
        with self.db.transaction() as connection:
            connection.execute(
                """INSERT INTO automated_reviews
                   (review_id,schema_version,plan_id,task_id,attempt_id,base_sha,candidate_sha,
                    executor_model_identity,reviewer_model_identity,mode,request_digest,output_digest,
                    decision,feedback_json,status,failure_class,created_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(attempt_id) DO NOTHING""",
                (new_id("review"), "1.0", row["plan_id"], row["task_id"], row["attempt_id"], row["base_sha"],
                 row["result_commit_sha"], request.executor_model_identity, reviewer_model_identity, mode,
                 request.digest, output_digest, decision, json.dumps(feedback, sort_keys=True) if feedback else None,
                 status, failure_class, now, now),
            )
            if mode in (None, PERSISTED_PRIMARY_MODE, PERSISTED_FALLBACK_MODE, "LOCAL_ONLY"):
                connection.execute(
                    """INSERT OR IGNORE INTO structured_invocations
                       (invocation_id,schema_version,invocation_kind,repository_id,base_sha,planner_identity,
                        model_identity,mode,request_digest,output_digest,fallback_from,status,failure_class,
                        resulting_plan_id,created_at,completed_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (f"reviewer-{request.digest[:32]}", "1.0", "REVIEWER", row["repository_id"], row["base_sha"],
                     "controller-automated-review", reviewer_model_identity or "unknown", mode or PERSISTED_PRIMARY_MODE,
                     request.digest, output_digest, PERSISTED_PRIMARY_MODE if mode == PERSISTED_FALLBACK_MODE else None,
                     "SUCCEEDED" if status in {"PASS", "REWORK", "ESCALATE"} else "BLOCKED", failure_class,
                     row["plan_id"], now, now),
                )
            if decision_record is not None:
                self._insert_review_decision(connection, decision_record, created_at=now)
            if next_state is not None:
                current = connection.execute("SELECT state FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
                if current is not None and current["state"] != next_state[0]:
                    self._transition_in_transaction(connection, row["task_id"], next_state[0], actor="controller", reason=next_state[1])

    def _apply_recorded_review_decision(self, attempt_id: str) -> dict[str, Any]:
        """P8-05: a review row was saved but the task never moved (a crash between the two writes).  Apply the stored decision from controller
        records only; anything not clearly PASS or REWORK goes to a person.  The state is re-checked inside the transaction, so a task that
        another path already moved is left alone."""
        interrupted = "the recorded automated review decision is applied after an interruption: "
        with self.db.transaction() as connection:
            stored = connection.execute("SELECT status,decision,task_id FROM automated_reviews WHERE attempt_id=?", (attempt_id,)).fetchone()
            if stored is None:
                return {"outcome": "NOT_ELIGIBLE", "attempt_id": attempt_id}
            task = connection.execute(
                "SELECT t.state,a.attempt_number=t.current_attempt AS is_current FROM tasks t JOIN attempts a ON a.task_id=t.task_id AND a.attempt_id=? WHERE t.task_id=?",
                (attempt_id, stored["task_id"])).fetchone()
            if task is not None and not task["is_current"]:
                return {"outcome": "NOT_ELIGIBLE", "attempt_id": attempt_id}      # a superseded attempt's decision is history (REL-01)
            if task is None or task["state"] != TaskState.AUTOMATED_REVIEW:
                return {"outcome": stored["status"], "attempt_id": attempt_id, "idempotent_replay": True}
            task_id = stored["task_id"]
            if stored["status"] == "PASS" and stored["decision"] == "PASS":
                self._transition_in_transaction(connection, task_id, TaskState.READY_FOR_INTEGRATION, actor="controller",
                                                reason=interrupted + "independent bounded automated review passed")
                outcome = "PASS"
            elif stored["status"] == "REWORK" and stored["decision"] == "REWORK":
                self._transition_in_transaction(connection, task_id, TaskState.REWORK, actor="controller",
                                                reason=interrupted + "one bounded automated review rework")
                self._transition_in_transaction(connection, task_id, TaskState.QUEUED, actor="controller",
                                                reason=interrupted + "one bounded automated rework queued with immutable feedback")
                outcome = "REWORK_QUEUED"
            else:   # ESCALATE, BLOCKED, or anything unknown: fail closed to a person
                self._transition_in_transaction(connection, task_id, TaskState.HUMAN_APPROVAL_REQUIRED, actor="controller",
                                                reason=interrupted + "the review could not approve the change, so human review is required")
                outcome = "HUMAN_REVIEW_REQUIRED"
        return {"outcome": outcome, "attempt_id": attempt_id, "idempotent_replay": True}

    def _recover_stranded_review_rework(self) -> list[str]:
        """P8-05: a task left in REWORK by a crash between the review's two rework moves goes on to QUEUED.  Only when the task's latest attempt
        has a saved REWORK review (controller records) and that attempt was not rejected; the state is re-checked in the transaction."""
        moved: list[str] = []
        rows = self.db.query(
            """SELECT t.task_id FROM tasks t JOIN attempts a ON a.task_id=t.task_id JOIN automated_reviews r ON r.attempt_id=a.attempt_id
               WHERE t.state='REWORK' AND r.status='REWORK' AND r.decision='REWORK' AND a.status<>'RESULT_REJECTED'
                 AND a.attempt_number=(SELECT MAX(attempt_number) FROM attempts WHERE task_id=t.task_id)
                 AND NOT EXISTS(SELECT 1 FROM retry_decisions d WHERE d.attempt_id=a.attempt_id AND d.status IN ('PENDING','WAITING_APPROVAL'))""")
        for row in rows:
            with self.db.transaction() as connection:
                current = connection.execute("SELECT state FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
                if current is None or current["state"] != TaskState.REWORK:
                    continue
                if connection.execute("""SELECT 1 FROM retry_decisions d JOIN attempts a ON a.attempt_id=d.attempt_id
                                          WHERE d.task_id=? AND d.status IN ('PENDING','WAITING_APPROVAL')
                                            AND a.attempt_number=(SELECT MAX(attempt_number) FROM attempts WHERE task_id=?)""",
                                      (row["task_id"], row["task_id"])).fetchone():
                    continue   # a person's retry decision for this attempt is pending; it decides
                self._transition_in_transaction(connection, row["task_id"], TaskState.QUEUED, actor="controller",
                                                reason="the recorded automated review decision is applied after an interruption: one bounded automated rework queued with immutable feedback")
            moved.append(row["task_id"])
        return moved

    def _escalate_automated_review(self, row: Any, request: ReviewRequest, reason: str, *, failure_class: str | None = None,
                                   decision_record: dict[str, Any] | None = None) -> dict[str, Any]:
        self._persist_automated_review(row, request, status="BLOCKED", decision="ESCALATE", failure_class=failure_class, decision_record=decision_record,
                                       next_state=(TaskState.HUMAN_APPROVAL_REQUIRED, reason))
        return {"outcome": "HUMAN_REVIEW_REQUIRED", "attempt_id": row["attempt_id"], "reason": reason}

    # ------------------------------------------------------------ review policy
    _DECISION_FIELDS = (
        "decision_id", "plan_id", "task_id", "attempt_id", "policy_id", "policy_digest", "rule_id", "mode", "independence_basis",
        "reviewer_capability_id", "reviewer_endpoint_id", "reviewer_url_digest", "reviewer_adapter_id", "reviewer_adapter_digest",
        "reviewer_provider", "reviewer_served_model_id", "reviewer_machine_id", "reviewer_session_id", "executor_session_id",
        "executor_identity_digest", "reviewer_identity_digest", "request_digest", "output_digest", "evidence_digest",
        "decision", "failure_class", "escalated", "human_gated",
    )

    def _repository_policy_profile(self, repository_id: str) -> str | None:
        rows = self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (repository_id,))
        return str(rows[0]["policy_profile"]) if rows else None

    def _decision_record(self, row: Any, request: ReviewRequest, *, policy_id: str, policy_digest: str, rule_id: str, mode: str,
                         basis: str, decision: str, candidate: ReviewerCandidate | None = None, reviewer_session: str | None = None,
                         executor_sessions: tuple[str, ...] = (), executor: ModelFacts | None = None, output_digest: str | None = None,
                         review: StructuredReview | None = None, failure_class: str | None = None, human_gated: bool | None = None,
                         evidence: dict[str, Any] | None = None, note: str | None = None, cloud_note: str | None = None) -> dict[str, Any]:
        """Build one review_decisions body (bounded, digest-only; no transcript, no raw diff).  ``cloud_note`` is the cloud decision in plain words."""
        findings: list[str] = []
        if review is not None:
            findings = [review.summary[:300], *[item[:300] for item in review.findings[:20]]]
        if note:
            findings.append(note[:300])
        if cloud_note:
            findings.append(cloud_note[:300])
        evidence_value = evidence if evidence is not None else {"evidence_status": "UNAVAILABLE_OR_UNSAFE"}
        escalated = decision == "ESCALATE"
        reviewer_identity = candidate.facts.identity_digest() if candidate is not None else None
        return {
            "decision_id": new_id("reviewdec"), "plan_id": row["plan_id"], "task_id": row["task_id"], "attempt_id": row["attempt_id"],
            "policy_id": policy_id, "policy_digest": policy_digest, "rule_id": rule_id, "mode": mode, "independence_basis": basis,
            "reviewer_capability_id": candidate.capability_id if candidate else None,
            "reviewer_endpoint_id": candidate.endpoint_id if candidate else None,
            "reviewer_url_digest": candidate.url_digest if candidate else None,
            "reviewer_adapter_id": candidate.adapter_id if candidate else None,
            "reviewer_adapter_digest": candidate.adapter_digest if candidate else None,
            "reviewer_provider": candidate.provider if candidate else None,
            "reviewer_served_model_id": candidate.served_model_id if candidate else None,
            "reviewer_machine_id": candidate.machine_id if candidate else None,
            "reviewer_session_id": reviewer_session if candidate else None,
            "executor_session_id": executor_sessions[0] if executor_sessions else None,
            "executor_identity_digest": executor.identity_digest() if executor else None, "reviewer_identity_digest": reviewer_identity,
            "request_digest": request.digest, "output_digest": output_digest,
            "evidence_digest": self._evidence_digest(evidence_value),
            "decision": decision, "failure_class": failure_class, "escalated": 1 if escalated else 0,
            "human_gated": 1 if (escalated or human_gated) else 0, "findings": findings,
        }

    @staticmethod
    def _evidence_digest(evidence: Any) -> str:
        """Digest of the evidence a decision was made on.  Evidence too large to serialize is exactly the case that must still reach a person, so it
        is digested as unavailable instead of refusing the escalation that would record it."""
        try:
            return hashlib.sha256(canonical_evidence_bytes(evidence)).hexdigest()
        except ConfigurationError:
            return hashlib.sha256(canonical_json_bytes({"evidence_status": "UNAVAILABLE_OR_UNSAFE"})).hexdigest()

    def _insert_review_decision(self, connection: Any, record: dict[str, Any], *, created_at: str) -> None:
        body = dict(record, created_at=created_at)
        rendered = canonical_json_bytes(body).decode("utf-8")
        columns = [*self._DECISION_FIELDS, "created_at"]
        # The attempt's recorded effective policy rides next to (not inside) the canonical payload.
        inserted = connection.execute(
            f"""INSERT INTO review_decisions(payload_sha256,payload_json,findings_json,{','.join(columns)},effective_policy_digest)
                VALUES(?,?,?,{','.join('?' for _ in columns)},(SELECT effective_policy_digest FROM attempts WHERE attempt_id=?))
                ON CONFLICT(attempt_id) DO NOTHING""",
            (payload_sha256(body), rendered, json.dumps(body["findings"], sort_keys=True, separators=(",", ":")), *(body[name] for name in columns), body["attempt_id"]),
        )
        if inserted.rowcount == 1:
            self.db.audit(
                connection, actor="controller", event_type="REVIEW_DECISION_RECORDED", reason="automated review decision recorded",
                controller_version=__version__, policy_version=self.policy.version, task_id=body["task_id"], attempt_id=body["attempt_id"],
                details={"decision_id": body["decision_id"], "mode": body["mode"], "decision": body["decision"], "independence_basis": body["independence_basis"]},
                correlation=self._correlation(
                    connection, body["attempt_id"], review_decision_id=body["decision_id"],
                    outcome_class={"PASS": "SUCCEEDED", "REWORK": "FAILED", "ESCALATE": "ESCALATED"}[body["decision"]]),
            )

    def _review_escalation(self, row: Any, request: ReviewRequest, reason: str, ctx: dict[str, Any], *, failure_class: str | None = None,
                           basis: str = "UNPROVEN", candidate: ReviewerCandidate | None = None, session: str | None = None,
                           output_digest: str | None = None, review: StructuredReview | None = None, mode: str | None = None) -> dict[str, Any]:
        record = self._decision_record(
            row, request, policy_id=ctx["policy_id"], policy_digest=ctx["policy_digest"], rule_id=ctx["rule_id"], mode=mode or ctx["mode"],
            basis=basis, decision="ESCALATE", candidate=candidate, reviewer_session=session, executor_sessions=ctx.get("sessions", ()),
            executor=ctx.get("executor"), output_digest=output_digest, review=review, failure_class=failure_class,
            evidence=ctx.get("evidence"), note=reason, cloud_note=ctx.get("cloud_note"))
        return self._escalate_automated_review(row, request, reason, failure_class=failure_class, decision_record=record)

    def run_automated_review(self, attempt_id: str, *, local_only: bool = False) -> dict[str, Any]:
        row = self._automated_review_context(attempt_id)
        if row is None or row["state"] != TaskState.AUTOMATED_REVIEW:
            return {"outcome": "NOT_ELIGIBLE", "attempt_id": attempt_id}
        existing = self.db.query("SELECT status,decision FROM automated_reviews WHERE attempt_id=?", (attempt_id,))
        if existing:
            return self._apply_recorded_review_decision(attempt_id)   # P8-05: the row exists but the task never moved
        profile_name = self._repository_policy_profile(row["repository_id"])
        try:
            policy = resolve_policy(self.policy_body, profile_name)
            policy_id, policy_digest = policy.policy_id, policy.digest
        except ConfigurationError as exc:
            policy, policy_id, policy_digest = None, "invalid-policy", payload_sha256({"unresolvable_policy_for": profile_name})
            policy_error = str(exc)
        ctx: dict[str, Any] = {"policy_id": policy_id, "policy_digest": policy_digest, "rule_id": "unresolved", "mode": "DETERMINISTIC_ONLY"}
        try:
            effective, _effective_digest = self._attempt_effective_policy_standalone(attempt_id)
            effective_error = ""
        except OperatingPolicyRefusal as exc:
            effective, effective_error = None, str(exc)
        ctx["effective"] = effective
        ctx["risk"] = row["risk_class"]
        try:
            executor, evidence = self._review_evidence(row)
        except ConductorError:
            request = ReviewRequest(
                row["plan_id"], row["task_id"], attempt_id, row["base_sha"],
                row["result_commit_sha"], "controller-unavailable",
                {"evidence_status": "UNAVAILABLE_OR_UNSAFE"},
            )
            return self._review_escalation(row, request, "controller could not generate safe candidate review evidence", ctx,
                                           failure_class=FailureClass.VALIDATION_FAILURE.value, basis="NOT_APPLICABLE")
        request = ReviewRequest(row["plan_id"], row["task_id"], attempt_id, row["base_sha"], row["result_commit_sha"], executor, evidence)
        ctx["evidence"] = evidence
        # D-013 and FR-27 and FR-38 and the review rules are decided by one pure function (review_rules); this method only acts on its answer.
        # D-013: output from a capability without a valid qualification skips every automated review (model and no-model) and goes
        # to a human.  The decision record says so; it never claims a model approved the work.
        untrusted = self._attempt_trust_refusal(attempt_id)
        # FR-27: the declared risk is a floor, never the whole answer; the changed files can only raise it.
        risk = self._derived_risk(row["risk_class"], evidence["changed_files"])
        ctx["risk"] = risk
        checks = evidence["checks"]
        checks_failed = any(not check.get("passed") for check in checks)
        decision = review_decision(ReviewInputs(
            trust_refusal=untrusted, declared_risk=row["risk_class"], derived_risk=risk, policy=policy, policy_error=policy_error if policy is None else "",
            effective_trusted=effective is not None, effective_error=effective_error,
            # FR-38: the review rules are the ones this attempt was prepared under.  An edit of the live review policy since then
            # does not change how recorded work is judged; it sends the work to a human instead.
            review_policy_unchanged=effective is None or effective.review_policy_digest is None or effective.review_policy_digest == policy_digest,
            minimum_review_mode=None if effective is None else effective.minimum_review_mode,
            model_review_required=effective is not None and effective.model_review_required(risk),
            allow_no_model_review=effective is not None and bool(effective.flags["allow_no_model_review"]),
            profile_permits_no_model_review=profile_permits_no_model_review(self.policy_body, profile_name),
            task_kind=row["task_type"], repository_id=row["repository_id"], file_count=len(evidence["changed_files"]),
            byte_count=evidence["candidate_diff"]["byte_count"],
            checks="absent" if not checks else "failing" if checks_failed else "passing"))
        ctx.update(rule_id=decision.rule_id, mode=decision.mode)
        if decision.kind == ESCALATE:
            return self._review_escalation(row, request, reason_words(decision), ctx, failure_class=decision.failure_class, basis="NOT_APPLICABLE")
        if decision.kind == NO_MODEL:
            return self._unreviewed_review(row, request, decision.rule, ctx)
        return self._model_review(row, request, decision.rule, ctx, executor=executor, checks_failed=checks_failed,
                                  local_only=local_only or row["mode"] == "LOCAL_ONLY")

    def _unreviewed_review(self, row: Any, request: ReviewRequest, rule: Any, ctx: dict[str, Any]) -> dict[str, Any]:
        """DETERMINISTIC_ONLY and NO_MODEL_REVIEW: no reviewer, verified evidence only, and always a human afterwards.

        ``review_rules.review_decision`` already refused every case that must not get here; this writes the record and moves the task."""
        evidence = ctx["evidence"]
        record = self._decision_record(row, request, policy_id=ctx["policy_id"], policy_digest=ctx["policy_digest"], rule_id=ctx["rule_id"],
                                       mode=rule.mode, basis="NOT_APPLICABLE", decision="PASS", human_gated=True, evidence=evidence,
                                       note="verified deterministic evidence; no model reviewer")
        # The compatibility row records that a human decides next; it never claims a model approved the change.
        reason = "verified deterministic evidence satisfied the review policy; changed work still requires human approval"
        self._persist_automated_review(row, request, status="ESCALATE", decision="ESCALATE", mode=rule.mode, decision_record=record,
                                       next_state=(TaskState.HUMAN_APPROVAL_REQUIRED, reason))
        return {"outcome": "HUMAN_REVIEW_REQUIRED", "attempt_id": row["attempt_id"], "reason": reason, "mode": rule.mode}

    @staticmethod
    def _thaw_review_output(value: Any) -> Any:
        if isinstance(value, dict) or hasattr(value, "items"):
            return {key: ReviewPipelineMixin._thaw_review_output(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [ReviewPipelineMixin._thaw_review_output(item) for item in value]
        return value

    @staticmethod
    def _derived_risk(declared: str, changed_files: list[str]) -> str:
        """FR-27: ``max(declared, classify_risk(changed files))``.  The paths are controller-verified; an unknown declared risk stays unknown."""
        if declared not in RISK_ORDER:
            return declared
        return max(declared, classify_risk(list(changed_files), ""), key=RISK_ORDER.__getitem__)

    @staticmethod
    def _reviewer_allowlist_refusal(ctx: dict[str, Any], candidate: ReviewerCandidate) -> str | None:
        """FR-18: the operating profile's provider/model/runtime/machine allowlists apply to reviewers exactly as to workers, and are
        checked BEFORE the reviewer is invoked.  Unknown reviewer facts are refused when an allowlist restricts that dimension."""
        effective = ctx.get("effective")
        if effective is None:
            return "the operating policy for this attempt is unavailable"
        return effective.allowlist_refusal(candidate.allowlist_dimensions)

    def _model_review(self, row: Any, request: ReviewRequest, rule: Any, ctx: dict[str, Any], *, executor: str, checks_failed: bool, local_only: bool) -> dict[str, Any]:
        selector = ReviewerSelector(self.db, self.settings)
        evidence = ctx["evidence"]
        try:
            validate_review_packet(evidence)
        except ConfigurationError as exc:
            return self._review_escalation(row, request, str(exc), ctx, failure_class=FailureClass.POLICY_DENIAL.value)
        ctx["executor"] = selector.executor_facts(executor)
        ctx["sessions"] = selector.executor_sessions(row["attempt_id"])
        session = session_id_for(request.digest, rule.independence or "MODEL")
        # Stage 17a.3 (D-027): whether the cloud route may be used for this repository is read from durable state now.  When it may not, the review runs
        # exactly as local_only does (the local route, or a person; never a self-review), and the decision is recorded in plain words.
        explicit_local = local_only   # the run (or its planner mode) asked for local models only; the cloud decision below is read again before each cloud entry
        cloud = CloudAccess(self.db).decision(row["repository_id"], task_id=str(row["task_id"]))
        ctx["cloud_note"] = None if cloud.allowed else cloud.words   # recorded with the review when the cloud route was not used
        local_only = local_only or not cloud.allowed
        ctx["reviewer_block"] = self._reviewer_context(str(row["task_id"]), redact=not local_only, local_only=local_only)   # Stage 17c: the person's directions and documents (redacted whenever a cloud route could be used)
        if not local_only and not self.request_material_cloud_ok(str(row["task_id"])):
            ctx["reviewer_block"] = None   # D-041: a member of the group does not allow the request's own material to go to the cloud, so no cloud route is given it; this step's evidence is unaffected
        ctx["agent_selection"], ctx["agent_block"] = self._reviewer_configuration(row, redact=not local_only)      # FC-34.1: (None, None) unless the switch is on and a configuration is chosen for this review
        try:
            candidate = selector.enabled_adapter(min_tier=rule.min_tier)
        except ConfigurationError as exc:
            return self._review_escalation(row, request, f"the enabled reviewer cannot be used: {exc}; human review required", ctx,
                                           failure_class=FailureClass.UNAVAILABLE_RUNTIME.value)
        if candidate is not None and local_only and candidate.selection is not None and adapter_is_cloud(candidate.selection.profile.envelope.payload):   # local_only includes the run's own flag
            candidate = None   # an enabled reviewer that reaches a cloud connection is not used here; a local adapter profile is not a cloud route and stays
        if candidate is not None:
            refusal = self._reviewer_allowlist_refusal(ctx, candidate)
            if refusal:
                return self._review_escalation(row, request, f"the reviewer is not allowed by the operating policy: {refusal}; human review required", ctx,
                                               failure_class=FailureClass.POLICY_DENIAL.value, candidate=candidate, session=session)
            return self._review_with_adapter(row, request, rule, ctx, candidate, session, selector, checks_failed=checks_failed)
        # Nothing enabled: the reviewer job list applies (Stage 17b.1, D-038).  Before each entry is asked it is checked (FR-18): qualified for the job, allowed by the operating profile's
        # allowlists, independent of the executor, and, for a cloud route, allowed by the cloud decision read from durable state at that moment.  A skipped entry is recorded with its
        # reason and never called; when none remains no reviewer is invoked at all and a person reviews.
        router = self._review_router()
        try:
            listed = router.entries()
        except StructuredAgentError as exc:
            return self._review_escalation(row, request, str(exc), ctx, failure_class=exc.failure_class.value, session=session)
        candidates = {entry.position: selector.route_candidate(entry) for entry in listed}
        chosen = ctx.get("agent_selection")
        if chosen is not None and "model_ref" in chosen.configuration and not any(entry.connection_id == chosen.configuration["model_ref"] for entry in listed):
            why = (f"The agent configuration {chosen.config_id} names the model connection {chosen.configuration['model_ref']}, which is not on the reviewer list, so no reviewer was called. "
                   f"Choose another configuration or clear the choice ({agent_configurations.SELECT_COMMAND} --clear), or let this project review with the baseline "
                   f"({agent_configurations.SELECT_COMMAND} --project {row['repository_id']} --fallback-to-baseline on); human review is required meanwhile.")
            if not chosen.fallback_to_baseline:
                return self._review_escalation(row, request, why, ctx, failure_class=FailureClass.POLICY_DENIAL.value, session=session)
            ctx["agent_selection"] = ctx["agent_block"] = None      # the project opted in to the baseline: nothing of the configuration is applied

        def independence(entry: Any) -> Any:
            candidate = candidates[entry.position]
            refusal = self._reviewer_allowlist_refusal(ctx, candidate)
            if refusal is not None:
                return (agent_routing.POLICY_ALLOWLIST, f"the reviewer is not allowed by the operating policy: {refusal}")
            if rule.compat is None:
                basis, reason = self._prove_independence(rule, ctx, candidate, session)
                if basis is None:
                    return ("NOT_INDEPENDENT", f"review independence is not proven: {reason}")
            return None

        extra_evidence = {**({"request_context": ctx["reviewer_block"]} if ctx.get("reviewer_block") is not None else {}), **({"agent_configuration": ctx["agent_block"]} if ctx.get("agent_block") is not None else {})}
        sent = replace(request, evidence={**request.evidence, **extra_evidence}) if extra_evidence else request
        # The reviewer's context was redacted (or not) from the first cloud decision and the run's own flag (`local_only`): a cloud entry is asked only if that said cloud was possible.
        per_entry_requests = self._router_accepts(router, "request_for")

        def legacy_shared_gate(entry: Any) -> Any:
            if (entry.cloud and not per_entry_requests and sent.evidence.get("request_context") is not None
                    and not self.request_material_cloud_ok(str(row["task_id"]))):
                return ("CLOUD_NOT_ALLOWED", "shared request material is no longer allowed for every repository in this Work request")
            return None

        gate = JobRoutes.combine(JobRoutes.local_only_gate() if explicit_local else None, independence, self.job_routes().cloud_gate(row["repository_id"], task_id=str(row["task_id"])),
                                 legacy_shared_gate, None if cloud.allowed else JobRoutes.prepared_for_local_gate(), agent_configurations.route_gate(ctx.get("agent_selection")))

        def request_for(entry: Any) -> ReviewRequest:
            if not entry.cloud:
                return sent
            # Rebuild at each cloud entry: a peer can lose consent after an earlier reviewer was unavailable.
            return self._redacted_request(row, sent)
        try:
            if per_entry_requests:
                outcome = router.review(sent, risk_class=ctx.get("risk", row["risk_class"]), gate=gate, request_for=request_for)
            else:
                outcome = router.review(sent, risk_class=ctx.get("risk", row["risk_class"]), gate=gate)
        except NoRoute as exc:
            self.job_routes().record_evidence(exc.trace, "REVIEW", str(row["attempt_id"]), row["repository_id"])
            policy_only = not exc.trace.unavailable and exc.trace.skipped and all(
                item.code in {agent_routing.POLICY_ALLOWLIST, "NOT_INDEPENDENT", agent_routing.SELF_REVIEW} for item in exc.trace.skipped)
            first = candidates[min(candidates)] if candidates else None
            return self._review_escalation(row, request, str(exc), ctx, failure_class=(FailureClass.POLICY_DENIAL.value if policy_only else exc.failure_class.value),
                                           candidate=first, session=session)
        except StructuredAgentError as exc:
            return self._review_escalation(row, request, str(exc), ctx, failure_class=exc.failure_class.value)
        self.job_routes().record_evidence(outcome.trace, "REVIEW", str(row["attempt_id"]), row["repository_id"])
        review, entry, trace = outcome.value, outcome.entry, outcome.trace
        refused_after = independence(entry)   # defence in depth: an answer from an entry the operating policy or the independence proof refuses is never accepted
        if refused_after is not None:
            return self._review_escalation(row, request, f"the answer came from a route that is not a route the operating policy allows ({refused_after[1]}); human review required", ctx,
                                           failure_class=FailureClass.POLICY_DENIAL.value, candidate=candidates[entry.position], session=session, review=review)
        reviewer = entry.identity
        if same_model_identity_text(reviewer, executor):
            return self._review_escalation(row, request, "reviewer may not approve its own execution", ctx)
        candidate = candidates[entry.position]
        fresh = CloudAccess(self.db).decision(row["repository_id"], task_id=str(row["task_id"]))
        cloud_off = explicit_local or not fresh.allowed or any(item.code == "CLOUD_NOT_ALLOWED" for item in trace.skipped)
        ctx["cloud_note"] = None if entry.cloud or not cloud_off or fresh.allowed else fresh.words
        route_mode = "LOCAL_ONLY" if (cloud_off and not entry.cloud) else (PERSISTED_FALLBACK_MODE if trace.unavailable else PERSISTED_PRIMARY_MODE)
        basis = "LEGACY_IDENTITY" if rule.compat is not None else self._prove_independence(rule, ctx, candidate, session)[0]
        if basis is None:  # defence in depth: the proof ran before the call and cannot differ here
            return self._review_escalation(row, request, "review independence is not proven; human review required", ctx,
                                           failure_class=FailureClass.POLICY_DENIAL.value, candidate=candidate, session=session, review=review)
        return self._finish_model_review(row, request, rule, ctx, review, route_mode, reviewer, candidate, session, basis, checks_failed=checks_failed)

    def _redacted_request(self, row: Any, request: ReviewRequest) -> ReviewRequest:
        """B-X3: the same review request with secrets removed from the candidate diff before it is cut (and from the person's context); a cloud route is only ever given this one."""
        _executor, evidence = self._review_evidence(row, redact=True)
        extra = request.evidence.get("request_context")
        if extra is not None and self.request_material_cloud_ok(str(row["task_id"])):
            evidence = {**evidence, "request_context": extra}
        if request.evidence.get("agent_configuration") is not None:
            evidence = {**evidence, "agent_configuration": request.evidence["agent_configuration"]}      # (FC-34.1: already redacted when it was cut, because a cloud route could be used)
        return replace(request, evidence=evidence)

    @staticmethod
    def _router_accepts(router: Any, *names: str) -> bool:
        try:
            parameters = inspect.signature(router.review).parameters
        except (TypeError, ValueError):
            return False
        return any(item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values()) or all(name in parameters for name in names)

    @staticmethod
    def _prove_independence(rule: Any, ctx: dict[str, Any], candidate: ReviewerCandidate, session: str) -> tuple[str | None, str]:
        if rule.mode == "CROSS_MODEL":
            ok, reason = check_model_independence(ctx.get("executor"), candidate.facts)
            return ("MODEL_DISTINCT" if ok else None), reason
        ok, reason = check_session_independence(session, ctx.get("sessions", ()))
        return ("SESSION_DISTINCT" if ok else None), reason

    def _review_with_adapter(self, row: Any, request: ReviewRequest, rule: Any, ctx: dict[str, Any], candidate: ReviewerCandidate, session: str,
                             selector: ReviewerSelector, *, checks_failed: bool) -> dict[str, Any]:
        """Run an enabled reviewer adapter through the durable invocation runner after independence is proven."""
        basis, reason = self._prove_independence(rule, ctx, candidate, session)
        if basis is None:
            return self._review_escalation(row, request, f"review independence is not proven: {reason}; human review required", ctx,
                                           failure_class=FailureClass.POLICY_DENIAL.value, candidate=candidate, session=session)
        chosen = ctx.get("agent_selection")
        if chosen is not None and "model_ref" in chosen.configuration:
            if not chosen.fallback_to_baseline:
                return self._review_escalation(row, request, f"The agent configuration {chosen.config_id} names the model connection {chosen.configuration['model_ref']}, but the enabled reviewer is used "
                                               "here, so the configuration cannot be honored. Clear the choice or let the project review with the baseline; human review is required meanwhile.", ctx,
                                               failure_class=FailureClass.POLICY_DENIAL.value, candidate=candidate, session=session)
            ctx["agent_selection"] = ctx["agent_block"] = None
        selection = candidate.selection
        assert selection is not None
        registry = selector.last_registry
        profile = selection.profile
        cloud_adapter = adapter_is_cloud(profile.envelope.payload)
        packet = json.loads((self._redacted_request(row, request) if cloud_adapter else request).canonical_bytes())      # B-X3: a cloud adapter is given the redacted diff
        if ctx.get("reviewer_block") is not None and (not cloud_adapter or self.request_material_cloud_ok(str(row["task_id"]))):
            packet["evidence"] = {**packet["evidence"], "request_context": Documents.without_pictures(ctx["reviewer_block"])}   # an enabled adapter takes no files, so pictures are only listed
        if ctx.get("agent_block") is not None:
            packet["evidence"] = {**packet["evidence"], "agent_configuration": ctx["agent_block"]}      # FC-34.1: (already redacted when a cloud route could be used)
        p = profile.envelope.payload
        seed = request.digest[:40]
        intent = {
            "invocation_id": "review-" + seed, "adapter_id": profile.envelope.object_id, "adapter_digest": profile.digest,
            "invocation_kind": "REVIEWER", "role": "reviewer", "repository_id": "repo-" + payload_sha256({"repository_id": row["repository_id"]}),
            "base_sha": row["base_sha"], "candidate_sha": row["result_commit_sha"],
            "evidence_digest": hashlib.sha256(canonical_evidence_bytes(ctx["evidence"])).hexdigest(),
            "provider": p["provider"], "model": p["model"], "build": p["build"], "harness_digest": p["harness_digest"],
            "configuration_digest": p["configuration_digest"], "credential_profile_id": p["credential_profile_id"],
            "effective_limits_digest": payload_sha256({"limits": dict(p["limits"])}),
            "session_id": session, "instance_id": "review-instance-" + seed,
            "request_digest": hashlib.sha256(canonical_evidence_bytes(packet)).hexdigest(),
            "response_schema_digest": payload_sha256({"decision": ["PASS", "REWORK", "ESCALATE"]}),
            "fallback_chain_digest": payload_sha256({"fallback": self._reviewer_fallback()}),
            "fallback_from_invocation_id": None, "offline_policy": "ONLINE", "idempotency_key": "review-" + seed,
        }
        runner = AssistantInvocationRunner(AdapterEvidenceLedger(self.db, registry), registry=registry, profile_registry=registry)
        if adapter_is_cloud(profile.envelope.payload):   # Stage 17a.3: read the cloud decision again immediately before the start; turned off since the first look means no new cloud call
            fresh = CloudAccess(self.db).decision(row["repository_id"], task_id=str(row["task_id"]))
            if not fresh.allowed:
                ctx["cloud_note"] = fresh.words
                return self._review_escalation(row, request, f"{fresh.words}; the selected reviewer needs a cloud connection, so human review is required", ctx,
                                               failure_class=FailureClass.POLICY_DENIAL.value, basis=basis, candidate=candidate, session=session)
            if packet["evidence"].get("request_context") is not None and not self.request_material_cloud_ok(str(row["task_id"])):
                return self._review_escalation(row, request, "Shared request material is no longer allowed for every repository, so the cloud reviewer was not started.", ctx,
                                               failure_class=FailureClass.POLICY_DENIAL.value, basis=basis, candidate=candidate, session=session)
        try:
            result = runner.run(profile=profile, intent=intent, request=packet, actor="controller", reason="review-policy-reviewer")
        except Exception:
            return self._review_escalation(row, request, "the selected reviewer could not be run; human review required", ctx,
                                           failure_class=FailureClass.UNAVAILABLE_RUNTIME.value, basis=basis, candidate=candidate, session=session)
        if not isinstance(result, PendingAssistantInvocation):
            return self._review_escalation(row, request, "the selected reviewer did not produce a result; human review required", ctx,
                                           failure_class=result.failure_class or FailureClass.UNAVAILABLE_RUNTIME.value, basis=basis, candidate=candidate, session=session)
        try:
            review = validate_review_response(self._thaw_review_output(result.output))
        except (StructuredAgentError, ConfigurationError, TypeError, ValueError, KeyError):
            runner.finalize_failure(result, failure_class=FailureClass.MALFORMED_RESULT.value, actor="controller", reason="review output rejected")
            return self._review_escalation(row, request, "the reviewer returned malformed output; human review required", ctx,
                                           failure_class=FailureClass.MALFORMED_RESULT.value, basis=basis, candidate=candidate, session=session,
                                           output_digest=result.output_digest)
        runner.finalize_success(result, actor="controller", reason="review output validated")
        identity = f"{candidate.provider}/{candidate.served_model_id}"
        return self._finish_model_review(row, request, rule, ctx, review, "ADAPTER", identity, candidate, session, basis,
                                         checks_failed=checks_failed, output_digest=result.output_digest)

    @staticmethod
    def _reviewer_fallback() -> str:
        return "human-only-v1"

    def _finish_model_review(self, row: Any, request: ReviewRequest, rule: Any, ctx: dict[str, Any], review: StructuredReview, route_mode: str,
                             reviewer: str, candidate: ReviewerCandidate, session: str, basis: str, *, checks_failed: bool,
                             output_digest: str | None = None) -> dict[str, Any]:
        attempt_id = row["attempt_id"]

        def record(decision: str, failure_class: str | None = None) -> dict[str, Any]:
            return self._decision_record(
                row, request, policy_id=ctx["policy_id"], policy_digest=ctx["policy_digest"], rule_id=rule.rule_id, mode=rule.mode, basis=basis,
                decision=decision, candidate=candidate, reviewer_session=session, executor_sessions=ctx.get("sessions", ()), executor=ctx.get("executor"),
                output_digest=output_digest, review=review, failure_class=failure_class, evidence=ctx["evidence"], cloud_note=ctx.get("cloud_note"))

        if review.decision == "PASS" and checks_failed:
            # A deterministic failure overrides any model approval.
            self._persist_automated_review(row, request, status="ESCALATE", decision="ESCALATE", review=review, mode=route_mode, reviewer_model_identity=reviewer,
                                           failure_class=FailureClass.FAILED_DETERMINISTIC_CHECK.value, decision_record=record("ESCALATE", FailureClass.FAILED_DETERMINISTIC_CHECK.value))
            return self._escalate_automated_review(row, request, "a deterministic check failed, which overrides the model review; human review required",
                                                   failure_class=FailureClass.FAILED_DETERMINISTIC_CHECK.value)
        if review.decision == "PASS":
            self._persist_automated_review(row, request, status="PASS", decision="PASS", review=review, mode=route_mode, reviewer_model_identity=reviewer, decision_record=record("PASS"),
                                           next_state=(TaskState.READY_FOR_INTEGRATION, "independent bounded automated review passed"))
            return {"outcome": "PASS", "attempt_id": attempt_id}
        if review.decision == "REWORK" and rework_text_is_unsafe(review):
            # FR-18: this text would be queued to the next worker as instructions, and it is derived from worker-controlled evidence.
            # Text that asks to ignore instructions, alter approval, move secrets, use the network or remote git, or touch .git and CI is never re-queued; a human decides.
            self._persist_automated_review(row, request, status="ESCALATE", decision="ESCALATE", review=review, mode=route_mode, reviewer_model_identity=reviewer,
                                           failure_class=FailureClass.POLICY_DENIAL.value, decision_record=record("ESCALATE", FailureClass.POLICY_DENIAL.value))
            return self._escalate_automated_review(row, request, "the reviewer's rework text looks like instruction hijacking or asks for authority, credential, network, or CI changes, so it is not queued to a worker; human review required",
                                                   failure_class=FailureClass.POLICY_DENIAL.value)
        if review.decision == "REWORK":
            prior = self.db.query("SELECT 1 FROM automated_reviews WHERE task_id=? AND decision='REWORK' AND attempt_id<>? LIMIT 1", (row["task_id"], attempt_id))
            if not prior:   # FC-27.2 (D-077): the one automated rework is shared with a security assessment that sent an earlier attempt back
                prior = self.db.query("SELECT 1 FROM audit_events WHERE task_id=? AND event_type='ASSESSMENT_REWORK_QUEUED' AND attempt_id<>? LIMIT 1", (row["task_id"], attempt_id))
            if prior:
                self._persist_automated_review(row, request, status="ESCALATE", decision="ESCALATE", review=review, mode=route_mode, reviewer_model_identity=reviewer,
                                               failure_class="REWORK_LIMIT", decision_record=record("ESCALATE", "REWORK_LIMIT"))
                return self._escalate_automated_review(row, request, "automatic rework limit reached")
            self._persist_automated_review(row, request, status="REWORK", decision="REWORK", review=review, mode=route_mode, reviewer_model_identity=reviewer, decision_record=record("REWORK"))
            self.transition(row["task_id"], TaskState.REWORK, actor="controller", reason="one bounded automated review rework")
            self.transition(row["task_id"], TaskState.QUEUED, actor="controller", reason="one bounded automated rework queued with immutable feedback")
            return {"outcome": "REWORK_QUEUED", "attempt_id": attempt_id}
        self._persist_automated_review(row, request, status="ESCALATE", decision="ESCALATE", review=review, mode=route_mode, reviewer_model_identity=reviewer, decision_record=record("ESCALATE"))
        return self._escalate_automated_review(row, request, "automated reviewer escalated to human")

    def continue_automated_pipeline(self, attempt_id: str, *, local_only: bool = False) -> dict[str, Any]:
        """Idempotent result-first continuation for successful LOW/MEDIUM run tasks."""
        row = self._automated_review_context(attempt_id)
        if row is None:
            return {"outcome": "NOT_ELIGIBLE", "attempt_id": attempt_id}
        try:
            packet = json.loads(row["result_packet_json"] or "null")
        except (TypeError, json.JSONDecodeError):
            return {"outcome": "WAITING_FOR_RESULT", "attempt_id": attempt_id}
        if row["state"] == TaskState.RESULT_PENDING and isinstance(packet, dict) and packet.get("status") == "SUCCESS" and packet.get("changed_files") and self._awaits_controller_candidate_finalization(row):
            self.finalize_candidate(attempt_id, expected_paths=list(packet["changed_files"]), actor="controller")
            row = self._automated_review_context(attempt_id)
        if row is not None and row["state"] == TaskState.RESULT_PENDING:
            if self.verify_attempt(attempt_id, checks="job").get("outcome") == "CHECKING":
                return {"outcome": "CHECKING", "attempt_id": attempt_id}      # the checks run in the background; the next tick collects them
            row = self._automated_review_context(attempt_id)
        # Verification persists complete evidence before it enters the
        # documentation-impact checkpoint.  A restart at that exact boundary
        # resumes from it rather than executing Git validation or checks again.
        if row is not None and row["state"] == TaskState.DOC_IMPACT_CHECK:
            self._continue_post_verification(attempt_id)
            row = self._automated_review_context(attempt_id)
        if row is not None and row["state"] == TaskState.AUTOMATED_REVIEW:
            return self.run_automated_review(attempt_id, local_only=local_only)
        return {"outcome": row["state"] if row is not None else "NOT_ELIGIBLE", "attempt_id": attempt_id}


    # ----------------------------------------------- a controller failure after the change was verified (F-085)
    _POST_VERIFICATION_REVIEW_STATES = (TaskState.CODE_VALID, TaskState.DOC_IMPACT_CHECK, TaskState.AUTOMATED_REVIEW)

    @staticmethod
    def _verified_candidate_intact(attempt: Any) -> bool:
        """The attempt's own records say a controller-finalized candidate passed verification: VERIFIED evidence for exactly the recorded commit."""
        try:
            verification = json.loads(attempt["verification_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            return False
        candidate = attempt["result_commit_sha"]
        return (isinstance(verification, dict) and verification.get("status") == "VERIFIED" and isinstance(candidate, str) and len(candidate) == 40
                and verification.get("candidate_sha") == candidate)

    @staticmethod
    def _controller_failure_words(exc: BaseException) -> str:
        detail = " ".join(str(exc).split())[:80] or type(exc).__name__
        return (f"The change passed its checks, but ForgeCommand could not finish preparing it for automated review ({detail}). "
                "Nothing was rejected and the change is kept. Read the change and approve or reject it yourself.")

    def _escalate_after_controller_failure(self, row: Any, exc: BaseException, *, ownership_released: bool = True) -> bool:
        """A failure inside the controller's own pipeline after a candidate was verified is not the worker's fault, so it must not reject the worker's result.

        Such a task (CODE_VALID, DOC_IMPACT_CHECK, or AUTOMATED_REVIEW with VERIFIED evidence for its candidate) goes to a person: HUMAN_APPROVAL_REQUIRED is a legal
        edge from each of them, the candidate commit, worktree, and result are untouched, and the reason is written in plain words on the decision record and the task's
        state change.  Returns False (and changes nothing) for any other task, so the caller keeps its existing handling.  Never raises for a recorded outcome."""
        attempt_id = str(row["attempt_id"])
        found = self.db.query(
            """SELECT t.task_id,t.state,t.repository_id,a.attempt_id,a.result_commit_sha,a.verification_json,a.result_packet_json
                 FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=?""", (attempt_id,))
        if not found or found[0]["state"] not in self._POST_VERIFICATION_REVIEW_STATES or not self._verified_candidate_intact(found[0]):
            return False
        attempt = found[0]
        reason = self._controller_failure_words(exc)
        try:  # an ownership still marked active is released only when the caller has proven the runtime stopped, exactly as a rejected result's would be
            lease = self.db.query("SELECT state FROM leases WHERE lease_id=?", (row["lease_id"],))
            if lease and lease[0]["state"] == "ACTIVE" and ownership_released:
                with self.db.transaction() as connection:
                    connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=? AND state='ACTIVE'", (row["lease_id"],))
                    connection.execute("UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'", (utc_now(), attempt_id))
        except (KeyError, IndexError, TypeError):
            pass   # a row without a lease column (not an active-runtime row) has no ownership to release
        with self.db.transaction() as connection:
            self.db.audit(
                connection, actor="controller", event_type="AUTOMATED_REVIEW_UNAVAILABLE", reason=reason,
                controller_version=__version__, policy_version=self.policy.version, repository_id=attempt["repository_id"],
                task_id=attempt["task_id"], attempt_id=attempt_id, commit_sha=attempt["result_commit_sha"],
                details={"state": str(attempt["state"]), "error_type": type(exc).__name__, "error": " ".join(str(exc).split())[:300],
                         "candidate_preserved": True, "worker_result_rejected": False})
        try:
            context = self._automated_review_context(attempt_id)
            if context is None:
                raise ConductorError("no run-owned review context")
            try:
                packet = json.loads(attempt["result_packet_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                packet = {}
            executor = packet.get("model_identity") if isinstance(packet, dict) and isinstance(packet.get("model_identity"), str) and packet.get("model_identity") else "controller-unavailable"
            try:
                policy = resolve_policy(self.policy_body, self._repository_policy_profile(context["repository_id"]))
                policy_id, policy_digest = policy.policy_id, policy.digest
            except ConfigurationError:
                policy_id, policy_digest = "invalid-policy", payload_sha256({"unresolvable_policy_for": context["repository_id"]})
            request = ReviewRequest(context["plan_id"], context["task_id"], attempt_id, context["base_sha"], context["result_commit_sha"], executor,
                                    {"evidence_status": "UNAVAILABLE_OR_UNSAFE"})
            ctx = {"policy_id": policy_id, "policy_digest": policy_digest, "rule_id": "unresolved", "mode": "DETERMINISTIC_ONLY"}
            self._review_escalation(context, request, reason, ctx, failure_class=FailureClass.INTERNAL_CONTROLLER_FAILURE.value, basis="NOT_APPLICABLE")
        except Exception:  # noqa: BLE001 - whatever else fails, the verified change still reaches a person
            if self.db.query("SELECT state FROM tasks WHERE task_id=?", (attempt["task_id"],))[0]["state"] != TaskState.HUMAN_APPROVAL_REQUIRED:
                self.transition(attempt["task_id"], TaskState.HUMAN_APPROVAL_REQUIRED, actor="controller", reason=reason)
        return True

    def _recover_controller_rejected_reviews(self) -> list[dict[str, str]]:
        """Repair a task an earlier controller version left stuck: its candidate passed verification, then the controller's own review step failed and the
        attempt was marked RESULT_REJECTED although the task never left a review state, so no retry or review could run.

        Detected from controller records only: a task in CODE_VALID, DOC_IMPACT_CHECK, or AUTOMATED_REVIEW whose current attempt is RESULT_REJECTED, has an audited
        RESULT_REJECTED event, has no automated review or review decision, and has no active lease.  When the records still prove the candidate (VERIFIED evidence for
        exactly the recorded commit, a VERIFIED branch at that commit, a commit the worktree still holds, run-owned review context), the rejection is superseded by an
        audited event, the attempt/worktree/worker records return to their verified values, and the waiting retry decision is superseded, so the existing pipeline
        resumes the automated review.  Otherwise the task goes to REWORK, as a rejected result's would have, with the retry decision left to apply.  Idempotent: the
        state it selects on is the state it changes."""
        rows = self.db.query(
            """SELECT t.task_id,t.state,t.repository_id,a.attempt_id,a.result_commit_sha,a.verification_json,a.result_packet_json
                 FROM tasks t JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt
                WHERE t.state IN ('CODE_VALID','DOC_IMPACT_CHECK','AUTOMATED_REVIEW') AND a.status='RESULT_REJECTED'
                  AND EXISTS (SELECT 1 FROM audit_events e WHERE e.attempt_id=a.attempt_id AND e.event_type='RESULT_REJECTED')
                  AND NOT EXISTS (SELECT 1 FROM automated_reviews r WHERE r.attempt_id=a.attempt_id)
                  AND NOT EXISTS (SELECT 1 FROM review_decisions d WHERE d.attempt_id=a.attempt_id)
                  AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.attempt_id=a.attempt_id AND l.state IN ('ACTIVE','SUSPENDED'))
                ORDER BY t.created_at,t.task_id""")
        outcomes: list[dict[str, str]] = []
        for row in rows:
            try:
                outcomes.append(self._recover_controller_rejected_review(row))
            except Exception as exc:  # noqa: BLE001 - one task's repair never blocks recovery of the others; it is tried again at the next start
                self.record_row_fault("recover.controller_rejected_review", row, exc)
        return outcomes

    def _candidate_still_held(self, row: Any) -> bool:
        """Controller records and Git agree that the verified candidate is still there: VERIFIED evidence, a VERIFIED branch at that commit, and the commit in its worktree."""
        if not self._verified_candidate_intact(row) or self._automated_review_context(row["attempt_id"]) is None:
            return False
        candidate = row["result_commit_sha"]
        located = self.db.query(
            "SELECT b.head_sha,b.state,w.worktree_path FROM branches b JOIN worktrees w ON w.attempt_id=b.attempt_id WHERE b.attempt_id=?", (row["attempt_id"],))
        if not located or located[0]["head_sha"] != candidate or located[0]["state"] != "VERIFIED":
            return False
        try:
            return self.git.resolve(Path(located[0]["worktree_path"]), candidate) == candidate
        except Exception:  # noqa: BLE001 - a candidate that cannot be shown to be there is not resumed
            return False

    def _recover_controller_rejected_review(self, row: Any) -> dict[str, str]:
        attempt_id, task_id = str(row["attempt_id"]), str(row["task_id"])
        held = self._candidate_still_held(row)
        try:
            packet_status = str((json.loads(row["result_packet_json"] or "{}") or {}).get("status") or "")
        except (TypeError, json.JSONDecodeError):
            packet_status = ""
        held = held and packet_status == "SUCCESS"
        with self.db.transaction() as connection:
            current = connection.execute(
                """SELECT t.state,a.status FROM tasks t JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt
                    WHERE t.task_id=? AND a.attempt_id=?""", (task_id, attempt_id)).fetchone()
            if (current is None or current["status"] != "RESULT_REJECTED" or current["state"] not in self._POST_VERIFICATION_REVIEW_STATES
                    or connection.execute("SELECT 1 FROM automated_reviews WHERE attempt_id=?", (attempt_id,)).fetchone() is not None):
                return {"task_id": task_id, "outcome": "ALREADY_HANDLED"}
            rejected = connection.execute(
                "SELECT audit_id FROM audit_events WHERE attempt_id=? AND event_type='RESULT_REJECTED' ORDER BY audit_id DESC LIMIT 1", (attempt_id,)).fetchone()
            rejected_audit_id = int(rejected["audit_id"]) if rejected is not None else None
            if held:
                connection.execute("UPDATE attempts SET status=? WHERE attempt_id=? AND status='RESULT_REJECTED'", (packet_status, attempt_id))
                connection.execute("UPDATE worktrees SET state='VERIFIED' WHERE attempt_id=? AND state='RESULT_REJECTED'", (attempt_id,))
                connection.execute(
                    "UPDATE workers SET state='VERIFIED',last_seen=? WHERE state='FAILED' AND worker_id IN (SELECT worker_id FROM leases WHERE attempt_id=?)",
                    (utc_now(), attempt_id))
                superseded = [str(item["decision_id"]) for item in connection.execute(
                    "SELECT decision_id FROM retry_decisions WHERE attempt_id=? AND status IN ('PENDING','WAITING_APPROVAL')", (attempt_id,))]
                connection.execute(
                    "UPDATE retry_decisions SET status='SUPERSEDED',applied_at=? WHERE attempt_id=? AND status IN ('PENDING','WAITING_APPROVAL')", (utc_now(), attempt_id))
                self.db.audit(
                    connection, actor="controller", event_type="AUTOMATED_REVIEW_RESUMED",
                    reason="the result was wrongly rejected after it passed verification; the verified candidate is intact, so its automated review resumes",
                    controller_version=__version__, policy_version=self.policy.version, repository_id=row["repository_id"], task_id=task_id,
                    attempt_id=attempt_id, commit_sha=row["result_commit_sha"],
                    details={"state": str(current["state"]), "superseded_rejection_audit_id": rejected_audit_id, "superseded_retry_decisions": superseded,
                             "attempt_status": packet_status})
                return {"task_id": task_id, "outcome": "REVIEW_RESUMED"}
            self.db.audit(
                connection, actor="controller", event_type="AUTOMATED_REVIEW_UNAVAILABLE",
                reason="the result was rejected after verification and the verified candidate can no longer be shown to be intact, so the task goes back for another attempt",
                controller_version=__version__, policy_version=self.policy.version, repository_id=row["repository_id"], task_id=task_id,
                attempt_id=attempt_id, details={"state": str(current["state"]), "rejection_audit_id": rejected_audit_id, "candidate_preserved": True})
            self._transition_in_transaction(
                connection, task_id, TaskState.REWORK, actor="controller",
                reason="The change was rejected after it passed its checks and ForgeCommand can no longer confirm the checked change is intact. It is kept; retry the task or cancel it.")
        return {"task_id": task_id, "outcome": "REWORK"}
