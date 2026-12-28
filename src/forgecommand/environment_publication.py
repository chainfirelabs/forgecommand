"""Environment publication planning, local approval, attestation, and verification (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import fcntl
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .database import utc_now
from .environment_contracts import ManualPublicationRecord, canonical_json_bytes, payload_sha256
from .errors import ConductorError, PolicyBlocked
from .gitops import GitCoordinator
from .publication import build_plan as build_publication_plan, digest as publication_digest, local_publication_target, remote_url_digest, render_commands, validate_plan as validate_publication_plan
from .profiles import OperatingPolicyRefusal
from .project_line import foundation_refusal
from .runtime.acp import sha256 as acp_sha256
from .states import TaskState, validate_transition


class EnvironmentPublicationMixin:
    def _publication_facts(self, execution_id: str, node_id: str) -> dict[str, Any]:
        """Derive the complete local-only changed-candidate publication proof."""
        self.contract_ledger_replay()
        rows = self.db.query(
            """SELECT n.*,e.environment_id,b.attempt_id,a.attempt_number,a.result_packet_json,a.result_commit_sha,
                      a.verification_json,t.state,t.required_checks_json,w.worktree_path candidate_worktree
                 FROM environment_execution_nodes n JOIN environment_executions e ON e.execution_id=n.execution_id
                 JOIN environment_attempt_bindings b ON b.execution_id=n.execution_id AND b.node_id=n.node_id AND b.task_id=n.task_id
                 JOIN attempts a ON a.attempt_id=b.attempt_id JOIN tasks t ON t.task_id=n.task_id
                 JOIN worktrees w ON w.attempt_id=a.attempt_id
                WHERE n.execution_id=? AND n.node_id=? AND n.node_kind='repository'""", (execution_id, node_id),
        )
        if len(rows) != 1:
            raise ConductorError("publication requires one exact executable environment attempt")
        row = rows[0]
        try:
            result, verification = json.loads(row["result_packet_json"]), json.loads(row["verification_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("publication candidate evidence is malformed") from exc
        if (row["state"] != TaskState.HUMAN_APPROVAL_REQUIRED or result.get("status") != "SUCCESS"
                or not isinstance(result.get("changed_files"), list) or not result["changed_files"]
                or not isinstance(verification, dict) or verification.get("status") != "VERIFIED"
                or verification.get("candidate_sha") != row["result_commit_sha"]):
            raise ConductorError("publication requires exact verified changed human-approved evidence")
        checks = verification.get("checks")
        if not isinstance(checks, list) or not checks or any(not isinstance(item, dict) or item.get("passed") is not True for item in checks):
            raise ConductorError("publication verification checks are incomplete")
        if not isinstance(verification.get("secret_scan"), dict) or not isinstance(verification.get("changed_files"), list):
            raise ConductorError("publication requires scope, diff, and secret evidence")
        events = self.db.query("SELECT event_type,attempt_id FROM environment_execution_events WHERE execution_id=? AND node_id=? AND task_id=?", (execution_id,node_id,row["task_id"]))
        types = [item["event_type"] for item in events]
        if (types.count("NODE_VERIFIED_CHANGED") != 1 or types.count("HUMAN_APPROVAL_REQUIRED") != 1
                or "REPAIR_EXHAUSTED" in types or "NODE_VERIFIED_NO_CHANGE" in types or "CANCELED" in types):
            raise ConductorError("publication environment terminal history is not eligible")
        reviews = self.db.query("SELECT * FROM environment_review_invocations WHERE execution_id=? AND node_id=? AND task_id=? AND attempt_id=? AND decision='PASSED'", (execution_id,node_id,row["task_id"],row["attempt_id"]))
        if len(reviews) != 1:
            raise ConductorError("publication requires one passed independent review")
        review = reviews[0]
        passed = [item for item in events if item["event_type"] == "REVIEW_PASSED" and item["attempt_id"] == row["attempt_id"]]
        if len(passed) != 1:
            raise ConductorError("publication requires one review-passed event")
        jobs = self.db.query("SELECT * FROM integration_jobs WHERE task_id=? AND attempt_id=?", (row["task_id"],row["attempt_id"]))
        if len(jobs) != 1 or jobs[0]["status"] != "SIMULATED" or jobs[0]["candidate_sha"] != row["result_commit_sha"] or not jobs[0]["integration_sha"]:
            raise ConductorError("publication requires one exact simulated integration")
        job = jobs[0]
        try: integration_evidence = json.loads(job["verification_json"])
        except (TypeError, json.JSONDecodeError) as exc: raise ConductorError("publication integration evidence is malformed") from exc
        if (not isinstance(integration_evidence, dict) or any(not isinstance(item, dict) or item.get("passed") is not True for item in integration_evidence.get("checks", []))
                or integration_evidence.get("public_findings") != [] or integration_evidence.get("real_branch_mutated") is not False or integration_evidence.get("remote_mutated") is not False):
            raise ConductorError("publication integration evidence is not locally safe")
        if self.db.query("SELECT 1 FROM integration_jobs WHERE repository_id=? AND status IN ('QUEUED','RUNNING','RECONCILING')", (row["repository_id"],)):
            raise ConductorError("publication refuses an active integration writer")
        if self.db.query("SELECT 1 FROM attempts WHERE task_id=? AND attempt_number>?", (row["task_id"],row["attempt_number"])):
            raise ConductorError("publication refuses a later attempt")
        repo = self.registry.get(row["repository_id"])
        default_ref = "refs/heads/" + repo.default_branch
        default_sha = self.git.resolve(repo.local_checkout, default_ref)
        if default_sha != job["expected_head_sha"]:
            raise ConductorError("publication local default ref changed after integration")
        # 11q-2b (A4): the integration above already refuses a step built on unpublished approvals; an integration job made before that rule is checked again here.
        with self.db.transaction(immediate=False) as connection:
            unpublished = foundation_refusal(connection, self.git, repo.local_checkout, row["task_id"], row["base_sha"], default_sha)
        if unpublished:
            raise ConductorError(f"publication refused: {unpublished} Nothing was published.")
        for path, sha in ((Path(row["candidate_worktree"]), row["result_commit_sha"]), (Path(job["worktree_path"]), job["integration_sha"])):
            snapshot = self.git.worktree_snapshot(path)
            if snapshot["head_sha"] != sha or snapshot["status_porcelain"]:
                raise ConductorError("publication worktree is stale or dirty")
        return {"execution_id": execution_id, "environment_id": row["environment_id"], "node_id": node_id,
                "member_id": row["member_id"], "task_id": row["task_id"], "attempt_id": row["attempt_id"],
                "repository_id": row["repository_id"], "base_sha": row["base_sha"], "candidate_sha": row["result_commit_sha"],
                "integration_job_id": job["integration_job_id"], "integration_sha": job["integration_sha"],
                "review_invocation_id": review["invocation_id"], "review_invocation_digest": review["payload_sha256"],
                "integration_evidence_digest": publication_digest(integration_evidence), "checkout": str(repo.local_checkout),
                "candidate_worktree": str(row["candidate_worktree"]), "integration_worktree": str(job["worktree_path"]),
                "local_default_ref": default_ref, "local_default_sha": default_sha,
                "expected_remote_url_digest": remote_url_digest(repo.remote_url),
                "required_checks": json.loads(row["required_checks_json"]), "integration_checks": integration_evidence["checks"]}

    def environment_publication_plan(self, execution_id: str, node_id: str, *, remote: str, ref: str,
                                     expected_ref_sha: str, actor: str, now: datetime | None = None) -> dict[str, Any]:
        facts = self._publication_facts(execution_id, node_id)
        repo = self.registry.get(facts["repository_id"])
        if remote != repo.authoritative_remote:
            raise ConductorError("publication remote does not match the registered authoritative remote")
        configured = self._publication_git_read(self._publication_get_url_argv(checkout=facts["checkout"],remote=remote) or [])
        if configured is None or configured[0] != 0 or remote_url_digest(configured[1].rstrip("\n")) != facts["expected_remote_url_digest"]:
            raise ConductorError("publication remote URL does not match registered authority")
        return build_publication_plan(facts, remote=remote, target_ref=ref, expected_ref_sha=expected_ref_sha,
                                      actor=actor, now=now or datetime.now(UTC))

    def _publication_repository_lock(self, repository_id: str) -> int:
        """Serialize approval with local integration inspection for one repository."""
        directory = self.settings.runtime_dir / "publication-approval-locks"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        path = directory / f"{acp_sha256(repository_id)}.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise ConductorError("publication approval is already inspecting this repository") from exc
        return fd

    def _publication_transaction_recheck(self, connection: Any, plan: dict[str, Any]) -> None:
        """Fail closed on every readiness projection in the approval snapshot."""
        row = connection.execute(
            """SELECT e.environment_id,n.member_id,n.repository_id,n.task_id,n.base_sha,b.attempt_id,b.base_sha binding_base,
                      t.state,a.attempt_number FROM environment_executions e
                 JOIN environment_execution_nodes n ON n.execution_id=e.execution_id
                 JOIN environment_attempt_bindings b ON b.execution_id=n.execution_id AND b.node_id=n.node_id AND b.task_id=n.task_id
                 JOIN tasks t ON t.task_id=n.task_id JOIN attempts a ON a.attempt_id=b.attempt_id
                WHERE e.execution_id=? AND n.node_id=?""",
            (plan["execution_id"], plan["node_id"]),
        ).fetchone()
        expected = (plan["environment_id"], plan["member_id"], plan["repository_id"], plan["task_id"], plan["base_sha"], plan["attempt_id"], plan["base_sha"])
        if row is None or tuple(row[key] for key in ("environment_id","member_id","repository_id","task_id","base_sha","attempt_id","binding_base")) != expected or row["state"] != TaskState.HUMAN_APPROVAL_REQUIRED:
            raise ConductorError("publication approval projection changed before commit")
        if connection.execute("SELECT 1 FROM attempts WHERE task_id=? AND attempt_number>?", (plan["task_id"], row["attempt_number"])).fetchone():
            raise ConductorError("publication approval refuses a later attempt")
        reviews = list(connection.execute("SELECT invocation_id,payload_sha256 FROM environment_review_invocations WHERE execution_id=? AND node_id=? AND task_id=? AND attempt_id=? AND decision='PASSED'", (plan["execution_id"],plan["node_id"],plan["task_id"],plan["attempt_id"])))
        events = list(connection.execute("SELECT event_type,attempt_id FROM environment_execution_events WHERE execution_id=? AND node_id=? AND task_id=?", (plan["execution_id"],plan["node_id"],plan["task_id"])))
        kinds = [item["event_type"] for item in events]
        if len(reviews) != 1 or reviews[0]["invocation_id"] != plan["review_invocation_id"] or reviews[0]["payload_sha256"] != plan["review_invocation_digest"] or kinds.count("REVIEW_PASSED") != 1 or kinds.count("NODE_VERIFIED_CHANGED") != 1 or kinds.count("HUMAN_APPROVAL_REQUIRED") != 1:
            raise ConductorError("publication approval review/event evidence changed before commit")
        jobs = list(connection.execute("SELECT integration_job_id,status,candidate_sha,integration_sha FROM integration_jobs WHERE task_id=? AND attempt_id=?", (plan["task_id"],plan["attempt_id"])))
        if len(jobs) != 1 or tuple(jobs[0]) != (plan["integration_job_id"], "SIMULATED", plan["candidate_sha"], plan["integration_sha"]):
            raise ConductorError("publication approval integration projection changed before commit")
        if connection.execute("SELECT 1 FROM integration_jobs WHERE repository_id=? AND status IN ('QUEUED','RUNNING','RECONCILING')", (plan["repository_id"],)).fetchone():
            raise ConductorError("publication approval refuses an active integration writer")
        binding = connection.execute("SELECT host_path FROM environment_host_bindings WHERE environment_id=? AND member_id=? ORDER BY sequence_id DESC LIMIT 1", (plan["environment_id"],plan["member_id"])).fetchone()
        if binding is not None and Path(str(binding["host_path"])).resolve() != Path(str(plan["checkout"])).resolve():
            raise ConductorError("publication approval host binding changed before commit")
        # The repository lock prevents a competing integration while this
        # immediate transaction is held. Reinspect the live local facts at the
        # last possible point; never turn a stale plan into a write.
        fresh = self._publication_facts(plan["execution_id"], plan["node_id"])
        for key in ("environment_id","member_id","repository_id","task_id","attempt_id","base_sha","candidate_sha","integration_job_id","integration_sha","review_invocation_id","review_invocation_digest","integration_evidence_digest","checkout","candidate_worktree","integration_worktree","local_default_ref","local_default_sha","expected_remote_url_digest","required_checks","integration_checks"):
            if fresh.get(key) != plan.get(key):
                raise ConductorError("publication approval local facts changed before commit")

    def approve_environment_publication_local(self, plan: dict[str, Any], *, confirm: str, actor: str, reason: str) -> dict[str, Any]:
        checked = validate_publication_plan(plan)
        lock_fd = self._publication_repository_lock(str(checked["repository_id"]))
        try:
            return self._approve_environment_publication_local_locked(checked, confirm=confirm, actor=actor, reason=reason)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    def _approve_environment_publication_local_locked(self, plan: dict[str, Any], *, confirm: str, actor: str, reason: str) -> dict[str, Any]:
        if confirm != plan["plan_digest"] or actor != plan["actor"] or not isinstance(reason, str) or not reason.strip():
            raise ConductorError("publication approval confirmation or actor is invalid")
        intent_id, publication_id = "publication-intent-" + plan["plan_digest"][:32], "publication-root-" + plan["plan_digest"][:32]
        # An existing readiness composite is valid only after the same
        # read-only ledger replay that validates root, state, and both audits.
        self.contract_ledger_replay()
        existing = self.db.query("SELECT payload_sha256,publication_id,plan_digest,reason,approved_by FROM environment_publication_intents WHERE intent_id=?", (intent_id,))
        if existing:
            # Exact restart retry is intentionally accepted even after the
            # task has become locally terminal or the command later expires.
            if existing[0]["publication_id"] != publication_id or existing[0]["plan_digest"] != plan["plan_digest"] or existing[0]["reason"] != reason.strip() or existing[0]["approved_by"] != actor:
                raise ConductorError("publication intent identity collision")
            return {"intent_id": intent_id, "publication_id": publication_id, "plan_digest": plan["plan_digest"], "task_state": TaskState.READY_FOR_MANUAL_PUBLICATION, "receipt_state": "PENDING", "local_completion": "COMPLETE_LOCALLY", "published": False, "idempotent_replay": True}
        try: planned = datetime.fromisoformat(plan["planned_at"].replace("Z", "+00:00")); expires = datetime.fromisoformat(plan["expires_at"].replace("Z", "+00:00"))
        except (TypeError, ValueError) as exc: raise ConductorError("publication plan timestamps are malformed") from exc
        if planned.tzinfo is None or expires.tzinfo is None or datetime.now(UTC) > expires:
            raise ConductorError("publication plan is expired")
        # Re-derive using the frozen plan timestamp: this catches every local
        # fact change without silently extending the 60-minute command bound.
        fresh = self.environment_publication_plan(plan["execution_id"], plan["node_id"], remote=plan["remote"], ref=plan["target_ref"], expected_ref_sha=plan["expected_ref_sha"], actor=actor, now=planned)
        if fresh != plan:
            raise ConductorError("publication plan is locally invalidated")
        # FR-05: scans required by the policy run over the exact candidate and integration commits before any approval is recorded.
        try:
            scan_policy, _scan_policy_digest = self._attempt_effective_policy_standalone(plan["attempt_id"])
        except OperatingPolicyRefusal as exc:
            raise ConductorError(f"publication approval refused: {exc}") from exc
        self._publication_scan_gate(scan_policy, plan)
        approved_at = utc_now()
        pending_payload = {"publication_id": publication_id, "environment_id": plan["environment_id"], "repository_id": plan["repository_id"],
                           "base_sha": plan["base_sha"], "candidate_sha": plan["candidate_sha"], "integration_sha": plan["integration_sha"],
                           "expected_remote": plan["remote"], "expected_ref": plan["target_ref"], "observed_ref": None,
                           "command_digest": plan["command_digest"], "checklist_digest": plan["checklist_digest"], "change_digest": plan["change_digest"], "evidence_digest": plan["evidence_digest"],
                           "observed_at": approved_at, "expires_at": plan["expires_at"], "actor": actor,
                           "receipt_state": "PENDING", "attestation": None, "verification_evidence_digest": None,
                           "divergence_reason": None, "supersedes_record_id": None}
        root = ManualPublicationRecord.from_object({"schema_version": "1.0", "object_id": publication_id,
                                                     "payload": pending_payload, "payload_sha256": payload_sha256(pending_payload)})
        intent_payload = {"intent_id": intent_id, "publication_id": publication_id, "execution_id": plan["execution_id"], "node_id": plan["node_id"], "task_id": plan["task_id"], "attempt_id": plan["attempt_id"], "environment_id": plan["environment_id"], "repository_id": plan["repository_id"], "base_sha": plan["base_sha"], "candidate_sha": plan["candidate_sha"], "integration_job_id": plan["integration_job_id"], "integration_sha": plan["integration_sha"], "integration_status": "SIMULATED", "review_invocation_id": plan["review_invocation_id"], "review_invocation_digest": plan["review_invocation_digest"], "integration_evidence_digest": plan["integration_evidence_digest"], "plan_id": plan["plan_id"], "plan_digest": plan["plan_digest"], "command_digest": plan["command_digest"], "checklist_digest": plan["checklist_digest"], "change_digest": plan["change_digest"], "evidence_digest": plan["evidence_digest"], "expected_remote": plan["remote"], "expected_remote_url_digest": plan["expected_remote_url_digest"], "expected_ref": plan["target_ref"], "expected_ref_sha": None if plan["expected_ref_sha"] == "ABSENT" else plan["expected_ref_sha"], "root_receipt_state": "PENDING", "local_default_ref": plan["local_default_ref"], "local_default_sha": plan["local_default_sha"], "expires_at": plan["expires_at"], "planned_at": plan["planned_at"], "approved_at": approved_at, "approved_by": actor, "reason": reason.strip()}
        intent_digest = publication_digest(intent_payload)
        with self.db.transaction() as connection:
            existing = connection.execute("SELECT payload_sha256,reason,approved_by FROM environment_publication_intents WHERE intent_id=?", (intent_id,)).fetchone()
            if existing is not None:
                if existing["payload_sha256"] != intent_digest or existing["reason"] != reason.strip() or existing["approved_by"] != actor:
                    raise ConductorError("publication intent identity collision")
                return {"intent_id": intent_id, "publication_id": publication_id, "plan_digest": plan["plan_digest"], "task_state": TaskState.READY_FOR_MANUAL_PUBLICATION, "receipt_state": "PENDING", "local_completion": "COMPLETE_LOCALLY", "published": False, "idempotent_replay": True}
            state = connection.execute("SELECT state FROM tasks WHERE task_id=?", (plan["task_id"],)).fetchone()
            if state is None or state["state"] != TaskState.HUMAN_APPROVAL_REQUIRED:
                raise ConductorError("publication task is no longer awaiting human approval")
            self._publication_transaction_recheck(connection, plan)
            # The publication gate: the policy this attempt was prepared under must still be trustworthy and
            # must permit publication.  Local approval writes no remote state, but it is the operator's
            # last stop before one.
            try:
                publication_policy, publication_policy_digest = self._attempt_effective_policy(connection, plan["attempt_id"])
            except OperatingPolicyRefusal as exc:
                raise ConductorError(f"publication approval refused: {exc}") from exc
            risk_row = connection.execute("SELECT risk_class FROM tasks WHERE task_id=?", (plan["task_id"],)).fetchone()
            gate = publication_policy.publication_gate_refusal(
                risk=str(risk_row["risk_class"]) if risk_row is not None else "CRITICAL",
                visibility=self.registry.get(str(plan["repository_id"])).visibility)
            if gate:
                raise ConductorError(f"publication approval refused: {gate}")
            connection.execute("INSERT INTO manual_publication_records(publication_id,payload_sha256,schema_version,payload_json,environment_id,repository_id,receipt_state,observed_at,expires_at,predecessor_publication_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (publication_id,root.digest,"1.0",canonical_json_bytes(pending_payload).decode(),plan["environment_id"],plan["repository_id"],"PENDING",pending_payload["observed_at"],plan["expires_at"],None,utc_now(),actor,reason.strip()))
            self.contract_ledger._audit_append(connection, kind="manual_publication_records", object_id=publication_id, digest=root.digest, source="NATIVE", actor=actor, reason=reason.strip())
            cols = list(intent_payload); connection.execute("INSERT INTO environment_publication_intents(" + ",".join(["payload_sha256","schema_version","payload_json",*cols,"effective_policy_digest"]) + ") VALUES(" + ",".join("?" for _ in range(len(cols)+4)) + ")", (intent_digest,"1.0",canonical_json_bytes(intent_payload).decode(),*(intent_payload[key] for key in cols),publication_policy_digest))
            validate_transition(TaskState.HUMAN_APPROVAL_REQUIRED, TaskState.READY_FOR_MANUAL_PUBLICATION)
            connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.READY_FOR_MANUAL_PUBLICATION,utc_now(),plan["task_id"]))
            self.db.audit(connection, actor=actor, event_type="ENVIRONMENT_LOCAL_PUBLICATION_APPROVED", reason=reason.strip(), controller_version=__version__, policy_version=self.policy.version, repository_id=plan["repository_id"], task_id=plan["task_id"], attempt_id=plan["attempt_id"], details={"intent_id":intent_id,"publication_id":publication_id,"plan_digest":plan["plan_digest"],"command_digest":plan["command_digest"],"checklist_digest":plan["checklist_digest"],"change_digest":plan["change_digest"],"evidence_digest":plan["evidence_digest"]}, correlation=self._correlation(connection, plan["attempt_id"], publication_intent_id=intent_id, integration_job_id=plan["integration_job_id"], outcome_class="PENDING"))
            self._append_presentation_event(
                connection, category="LOCAL_COMPLETION", condition="READY_FOR_MANUAL_PUBLICATION",
                source_kind="PUBLICATION_STATE", source_id=intent_id + ":" + intent_digest,
                repository_id=plan["repository_id"], task_id=plan["task_id"], attempt_id=plan["attempt_id"],
            )
        return {"intent_id": intent_id, "publication_id": publication_id, "plan_digest": plan["plan_digest"], "task_state": TaskState.READY_FOR_MANUAL_PUBLICATION, "receipt_state": "PENDING", "local_completion": "COMPLETE_LOCALLY", "published": False, "idempotent_replay": False}

    def _publication_scan_gate(self, effective: Any, plan: dict[str, Any]) -> None:
        """Re-run the policy's secret and sensitive-content scans over the commits that would be published (FR-05); findings refuse."""
        if not (effective.flags["require_secret_scan"] or effective.flags["require_sensitive_content_scan"]):
            return
        rows = self.db.query(
            """SELECT w.worktree_path candidate_worktree,j.worktree_path integration_worktree
                 FROM worktrees w JOIN integration_jobs j ON j.integration_job_id=? WHERE w.attempt_id=?""",
            (plan["integration_job_id"], plan["attempt_id"]))
        if len(rows) != 1:
            raise ConductorError("publication approval refused: the controller worktrees needed for the required scan are unavailable")
        try:
            changed = list(self.git.changed_files(Path(rows[0]["integration_worktree"]), plan["base_sha"], plan["integration_sha"]))
            self._candidate_scan_evidence(effective, Path(rows[0]["integration_worktree"]), base_sha=plan["base_sha"],
                                          candidate_sha=plan["integration_sha"], changed_files=changed, stage="publication")
        except PolicyBlocked as exc:
            raise ConductorError(f"publication approval refused: {exc}") from exc
        except ConductorError as exc:
            raise ConductorError(f"publication approval refused: the required scan could not run ({exc})") from exc

    def environment_publication_status(self, intent_id: str) -> dict[str, Any]:
        self.contract_ledger_replay()
        rows = self.db.query("SELECT * FROM environment_publication_intents WHERE intent_id=?", (intent_id,))
        if len(rows) != 1: raise ConductorError("publication intent is unknown")
        row = rows[0]; expired = datetime.now(UTC) > datetime.fromisoformat(row["expires_at"].replace("Z","+00:00"))
        invalidated = False; invalidation_reasons: list[str] = []
        try:
            repo = self.registry.get(row["repository_id"])
            invalidated = (self.git.resolve(repo.local_checkout, row["local_default_ref"]) != row["local_default_sha"])
            if invalidated: invalidation_reasons.append("local default ref changed")
            configured = self._publication_git_read(self._publication_get_url_argv(checkout=str(repo.local_checkout),remote=row["expected_remote"]) or [])
            remote_invalid = configured is None or configured[0] != 0 or remote_url_digest(configured[1].rstrip("\n")) != row["expected_remote_url_digest"]
            invalidated = invalidated or remote_invalid
            if remote_invalid: invalidation_reasons.append("registered remote URL changed")
            local = self.db.query("""SELECT a.result_commit_sha,w.worktree_path candidate_worktree,j.worktree_path integration_worktree,j.integration_sha,j.candidate_sha,j.status
                                     FROM attempts a JOIN worktrees w ON w.attempt_id=a.attempt_id JOIN integration_jobs j ON j.integration_job_id=? WHERE a.attempt_id=?""", (row["integration_job_id"], row["attempt_id"]))
            if len(local) != 1 or local[0]["result_commit_sha"] != row["candidate_sha"] or local[0]["candidate_sha"] != row["candidate_sha"] or local[0]["integration_sha"] != row["integration_sha"] or local[0]["status"] != "SIMULATED":
                invalidated = True; invalidation_reasons.append("candidate or integration identity changed")
            else:
                for path, sha in ((Path(local[0]["candidate_worktree"]), row["candidate_sha"]), (Path(local[0]["integration_worktree"]), row["integration_sha"])):
                    snapshot = self.git.worktree_snapshot(path)
                    stale = snapshot["head_sha"] != sha or bool(snapshot["status_porcelain"])
                    invalidated = invalidated or stale
                    if stale: invalidation_reasons.append("controller worktree changed or dirty")
        except Exception:
            invalidated = True; invalidation_reasons.append("local publication facts unavailable")
        receipt = self.contract_publication_receipt(row["publication_id"])
        chain = [row["publication_id"]]; current = row["publication_id"]
        while True:
            child = self.db.query("SELECT publication_id FROM manual_publication_records WHERE predecessor_publication_id=?", (current,))
            if not child: break
            if len(child) != 1: raise ConductorError("publication chain is forked")
            current = child[0]["publication_id"]; chain.append(current)
        messages = {"PENDING":"Complete locally; not published.", "RECORDED":"Publication attestation recorded; not independently verified.", "VERIFIED":"Expected external ref independently observed at the integration SHA.", "DIVERGED":"External ref differs from the approved integration SHA.", "UNKNOWN":"External publication state could not be independently verified."}
        return {"intent_id":intent_id,"publication_id":row["publication_id"],"chain_ids":chain,"receipt_state":receipt,"command_state":"INVALIDATED" if invalidated else ("EXPIRED" if expired else "ACTIVE"),"invalidation_reasons":invalidation_reasons,"published":False,"message":messages[receipt],"base_sha":row["base_sha"],"candidate_sha":row["candidate_sha"],"integration_sha":row["integration_sha"],"expected_remote":row["expected_remote"],"expected_ref":row["expected_ref"]}

    def environment_publication_commands(self, intent_id: str) -> dict[str, Any]:
        status = self.environment_publication_status(intent_id)
        if status["command_state"] != "ACTIVE":
            raise ConductorError("publication commands are expired or locally invalidated")
        row = self.db.query("""SELECT i.payload_json,w.worktree_path candidate_worktree,j.worktree_path integration_worktree
                               FROM environment_publication_intents i JOIN worktrees w ON w.attempt_id=i.attempt_id
                               JOIN integration_jobs j ON j.integration_job_id=i.integration_job_id WHERE i.intent_id=?""", (intent_id,))
        if len(row) != 1: raise ConductorError("publication intent is unknown")
        payload = json.loads(row[0]["payload_json"])
        repo = self.registry.get(payload["repository_id"])
        from .publication import command_bundle
        bundle = command_bundle(checkout=str(repo.local_checkout), candidate_worktree=str(row[0]["candidate_worktree"]), integration_worktree=str(row[0]["integration_worktree"]), remote=payload["expected_remote"], integration_sha=payload["integration_sha"], candidate_sha=payload["candidate_sha"], base_sha=payload["base_sha"], remote_url_digest=payload["expected_remote_url_digest"], target_ref=payload["expected_ref"], expected_ref_sha=payload["expected_ref_sha"] or "ABSENT", default_ref=payload["local_default_ref"], default_sha=payload["local_default_sha"], expires_at=payload["expires_at"])
        if publication_digest(bundle) != payload["command_digest"]:
            raise ConductorError("publication command bundle projection is inconsistent")
        return {"intent_id":intent_id,"command_bundle":bundle,"posix":render_commands(bundle),"published":False}

    def _publication_probe_argv(self, *, checkout: str, remote: str, ref: str) -> list[str] | None:
        git = shutil.which("git")
        if not git or not Path(git).is_absolute(): return None
        hardened = [word for item in GitCoordinator.hardened_config for word in ("-c", item)]
        return [str(Path(git).resolve()), "-c", "credential.helper=", *hardened, "-C", checkout, "ls-remote", "--refs", "--", remote, ref]

    def _publication_get_url_argv(self, *, checkout: str, remote: str) -> list[str] | None:
        git = shutil.which("git")
        if not git or not Path(git).is_absolute(): return None
        return [str(Path(git).resolve()), "-c", "credential.helper=", "-C", checkout, "remote", "get-url", remote]

    def _registered_local_bare_publication_authority(self, repo: Any, *, remote: str,
                                                     configured_url: str) -> str | None:
        """Return the pinned local bare target for this exact registered authority.

        Local transport is intentionally never a general publication transport.
        This narrowly recognizes only an absolute, registered bare repository
        whose configured remote string still exactly matches the registry.
        The caller has already checked the immutable intent URL digest.
        """
        if remote != repo.authoritative_remote or configured_url != repo.remote_url:
            return None
        target = local_publication_target(repo.remote_url)
        if target is None:
            return None
        git = shutil.which("git")
        if not git or not Path(git).is_absolute():
            return None
        # A normal checkout's absolute .git directory has the same tempting
        # filesystem shape as a bare repository.  Make the fixed Git fact the
        # authority check, rather than inferring it from files.
        result = self._publication_git_read(
            [str(Path(git).resolve()), "-c", "credential.helper=", "-C", target,
             "rev-parse", "--is-bare-repository"],
        )
        if result is None or result[0] != 0 or result[1] != "true\n":
            return None
        return target

    def _publication_git_read(self, argv: list[str] | None, *, allow_local_file: bool = False) -> tuple[int, str] | None:
        """Bounded, credential-free, process-group-contained Git read."""
        if not argv: return None
        try:
            protocols = "https:http:ssh:git:file" if allow_local_file else "https:http:ssh:git"
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, env={"PATH":str(Path(argv[0]).parent),"LANG":"C","LC_ALL":"C","GIT_TERMINAL_PROMPT":"0","GIT_ASKPASS":"/bin/false","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_OPTIONAL_LOCKS":"0","GIT_ALLOW_PROTOCOL":protocols})
            selector=selectors.DefaultSelector(); selector.register(process.stdout,selectors.EVENT_READ); selector.register(process.stderr,selectors.EVENT_READ)
            data={process.stdout:b"",process.stderr:b""}; deadline=time.monotonic()+5
            while selector.get_map() and time.monotonic() < deadline:
                for key,_ in selector.select(max(0,deadline-time.monotonic())):
                    chunk=os.read(key.fileobj.fileno(),4096)
                    if not chunk: selector.unregister(key.fileobj); continue
                    data[key.fileobj] += chunk
                    if len(data[key.fileobj]) > 16384: raise ValueError("output bound")
            if selector.get_map(): raise TimeoutError("timeout")
            code=process.wait(timeout=1)
            selector.close(); process.stdout.close(); process.stderr.close()
            return code,data[process.stdout].decode("utf-8","strict")
        except (OSError,UnicodeDecodeError,ValueError,TimeoutError,subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid,signal.SIGKILL); process.wait()
                process.stdout.close(); process.stderr.close()
            except (UnboundLocalError,ProcessLookupError): pass
            return None

    def _publication_exact_ref_observer(self, *, checkout: str, remote: str, ref: str,
                                        allow_local_file: bool = False) -> dict[str, Any]:
        """One hardened, read-only exact-ref probe; never a publication executor."""
        argv = self._publication_probe_argv(checkout=checkout,remote=remote,ref=ref)
        if argv is None:
            return {"outcome":"UNKNOWN", "failure_class":"GIT_UNAVAILABLE"}
        try:
            # A setting in the checkout that names a program (core.sshCommand, a credential helper, an include) is refused before the network call, as every controller Git step does.
            GitCoordinator().refuse_repository_filters(Path(checkout))
        except ConductorError:
            return {"outcome":"UNKNOWN", "failure_class":"LOCAL_INVALID"}
        result = self._publication_git_read(argv, allow_local_file=allow_local_file)
        if result is None: return {"outcome":"UNKNOWN", "failure_class":"TIMEOUT"}
        code, stdout = result
        if code != 0:
            return {"outcome":"UNKNOWN", "failure_class":"UNAVAILABLE"}
        lines = [line for line in stdout.splitlines() if line]
        if len(lines) == 0:
            return {"outcome":"UNKNOWN", "failure_class":"ABSENT"}
        if len(lines) != 1 or "\t" not in lines[0]:
            return {"outcome":"UNKNOWN", "failure_class":"MALFORMED"}
        sha, seen_ref = lines[0].split("\t", 1)
        if seen_ref != ref or not re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?", sha):
            return {"outcome":"UNKNOWN", "failure_class":"MALFORMED"}
        return {"outcome":"OBSERVED", "sha":sha.lower()}

    def _publication_successor(self, *, intent_id: str, request_key: str, actor: str, reason: str, kind: str, observation: dict[str, Any], attestation: str | None = None, expected_head_id: str | None = None, probe_argv: list[str] | None = None) -> dict[str, Any]:
        if not isinstance(request_key, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_key) or not isinstance(actor,str) or not actor or not isinstance(reason, str) or not reason.strip():
            raise ConductorError("publication request key or reason is invalid")
        self.contract_ledger_replay()
        intent_rows = self.db.query("SELECT * FROM environment_publication_intents WHERE intent_id=?", (intent_id,))
        if len(intent_rows) != 1: raise ConductorError("publication intent is unknown")
        intent = intent_rows[0]
        request_digest = publication_digest({"intent_id":intent_id,"request_key":request_key,"actor":actor,"reason":reason.strip(),"kind":kind,"attestation":attestation})
        existing = self.db.query("SELECT payload_json,payload_sha256 FROM environment_publication_observations WHERE intent_id=? AND request_key=?", (intent_id,request_key))
        if existing:
            payload = json.loads(existing[0]["payload_json"])
            if payload.get("request_digest") != request_digest: raise ConductorError("publication idempotency key collision")
            return {"intent_id":intent_id,"publication_id":payload["publication_id"],"receipt_state":payload["receipt_state"],"idempotent_replay":True}
        head_id = intent["publication_id"]
        while True:
            child = self.db.query("SELECT publication_id,receipt_state FROM manual_publication_records WHERE predecessor_publication_id=?", (head_id,))
            if not child: break
            if len(child) != 1: raise ConductorError("publication chain is forked")
            head_id = child[0]["publication_id"]
        head = self.contract_publication_receipt(intent["publication_id"])
        if expected_head_id is not None and expected_head_id != head_id:
            raise ConductorError("publication chain head changed")
        if head in {"VERIFIED","DIVERGED"}:
            return {"intent_id":intent_id,"publication_id":head_id,"receipt_state":head,"idempotent_replay":True}
        outcome = observation["outcome"]
        if kind == "ATTESTATION" and head != "PENDING":
            raise ConductorError("publication attestation requires the pending receipt head")
        receipt = "RECORDED" if kind == "ATTESTATION" else {"MATCH":"VERIFIED","DIVERGED":"DIVERGED","UNKNOWN":"UNKNOWN"}[outcome]
        now = utc_now(); started_at = observation.get("started_at", now); completed_at = observation.get("completed_at", now); publication_id = "publication-observation-" + publication_digest({"intent":intent_id,"key":request_key,"digest":request_digest})[:32]
        evidence = publication_digest({"kind":kind,"outcome":outcome,"request_digest":request_digest,"observed_sha":observation.get("sha"),"attestation":attestation})
        root_payload = {"publication_id":publication_id,"environment_id":intent["environment_id"],"repository_id":intent["repository_id"],"base_sha":intent["base_sha"],"candidate_sha":intent["candidate_sha"],"integration_sha":intent["integration_sha"],"expected_remote":intent["expected_remote"],"expected_ref":intent["expected_ref"],"observed_ref":None if receipt in {"RECORDED","UNKNOWN"} else observation.get("sha"),"command_digest":intent["command_digest"],"checklist_digest":intent["checklist_digest"],"change_digest":intent["change_digest"],"evidence_digest":intent["evidence_digest"],"observed_at":completed_at,"expires_at":intent["expires_at"],"actor":actor,"receipt_state":receipt,"attestation":attestation,"verification_evidence_digest":evidence if receipt in {"VERIFIED","DIVERGED"} else None,"divergence_reason":"remote ref differs" if receipt == "DIVERGED" else None,"supersedes_record_id":head_id}
        record = ManualPublicationRecord.from_object({"schema_version":"1.0","object_id":publication_id,"payload":root_payload,"payload_sha256":payload_sha256(root_payload)})
        if kind == "REMOTE_LOOKUP" and probe_argv is None:
            probe_argv = self._publication_probe_argv(
                checkout=str(self.registry.get(intent["repository_id"]).local_checkout),
                remote=intent["expected_remote"], ref=intent["expected_ref"],
            )
        payload = {"observation_id":"publication-observation-row-"+publication_id.rsplit("-",1)[-1],"intent_id":intent_id,"environment_id":intent["environment_id"],"repository_id":intent["repository_id"],"request_key":request_key,"request_digest":request_digest,"publication_id":publication_id,"receipt_state":receipt,"predecessor_publication_id":head_id,"observation_kind":kind,"expected_remote":intent["expected_remote"],"expected_remote_url_digest":intent["expected_remote_url_digest"],"expected_ref":intent["expected_ref"],"expected_integration_sha":intent["integration_sha"],"observed_sha":observation.get("sha") if receipt in {"VERIFIED","DIVERGED"} else None,"outcome":"RECORDED" if kind == "ATTESTATION" else outcome,"attestation_digest":publication_digest(attestation) if kind == "ATTESTATION" else None,"probe_argv_digest":publication_digest(probe_argv) if probe_argv is not None else None,"evidence_digest":evidence,"started_at":started_at,"completed_at":completed_at,"actor":actor,"reason":reason.strip(),"failure_class":observation.get("failure_class")}
        with self.db.transaction() as connection:
            concurrent = connection.execute("SELECT payload_json FROM environment_publication_observations WHERE intent_id=? AND request_key=?", (intent_id,request_key)).fetchone()
            if concurrent is not None:
                prior=json.loads(str(concurrent["payload_json"]))
                if prior.get("request_digest") != request_digest: raise ConductorError("publication idempotency key collision")
                return {"intent_id":intent_id,"publication_id":prior["publication_id"],"receipt_state":prior["receipt_state"],"idempotent_replay":True}
            if expected_head_id is not None and expected_head_id != head_id: raise ConductorError("publication chain head changed")
            current = connection.execute("SELECT publication_id FROM manual_publication_records WHERE publication_id=?", (head_id,)).fetchone()
            if current is None or connection.execute("SELECT 1 FROM manual_publication_records WHERE predecessor_publication_id=?", (head_id,)).fetchone(): raise ConductorError("publication chain head changed")
            connection.execute("INSERT INTO manual_publication_records(publication_id,payload_sha256,schema_version,payload_json,environment_id,repository_id,receipt_state,observed_at,expires_at,predecessor_publication_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (publication_id,record.digest,"1.0",canonical_json_bytes(root_payload).decode(),intent["environment_id"],intent["repository_id"],receipt,completed_at,intent["expires_at"],head_id,now,actor,reason.strip()))
            self.contract_ledger._audit_append(connection,kind="manual_publication_records",object_id=publication_id,digest=record.digest,source="NATIVE",actor=actor,reason=reason.strip())
            cols=list(payload); connection.execute("INSERT INTO environment_publication_observations(payload_sha256,schema_version,payload_json,"+",".join(cols)+") VALUES("+",".join("?" for _ in range(len(cols)+3))+")", (publication_digest(payload),"1.0",canonical_json_bytes(payload).decode(),*(payload[k] for k in cols)))
            self.db.audit(connection,actor=actor,event_type="ENVIRONMENT_PUBLICATION_ATTESTED" if kind == "ATTESTATION" else "ENVIRONMENT_PUBLICATION_OBSERVED",reason=reason.strip(),controller_version=__version__,policy_version=self.policy.version,repository_id=intent["repository_id"],task_id=intent["task_id"],attempt_id=intent["attempt_id"],details={"intent_id":intent_id,"publication_id":publication_id,"request_digest":request_digest,"evidence_digest":evidence})
        return {"intent_id":intent_id,"publication_id":publication_id,"receipt_state":receipt,"idempotent_replay":False}

    def attest_environment_publication(self, intent_id: str, *, idempotency_key: str, attestation: str, actor: str, reason: str) -> dict[str, Any]:
        if not isinstance(attestation,str) or not attestation.strip() or len(attestation.encode()) > 8192: raise ConductorError("publication attestation is invalid")
        return self._publication_successor(intent_id=intent_id,request_key=idempotency_key,actor=actor,reason=reason,kind="ATTESTATION",observation={"outcome":"RECORDED"},attestation=attestation.strip())

    def verify_environment_publication(self, intent_id: str, *, idempotency_key: str, actor: str, reason: str) -> dict[str, Any]:
        if not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", idempotency_key) or not isinstance(actor, str) or not actor or not isinstance(reason, str) or not reason.strip():
            raise ConductorError("publication request key, actor, or reason is invalid")
        self.contract_ledger_replay()
        intent = self.db.query("SELECT * FROM environment_publication_intents WHERE intent_id=?", (intent_id,))
        if len(intent) != 1: raise ConductorError("publication intent is unknown")
        request_digest = publication_digest({"intent_id":intent_id,"request_key":idempotency_key,"actor":actor,"reason":reason.strip(),"kind":"REMOTE_LOOKUP","attestation":None})
        existing = self.db.query("SELECT payload_json FROM environment_publication_observations WHERE intent_id=? AND request_key=?", (intent_id,idempotency_key))
        if existing:
            prior=json.loads(existing[0]["payload_json"])
            if prior.get("request_digest") != request_digest: raise ConductorError("publication idempotency key collision")
            return {"intent_id":intent_id,"publication_id":prior["publication_id"],"receipt_state":prior["receipt_state"],"idempotent_replay":True}
        item=intent[0]; repo=self.registry.get(item["repository_id"])
        head_id = item["publication_id"]
        while True:
            child = self.db.query("SELECT publication_id,receipt_state FROM manual_publication_records WHERE predecessor_publication_id=?", (head_id,))
            if not child: break
            if len(child) != 1: raise ConductorError("publication chain is forked")
            head_id = child[0]["publication_id"]
        terminal = self.db.query("SELECT receipt_state FROM manual_publication_records WHERE publication_id=?", (head_id,))
        if terminal and terminal[0]["receipt_state"] in {"VERIFIED","DIVERGED"}:
            return {"intent_id":intent_id,"publication_id":head_id,"receipt_state":terminal[0]["receipt_state"],"idempotent_replay":True}
        started_at = utc_now()
        configured=self._publication_git_read(self._publication_get_url_argv(checkout=str(repo.local_checkout),remote=item["expected_remote"]) or [])
        probe_argv = None
        if configured is None or configured[0] != 0 or remote_url_digest(configured[1].rstrip("\n")) != item["expected_remote_url_digest"]: outcome={"outcome":"UNKNOWN","failure_class":"LOCAL_INVALID"}
        else:
            configured_url = configured[1].rstrip("\n")
            local_target = local_publication_target(repo.remote_url)
            pinned_target = self._registered_local_bare_publication_authority(
                repo, remote=item["expected_remote"], configured_url=configured_url,
            )
            probe_remote = pinned_target or local_target or item["expected_remote"]
            probe_argv = self._publication_probe_argv(
                checkout=str(repo.local_checkout), remote=probe_remote, ref=item["expected_ref"],
            )
            if local_target is not None and pinned_target is None:
                outcome = {"outcome":"UNKNOWN", "failure_class":"LOCAL_INVALID"}
            else:
                observed=self._publication_exact_ref_observer(
                    checkout=str(repo.local_checkout), remote=probe_remote, ref=item["expected_ref"],
                    allow_local_file=pinned_target is not None,
                )
                outcome={"outcome":"MATCH","sha":observed["sha"]} if observed.get("outcome")=="OBSERVED" and observed.get("sha")==item["integration_sha"] else ({"outcome":"DIVERGED","sha":observed["sha"]} if observed.get("outcome")=="OBSERVED" else {"outcome":"UNKNOWN","failure_class":observed.get("failure_class","UNKNOWN")})
        if outcome.get("outcome") == "UNKNOWN" and outcome.get("failure_class") not in {"GIT_UNAVAILABLE","TIMEOUT","UNAVAILABLE","ABSENT","MALFORMED","LOCAL_INVALID","UNKNOWN"}:
            outcome = {"outcome":"UNKNOWN","failure_class":"UNKNOWN"}
        outcome["started_at"] = started_at; outcome["completed_at"] = utc_now()
        return self._publication_successor(intent_id=intent_id,request_key=idempotency_key,actor=actor,reason=reason,kind="REMOTE_LOOKUP",observation=outcome,expected_head_id=head_id,probe_argv=probe_argv)
