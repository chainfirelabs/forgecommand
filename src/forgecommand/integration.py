from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .controller_seams import run_checks
from .controller_support import failure_class_for_exception
from .database import utc_now
from .check_runs import TIMEOUT_WORDS as CHECK_TIMEOUT_WORDS
from .verification import SANDBOX_UNAVAILABLE_HEADLINE, SANDBOX_UNAVAILABLE_NEXT, sandbox_unavailable_detail
from .errors import CheckTimedOut, ConductorError, DeterministicCheckFailure, IntegrationHeadMoved, MergeConflict, PolicyBlocked, StaleBaseFailure, ValidationFailure
from .failures import FailureClass
from .gitops import require_full_commit_sha
from .profiles import OperatingPolicyRefusal
from .project_line import foundation_refusal
from .security import scan_publication
from .states import TaskState, validate_transition

# P7-04: consecutive controller faults on one attempt before integration stops retrying and tells an operator.
CONTROLLER_FAULT_ALERT_THRESHOLD = 3


def controller_fault_streak(execute: Any, attempt_id: str) -> int:
    """Consecutive newest integration jobs of one attempt that closed FAILED on a controller fault (P7-04); any other job ends the count.  A job closed because the main branch moved (ECO-D-071 S4) is neither a fault nor a break: a busy repository must not trip the alert."""
    streak = 0
    for job in execute(
        "SELECT status,verification_json FROM integration_jobs WHERE attempt_id=? ORDER BY created_at DESC,rowid DESC", (attempt_id,)
    ):
        try:
            stored = json.loads(job["verification_json"] or "{}")
            if job["status"] == "FAILED" and isinstance(stored, dict) and stored.get("head_moved"):
                continue
            faulted = job["status"] == "FAILED" and bool(stored.get("controller_fault"))
        except (TypeError, json.JSONDecodeError):
            faulted = False
        if not faulted:
            break
        streak += 1
    return streak


@dataclass(frozen=True)
class LineageDecision:
    outcome: str
    verification_required: bool
    reason: str


def evaluate_lineage(candidate_base: str, integration_head: str, merge_clean: bool) -> LineageDecision:
    if candidate_base == integration_head:
        return LineageDecision("CURRENT", True, "candidate uses current integration head")
    if merge_clean:
        return LineageDecision("STALE_COMPATIBILITY_CHECK", True, "clean textual merge still requires semantic verification")
    return LineageDecision("REWORK", False, "stale candidate has a textual conflict")


class IntegrationMixin:
    """Task integration into the repository integration branch (FR-43: moved verbatim from controller.py; the lineage helpers above are pure and unchanged)."""

    _UNREVIEWED_WORDS = ("This change (attempt {n}) was never reviewed on its own: it has no passed automated review and no person's approval (a review of an earlier "
                         "attempt does not cover it), so nothing was integrated. Read the change and approve or reject it yourself.")

    @staticmethod
    def _review_evidence_for_attempt(connection: Any, task_id: str, attempt_id: str) -> bool:
        """REL-01: evidence that THIS attempt was judged: its own PASS automated review, or a person's approval whose move to READY_FOR_INTEGRATION named this
        attempt (``_apply_approval``).  Any other move a person makes (a resume, a hold release, a retry) is not a review of the change."""
        if connection.execute("SELECT 1 FROM automated_reviews WHERE attempt_id=? AND status='PASS' AND decision='PASS'", (attempt_id,)).fetchone():
            return True
        return connection.execute(
            "SELECT 1 FROM audit_events WHERE task_id=? AND attempt_id=? AND actor<>'controller' AND event_type='TASK_STATE_CHANGED' "
            "AND json_extract(details_json,'$.to')='READY_FOR_INTEGRATION' AND json_extract(details_json,'$.from') IN ('HUMAN_APPROVAL_REQUIRED','PUBLICATION_REVIEW_REQUIRED') LIMIT 1",
            (task_id, attempt_id)).fetchone() is not None

    def _lacks_required_review(self, row: Any) -> bool:
        """REL-01: a changed candidate of a task that the controller reviews automatically needs review evidence of its own (never an older attempt's) before it is
        integrated.  An environment node is reviewed by its saga just before this call, so its own gate decides."""
        if not self._needs_automated_review(row["attempt_id"]):
            return False
        verification = json.loads(row["verification_json"] or "{}")
        if not (verification.get("changed_files") if isinstance(verification, dict) else None):
            return False
        if self.db.query("SELECT 1 FROM environment_execution_nodes WHERE task_id=?", (row["task_id"],)):
            return False
        with self.db.transaction(immediate=False) as connection:
            return not self._review_evidence_for_attempt(connection, row["task_id"], row["attempt_id"])

    def _send_unreviewed_to_person(self, row: Any) -> bool:
        """Move a READY_FOR_INTEGRATION task whose current attempt has no review evidence to HUMAN_APPROVAL_REQUIRED, re-judged under the write lock: the same task,
        state, attempt and missing evidence, else nothing changes.  One transaction, one audit row; the task then waits for a person instead of being refused each tick."""
        with self.db.transaction() as connection:
            task = connection.execute("SELECT state,current_attempt FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            if (task is None or task["state"] != TaskState.READY_FOR_INTEGRATION or int(task["current_attempt"]) != int(row["attempt_number"])
                    or self._review_evidence_for_attempt(connection, row["task_id"], row["attempt_id"])):
                return False
            self._transition_in_transaction(connection, row["task_id"], TaskState.HUMAN_APPROVAL_REQUIRED, actor="controller",
                                            reason=self._UNREVIEWED_WORDS.format(n=row["attempt_number"]))
        return True

    def integrate_task(self, task_id: str, *, checks: str = "inline") -> dict[str, Any]:
        """Verify a candidate in a controller-owned integration worktree without mutating the real branch.

        ``checks="inline"`` (the default: the command line, qualification runs, environment sagas) runs the required checks here, as before.  ``checks="job"`` (the service tick, startup
        recovery) merges, then hands the checks to the controller's background :class:`~forgecommand.check_runs.CheckRunService` and returns ``{"outcome": "CHECKING"}``; the task stays
        INTEGRATING and its job RUNNING (so the repository's single writer slot is held) until a later call finds the result and finishes exactly as the inline path does (P6-02 part 3)."""
        if checks not in {"inline", "job"}:
            raise ConductorError(f"unknown check mode: {checks}")
        mode = checks
        if self._metadata_flag("emergency_stop"):
            raise ConductorError("integration disabled by persistent controller switch")
        paused = self._metadata_flag("paused")
        existing = self.db.query(
            "SELECT * FROM integration_jobs WHERE task_id=? ORDER BY created_at DESC,rowid DESC LIMIT 1", (task_id,)
        )
        resuming = bool(existing and existing[0]["status"] == "RUNNING")
        if paused and not (resuming and mode == "job"):
            # ECO-D-071 S6: a pause stops dispatch, not verification.  Only a background (job-mode) look at an integration already RUNNING is allowed while paused: it collects a finished
            # result (or keeps waiting).  Starting an integration, or running checks inline, is new work and stays refused.
            raise ConductorError("integration disabled by persistent controller switch")
        if paused and not Path(existing[0]["worktree_path"]).exists():
            return {"integration_job_id": existing[0]["integration_job_id"], "task_id": task_id, "outcome": "CHECKING"}      # nothing is rebuilt while paused; it is left for after the resume
        rows = self.db.query(
            """SELECT t.*,a.attempt_id,a.attempt_number,a.base_sha,a.result_commit_sha,
                      a.result_packet_json,a.task_packet_json,a.verification_json,w.worktree_path candidate_worktree,
                      d.status documentation_status,d.result_commit_sha documentation_sha
               FROM tasks t JOIN attempts a ON a.task_id=t.task_id
               JOIN worktrees w ON w.attempt_id=a.attempt_id
               LEFT JOIN documentation_jobs d ON d.attempt_id=a.attempt_id
               WHERE t.task_id=? ORDER BY a.attempt_number DESC LIMIT 1""",
            (task_id,),
        )
        if not rows:
            raise ConductorError(f"task has no owned candidate attempt: {task_id}")
        row = rows[0]
        if existing and existing[0]["status"] in {"SIMULATED", "VERIFIED_NO_CHANGE"} and row["state"] != TaskState.READY_FOR_INTEGRATION:
            # P7-02: a finished job is replayed only for the newest attempt's own verified candidate, and only once the task has left
            # READY_FOR_INTEGRATION.  An older attempt's job (a rejected change redone) or a task handed back to integration starts a new job.
            done = existing[0]
            current_candidate = (row["documentation_sha"] or (json.loads(row["verification_json"] or "{}").get("candidate_sha")))
            if done["attempt_id"] == row["attempt_id"] and done["candidate_sha"] == current_candidate:
                return {
                    "integration_job_id": done["integration_job_id"], "task_id": task_id,
                    "outcome": done["status"], "integration_sha": done["integration_sha"],
                    "worktree_path": done["worktree_path"], "idempotent_replay": True,
                }
        expected_state = TaskState.INTEGRATING if resuming else TaskState.READY_FOR_INTEGRATION
        if row["state"] != expected_state:
            raise ConductorError(f"task {task_id} is not {expected_state}")
        if row["documentation_status"] not in {None, "VERIFIED", "SKIPPED"}:
            raise ConductorError("documentation gate has not passed")
        if not resuming and self._lacks_required_review(row):
            sent = self._send_unreviewed_to_person(row)
            raise ConductorError(f"integration refused: attempt {row['attempt_number']} of task {task_id} changed files and has no automated review of its own "
                                 f"and no person's approval of it (a review of an earlier attempt does not cover it). Nothing was integrated."
                                 + (" The task now waits for a person to approve or reject it." if sent else ""))
        if not resuming:
            # FC-27.2 (D-077): the assessment gate is judged here, before any job exists, so every caller is covered (the maintenance loop, `forgecommand integrate`, recovery, an environment node).
            from .assessment_runs import hold_reason
            held = hold_reason(self, task_id, row["repository_id"])
            if held is not None:
                raise ConductorError(f"integration refused: this project's policy holds the change for its security assessments ({held}). Nothing was integrated. "
                                     f"See where the steps stand with: forgecommand assessments runs --task {task_id}; a step that ended without a result can be tried again "
                                     f"(forgecommand assessments retry) or set aside with a reason (forgecommand assessments waive).")
        repo = self.registry.get(row["repository_id"])
        result = json.loads(row["result_packet_json"] or "{}")
        verification = json.loads(row["verification_json"] or "{}")
        if result.get("status") == "NO_CHANGE":
            # A worker is allowed to leave result_commit_sha empty for no
            # change.  Only controller verification may bind that result to
            # the immutable base SHA for the later integration simulation.
            verified_sha = verification.get("candidate_sha")
            if verified_sha != row["base_sha"]:
                raise ConductorError("no-change integration requires controller-verified base SHA")
            if row["documentation_sha"] not in {None, row["base_sha"]}:
                raise ConductorError("no-change documentation candidate conflicts with immutable base SHA")
            candidate_sha = row["documentation_sha"] or verified_sha
        else:
            # Integrate exactly the SHA the controller verified, never a stored
            # name or an unverified worker claim.  The documentation SHA, when
            # present, must be a full SHA that descends from that verified SHA.
            verified_sha = verification.get("candidate_sha")
            if not verified_sha:
                raise ConductorError("candidate commit SHA is unavailable")
            require_full_commit_sha(verified_sha, "verified candidate")
            if verified_sha != row["result_commit_sha"]:
                raise ConductorError(
                    "integration refused: the verified candidate SHA does not match the attempt's recorded commit; "
                    "re-run verification before integrating"
                )
            candidate_sha = verified_sha
            if row["documentation_sha"]:
                require_full_commit_sha(row["documentation_sha"], "verified documentation candidate")
                if not self.git.is_ancestor(Path(row["candidate_worktree"]), verified_sha, row["documentation_sha"]):
                    raise ConductorError(
                        "integration refused: the documentation commit does not descend from the verified candidate"
                    )
                candidate_sha = row["documentation_sha"]
        if not candidate_sha:
            raise ConductorError("candidate commit SHA is unavailable")
        require_full_commit_sha(candidate_sha, "integration candidate")
        # FR-05: integration runs under the policy the attempt was prepared under.  Untrusted policy refuses; outside SHADOW the
        # controller needs merge authority (controller_can_push and self_merge) before it integrates anything.
        try:
            integration_effective, _integration_effective_digest = self._attempt_effective_policy_standalone(row["attempt_id"])
        except OperatingPolicyRefusal as exc:
            raise ConductorError(f"integration refused: {exc}") from exc
        changed_for_risk = verification.get("changed_files")
        integration_risk = self._derived_risk(row["risk_class"], changed_for_risk if isinstance(changed_for_risk, list) else [])
        merge_refusal = integration_effective.integration_refusal(
            risk=integration_risk, visibility=repo.visibility, shadow=self.settings.rollout_mode == "SHADOW")
        if merge_refusal:
            raise ConductorError(f"integration refused: {merge_refusal}")
        if resuming:
            active_job = existing[0]
            integration_head = active_job["expected_head_sha"]
            branch = active_job["branch_name"]
            worktree = Path(active_job["worktree_path"])
            job_id = active_job["integration_job_id"]
            if active_job["candidate_sha"] != candidate_sha:
                raise ConductorError("persisted integration candidate does not match verified task state")
        else:
            integration_head = self.git.resolve_branch(repo.local_checkout, repo.default_branch)
            if candidate_sha != row["base_sha"] and self.settings.rollout_mode != "SHADOW":
                # 11q-2b (A4): a step built on earlier approvals the default branch does not hold yet would carry them into it.  Refused here, before any job exists.
                # SHADOW is exempt (11q-3b D2): there integration is an isolated merge that preserves the real branch (outcome SIMULATED), so nothing is carried into it and the refusal would stop
                # every follow-up before human review.  Publication keeps its own always-on A4 refusal (environment_publication).
                with self.db.transaction(immediate=False) as connection:
                    unpublished = foundation_refusal(connection, self.git, repo.local_checkout, task_id, row["base_sha"], integration_head)
                if unpublished:
                    raise ConductorError(f"integration refused: {unpublished} Nothing was integrated.")
            branch = self.git.integration_branch_name(repo.repository_id, task_id, int(row["attempt_number"]))
            repo_key = "".join(character if character.isalnum() else "-" for character in repo.repository_id)
            worktree = self.settings.integration_dir / repo_key / task_id / f"attempt-{row['attempt_number']}"
            job_id = f"integration-{row['attempt_id']}"
            # P7-02: the id is a primary key; a same-attempt job after a failed or approved one (a controller fault retried, an approval handing the work back) gets a numbered id.
            earlier_jobs = self.db.query("SELECT COUNT(*) n FROM integration_jobs WHERE attempt_id=?", (row["attempt_id"],))[0]["n"]
            if earlier_jobs:
                job_id = f"{job_id}-{earlier_jobs + 1}"

            with self.db.transaction() as connection:
                active = connection.execute(
                    "SELECT integration_job_id,task_id FROM integration_jobs "
                    "WHERE repository_id=? AND status IN ('QUEUED','RUNNING','RECONCILING')",
                    (repo.repository_id,),
                ).fetchone()
                if active:
                    raise ConductorError(
                        f"repository integration writer is busy with {active['task_id']}"
                    )
                try:
                    _integration_policy, integration_policy_digest = self._attempt_effective_policy(connection, row["attempt_id"])
                except OperatingPolicyRefusal as exc:
                    raise ConductorError(f"integration refused: {exc}") from exc
                connection.execute(
                    """INSERT INTO integration_jobs
                       (integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,
                        status,created_at,branch_name,worktree_path,effective_policy_digest)
                       VALUES(?,?,?,?,?,?,'RUNNING',?,?,?,?)""",
                    (
                        job_id, repo.repository_id, task_id, row["attempt_id"], candidate_sha,
                        integration_head, utc_now(), branch, str(worktree), integration_policy_digest,
                    ),
                )
                validate_transition(TaskState.READY_FOR_INTEGRATION, TaskState.INTEGRATING)
                connection.execute(
                    "UPDATE tasks SET state=?,updated_at=? WHERE task_id=?",
                    (TaskState.INTEGRATING, utc_now(), task_id),
                )
                self.db.audit(
                    connection, actor="controller", event_type="INTEGRATION_STARTED",
                    reason="controller-owned isolated integration simulation started",
                    controller_version=__version__, policy_version=self.policy.version,
                    repository_id=repo.repository_id, task_id=task_id, attempt_id=row["attempt_id"],
                    commit_sha=candidate_sha,
                    details={"expected_head_sha": integration_head, "branch": branch, "worktree": str(worktree)},
                    correlation=self._correlation(connection, row["attempt_id"], integration_job_id=job_id, outcome_class="PENDING"),
                )

        try:
            if worktree.exists():
                observed_head = self.git.resolve(worktree, "HEAD")
                if observed_head == integration_head:
                    self.git.assert_clean_worktree(worktree)
                    integration_sha = self.git.integrate_candidate(
                        worktree,
                        candidate_base=row["base_sha"],
                        candidate_sha=candidate_sha,
                        integration_head=integration_head,
                    )
                else:
                    # FR-02: adopt only the exact shape the controller itself makes (fast-forward
                    # to the candidate, or the fresh two-parent merge); any extra commit, parent,
                    # tree difference, or dirty file fails the job and preserves the worktree.
                    integration_sha = self.git.adopt_integration_head(
                        worktree,
                        candidate_base=row["base_sha"],
                        candidate_sha=candidate_sha,
                        integration_head=integration_head,
                    )
            else:
                if resuming and self.git.branch_exists(repo.local_checkout, branch):
                    raise ConductorError(
                        f"The setup of the integration check for {task_id} was interrupted: its branch {branch} exists but its working folder {worktree} is missing, so the check cannot continue and nothing was integrated or published. "
                        f"To continue without losing anything, on the controller machine bring the folder back from the branch (git -C {repo.local_checkout} worktree prune, then git -C {repo.local_checkout} worktree add {worktree} {branch}) and run `forgecommand integrate {task_id}` again; the check then accepts the branch only if it has exactly the shape the controller makes."
                    )
                self.git.create_worktree(repo.local_checkout, worktree, branch, integration_head)
                integration_sha = self.git.integrate_candidate(
                    worktree,
                    candidate_base=row["base_sha"],
                    candidate_sha=candidate_sha,
                    integration_head=integration_head,
                )
            changed_files = list(self.git.changed_files(worktree, integration_head, integration_sha))
            required_checks = json.loads(row["required_checks_json"])
            try:
                integration_packet = json.loads(row["task_packet_json"])
                environment_task = isinstance(integration_packet.get("environment_context"), dict)
                if environment_task:
                    required_checks = self._environment_immutable_required_checks(row["attempt_id"], worktree)
            except (TypeError, json.JSONDecodeError) as exc:
                raise ConductorError("integration task packet is malformed") from exc
            if mode == "job" and required_checks:
                step, found = self._integration_check_step(job_id, task_id, row, worktree, required_checks, integration_head, hold_start=paused)
                if step == "CHECKING":
                    return {"integration_job_id": job_id, "task_id": task_id, "outcome": "CHECKING"}
                if step == "TIMEOUT":
                    raise CheckTimedOut(CHECK_TIMEOUT_WORDS)
                check_results = found
            else:
                if resuming:
                    self._stop_integration_job(job_id, wait=True)          # a check job of this process must not keep running in the worktree while the checks run here
                check_results = run_checks(worktree, required_checks)
            checks = check_results
            # ECO-D-071 S4: a result is only used for the head it was computed on.  Resolved live, just before use.
            live_head = self.git.resolve_branch(repo.local_checkout, repo.default_branch)
            if live_head != integration_head:
                raise IntegrationHeadMoved(live_head)
            failed = [check.command for check in checks if not check.passed]
            if any(check.timed_out for check in checks):
                raise CheckTimedOut(f"post-integration checks timed out: {', '.join(check.command for check in checks if check.timed_out)}")
            if failed:
                sandbox_detail = sandbox_unavailable_detail(checks)
                if sandbox_detail is not None:
                    # The checks could not run (the sandbox is unavailable); the state handling below is unchanged, only the words say so.
                    raise DeterministicCheckFailure(f"{SANDBOX_UNAVAILABLE_HEADLINE}: {sandbox_detail}. {SANDBOX_UNAVAILABLE_NEXT}")
                raise DeterministicCheckFailure(
                    f"post-integration checks failed: {', '.join(failed)}"
                )
            findings = scan_publication(worktree, changed_files) if (repo.visibility == "public" or integration_effective.flags["require_sensitive_content_scan"]) else []
            if findings:
                rendered = ", ".join(f"{item.path}:{item.line}:{item.rule}" for item in findings)
                raise PolicyBlocked(f"publication safety findings: {rendered}")
        except Exception as exc:
            self._stop_integration_job(job_id, wait=True)       # P6-02: no check process outlives the job's failure; the worktree is preserved and may be reused
            # P7-04: only the candidate's own faults (a merge conflict or stale lineage, a worktree that is not the exact controller result (FR-02), a failed or timed-out check) spend a worker attempt.  A policy finding blocks.
            # Everything else (worktree creation, a missing worktree, a malformed packet, a Git or filesystem fault) is the controller's problem: the job closes FAILED and
            # the task returns to READY_FOR_INTEGRATION for a later pass, with no attempt spent.
            candidate_fault = isinstance(exc, (MergeConflict, StaleBaseFailure, ValidationFailure, DeterministicCheckFailure))
            controller_fault = not candidate_fault and not isinstance(exc, PolicyBlocked)
            head_moved = False
            if isinstance(exc, IntegrationHeadMoved):
                # The worktree sits on the merge made against the old head; move it to the new head so the next pass integrates fresh (adopt would refuse its shape).  Never deletes anything.
                try:
                    self.git.reset_integration_worktree(worktree, expected_sha=integration_sha, new_head=exc.new_head)
                    head_moved = True
                except Exception as reset_exc:  # noqa: BLE001 - a failed reset is an ordinary controller fault
                    self.record_row_fault("integrate_task.head_moved_reset", row, reset_exc)
            target = (TaskState.POLICY_BLOCKED if isinstance(exc, PolicyBlocked)
                      else TaskState.READY_FOR_INTEGRATION if controller_fault else TaskState.REWORK)
            alert = False
            with self.db.transaction() as connection:
                connection.execute(
                    "UPDATE integration_jobs SET status='FAILED',completed_at=?,verification_json=? "
                    "WHERE integration_job_id=?",
                    (utc_now(), json.dumps({"error": str(exc), **({"controller_fault": True} if controller_fault else {}), **({"head_moved": True} if head_moved else {})}, sort_keys=True), job_id),
                )
                if controller_fault and not head_moved:
                    # The streak includes the job just closed.  The alert is raised once, when the streak reaches the threshold; integrate_ready then stops claiming the task.
                    alert = controller_fault_streak(connection.execute, row["attempt_id"]) == CONTROLLER_FAULT_ALERT_THRESHOLD
                validate_transition(TaskState.INTEGRATING, target)
                connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (target, utc_now(), task_id))
                failure_audit_id = self.db.audit(
                    connection, actor="controller", event_type="INTEGRATION_FAILED",
                    reason=(f"controller fault during integration (no attempt spent): {exc}" + (
                                f". This is the {CONTROLLER_FAULT_ALERT_THRESHOLD}rd consecutive controller fault for this attempt, so automatic retries stop and the task stays ready for integration. "
                                f"Fix the cause, then run: forgecommand integrate {task_id}" if alert else "")
                            if controller_fault else str(exc)),
                    controller_version=__version__, policy_version=self.policy.version,
                    repository_id=repo.repository_id, task_id=task_id, attempt_id=row["attempt_id"],
                    commit_sha=candidate_sha,
                    details={"worktree_preserved": str(worktree), "target": target, "controller_fault": controller_fault, "alert": alert, "head_moved": head_moved},
                    correlation=self._correlation(connection, row["attempt_id"], integration_job_id=job_id, outcome_class="FAILED"),
                )
                presentation = ("BLOCKED", "BLOCKED") if alert else None if controller_fault else self._task_presentation(target)
                if presentation is not None:
                    self._append_presentation_event(
                        connection, category=presentation[0], condition=presentation[1], source_kind="TASK_STATE",
                        source_id=str(failure_audit_id), repository_id=repo.repository_id, task_id=task_id,
                        attempt_id=row["attempt_id"],
                    )
            if controller_fault:
                self.record_row_fault("integrate_task.controller_fault", row, exc)
            elif not isinstance(json.loads(row["task_packet_json"]).get("environment_context"), dict):
                self.record_failure(
                    task_id=task_id, attempt_id=row["attempt_id"],
                    failure_class=failure_class_for_exception(
                        exc, default=FailureClass.INTERNAL_CONTROLLER_FAILURE,
                    ),
                    reason=str(exc),
                )
            return {"integration_job_id": job_id, "task_id": task_id, "outcome": target, "reason": str(exc),
                    **({"controller_fault": True, "alert": alert} if controller_fault else {})}

        no_change = result.get("status") == "NO_CHANGE" and candidate_sha == row["base_sha"]
        outcome = "VERIFIED_NO_CHANGE" if no_change else "SIMULATED"
        # FR-05: changed work always stops at a human.  A NO_CHANGE result is accepted unless a gate applies to it (CRITICAL work, or
        # HIGH work under human_approval_high); human_approval alone is about changed results and does not gate NO_CHANGE.
        gate_reasons = integration_effective.human_gate(risk=integration_risk, changed=not no_change)
        # D-013 trust invariant (not configurable): a result from a capability without a valid qualification is never auto-accepted,
        # not even NO_CHANGE; it always stops at a human, and the record says it was unqualified.
        unqualified = self._attempt_trust_refusal(row["attempt_id"])
        if unqualified is not None:
            gate_reasons = [*gate_reasons, f"{unqualified}: the capability that produced this attempt had no valid qualification, so a human must accept it"]
        if no_change and not self.git.is_ancestor(repo.local_checkout, str(row["base_sha"]), integration_head):
            # D-042 (F-092): a step that built on approved work that is not in the main branch yet made no change of its own; accepting it would record the main branch as its
            # accepted commit and drop the approved work from the chain of the steps that depend on it.  A person accepts it instead.
            gate_reasons = [*gate_reasons, "built_on_unmerged_work: this step was built on approved work that the main branch does not hold yet, so a person must accept it"]
        target = TaskState.ACCEPTED if (no_change and not gate_reasons) else TaskState.HUMAN_APPROVAL_REQUIRED
        evidence = {
            "changed_files": changed_files,
            "stale_base": row["base_sha"] != integration_head,
            "checks": [
                {"command": check.command, "passed": check.passed, "returncode": check.returncode}
                for check in checks
            ],
            "public_findings": [],
            "rollout_mode": self.settings.rollout_mode,
            "real_branch_mutated": False,
            "remote_mutated": False,
            **({"human_gate": {"scope": "changed_results_only", "required": bool(gate_reasons), "reasons": gate_reasons}} if no_change else {}),
            **({"unqualified_capability": unqualified.removeprefix("unqualified_capability:")} if unqualified is not None else {}),
        }
        with self.db.transaction() as connection:
            connection.execute(
                """UPDATE integration_jobs SET status=?,integration_sha=?,completed_at=?,verification_json=?
                   WHERE integration_job_id=?""",
                (outcome, integration_sha, utc_now(), json.dumps(evidence, sort_keys=True), job_id),
            )
            validate_transition(TaskState.INTEGRATING, target)
            connection.execute(
                "UPDATE tasks SET state=?,updated_at=? WHERE task_id=?",
                (target, utc_now(), task_id),
            )
            if target == TaskState.ACCEPTED:
                connection.execute(
                    "UPDATE dependencies SET accepted_sha=? WHERE depends_on_task_id=?",
                    (integration_sha, task_id),
                )
            audit_id = self.db.audit(
                connection, actor="controller", event_type="INTEGRATION_SIMULATED",
                reason=(
                    "no-change task accepted after isolated repository verification"
                    if target == TaskState.ACCEPTED else
                    "isolated repository verification passed for a no-change task, but its capability had no valid qualification (unqualified_capability), so a human must accept it"
                    if no_change and unqualified is not None else
                    "isolated repository verification passed for a no-change task, and the policy requires a human to accept it"
                    if no_change else
                    "isolated integration passed; SHADOW mode preserves the real branch and requires review"
                ),
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=repo.repository_id, task_id=task_id, attempt_id=row["attempt_id"],
                commit_sha=integration_sha, details=evidence,
                correlation=self._correlation(connection, row["attempt_id"], integration_job_id=job_id, outcome_class="SUCCEEDED"),
            )
            try:
                environment_bound = isinstance(json.loads(row["task_packet_json"]).get("environment_context"), dict)
            except (TypeError, json.JSONDecodeError) as exc:
                raise ConductorError("integration task packet is malformed") from exc
            if target == TaskState.ACCEPTED and not environment_bound:
                self._append_presentation_event(
                    connection, category="LOCAL_COMPLETION", condition="COMPLETED_NO_CHANGE",
                    source_kind="TASK_STATE", source_id=str(audit_id), repository_id=repo.repository_id,
                    task_id=task_id, attempt_id=row["attempt_id"],
                )
        return {
            "integration_job_id": job_id, "task_id": task_id, "outcome": outcome,
            "integration_sha": integration_sha, "worktree_path": str(worktree),
            "stale_base": evidence["stale_base"], "checks": evidence["checks"],
            "idempotent_replay": False,
        }

    def _stop_integration_job(self, job_id: str, *, wait: bool = False) -> None:
        """Tell the check job of one integration job (if one runs in this process) to stop, and optionally wait (bounded) until its process is gone.  Never raises."""
        try:
            service = getattr(self, "_check_runs", None)
            if service is not None and service.stop_integration(job_id) and wait:
                if service.wait_stopped_integration(job_id):
                    service.mark_stopped("integration_jobs", job_id)
        except Exception:  # noqa: BLE001 - stopping is best effort; a late result is refused by the job's own compare-and-set
            pass

    def _stop_integration_jobs_of_task(self, task_id: str, *, wait: bool = False, connection: Any = None) -> None:
        """Stop the check job of every integration job of a task (cancel, a state edge out of INTEGRATING).  ``connection`` is the caller's open transaction, when it has one.  Never raises."""
        try:
            query = "SELECT integration_job_id FROM integration_jobs WHERE task_id=?"
            jobs = connection.execute(query, (task_id,)).fetchall() if connection is not None else self.db.query(query, (task_id,))
            for job in jobs:
                self._stop_integration_job(str(job["integration_job_id"]), wait=wait)
        except Exception:  # noqa: BLE001
            pass

    def _integration_check_step(self, job_id: str, task_id: str, row: Any, worktree: Path, commands: list[str], integration_head: str, *, hold_start: bool = False) -> tuple[str, Any]:
        """One tick's dealing with an integration job's background check job (P6-02 part 3).  Called after the merge was made or adopted (its shape and a clean worktree just validated).

        Returns ``("CHECKING", None)`` (running, just started, or not the current job), ``("TIMEOUT", None)`` or ``("DONE", [CheckResult])``: a stored result that is for exactly this job, this
        worktree head, this integration head and these checks, on the task's current attempt, with the task INTEGRATING and the job RUNNING.  Anything else starts a new job; nothing is
        ever passed on the strength of the job alone."""
        service = self.check_runs()
        current = self.db.query(
            "SELECT j.status,j.attempt_id,j.expected_head_sha,j.verification_json,t.state,t.current_attempt,a.attempt_number FROM integration_jobs j "
            "JOIN tasks t ON t.task_id=j.task_id JOIN attempts a ON a.attempt_id=j.attempt_id WHERE j.integration_job_id=?", (job_id,))
        if (not current or current[0]["status"] != "RUNNING" or current[0]["state"] != TaskState.INTEGRATING or current[0]["attempt_id"] != row["attempt_id"]
                or current[0]["current_attempt"] != current[0]["attempt_number"]):
            return "CHECKING", None       # not the current RUNNING job of an INTEGRATING task's current attempt: no result is used and no job is started
        try:
            stored = json.loads(current[0]["verification_json"] or "null")
        except (TypeError, json.JSONDecodeError):
            stored = None
        job = stored.get("check_job") if isinstance(stored, dict) and isinstance(stored.get("check_job"), dict) else None
        head = self.git.resolve(worktree, "HEAD")
        action, detail = service.decide(job, head_sha=head, commands=commands, integration_head=str(current[0]["expected_head_sha"]),
                                       target="integration_job", target_id=job_id)
        if action == "collect":
            return "DONE", detail
        if action == "wait":
            return "CHECKING", None
        if action == "timeout":
            service.stop_integration(job_id)
            return "TIMEOUT", None
        if hold_start:
            return "CHECKING", None       # paused (ECO-D-071 S6): a lost or stale job is not re-run while paused; the next pass after the resume starts it
        service.stop_integration(job_id)       # a superseded job (if one is live here) stops; its late write fails the compare-and-set
        fresh = service.new_job(head_sha=head, commands=commands, integration_head=str(current[0]["expected_head_sha"]), target="integration_job", target_id=job_id)
        with self.db.transaction() as connection:
            connection.execute("UPDATE integration_jobs SET verification_json=? WHERE integration_job_id=? AND status='RUNNING'", (json.dumps({"check_job": fresh}, sort_keys=True), job_id))
        service.submit_integration(job_id, fresh, worktree, commands)
        return "CHECKING", None

    def advance_integrations(self) -> list[str]:
        """The tick's sweep (P6-02 part 3): every INTEGRATING task whose RUNNING integration job holds a check job is looked at again, so a finished job is collected and a lost one re-run.
        Returns the tasks that left INTEGRATING.  An environment node's task is left to ``advance_environment_checks`` (P6-02 part 3b).  A failure on one row is recorded and does not stop the others.  Skipped in emergency stop.  While paused it still collects a finished job (a pause stops dispatch, not verification; ECO-D-071 S6) but starts no job, so a lost one waits for the resume."""
        if self._metadata_flag("emergency_stop"):
            return []
        rows = self.db.query(
            """SELECT j.task_id,j.integration_job_id,j.repository_id,j.attempt_id FROM integration_jobs j JOIN tasks t ON t.task_id=j.task_id
                WHERE j.status='RUNNING' AND t.state='INTEGRATING' AND j.verification_json LIKE '%check_job%'
                  AND NOT EXISTS (SELECT 1 FROM environment_execution_nodes e WHERE e.task_id=t.task_id)
                ORDER BY j.created_at""")
        advanced: list[str] = []
        for row in rows:
            try:
                if self.integrate_task(row["task_id"], checks="job").get("outcome") != "CHECKING":
                    advanced.append(row["task_id"])
            except Exception as exc:  # noqa: BLE001 - the job stays RUNNING and is looked at again on the next tick
                self.record_row_fault("advance_integrations", row, exc)
        return advanced

    def integrate_ready(self, *, checks: str = "job") -> list[dict[str, Any]]:
        if self._metadata_flag("paused") or self._metadata_flag("emergency_stop"):
            return []
        rows = self.db.query(
            "SELECT task_id,repository_id FROM tasks WHERE state='READY_FOR_INTEGRATION' "
            "AND NOT EXISTS (SELECT 1 FROM environment_execution_nodes e WHERE e.task_id=tasks.task_id) "
            "ORDER BY priority,created_at"
        )
        claimed_repositories: set[str] = set()
        results: list[dict[str, Any]] = []
        for row in rows:
            if row["repository_id"] in claimed_repositories:
                continue
            try:
                # FC-27.2 (D-077): with a policy profile's assessment gate on, a task waits for its security-assessment steps (still running, ended in an error, or found issues at or above the severity).  With the
                # gate off (the default), or for a task with no steps, there is never a hold and nothing changes.
                from .assessment_runs import hold_reason
                if hold_reason(self, row["task_id"], row["repository_id"]) is not None:
                    continue
            except Exception as exc:  # noqa: BLE001 - what cannot be read is held back, not integrated
                self.record_row_fault("integrate_ready.assessment_hold", row, exc)
                continue
            latest = self.db.query("SELECT attempt_id FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (row["task_id"],))
            if latest and controller_fault_streak(self.db.query, latest[0]["attempt_id"]) >= CONTROLLER_FAULT_ALERT_THRESHOLD:
                # P7-04: repeated controller faults on this attempt; it waits for a person (`forgecommand integrate <task>`) and does not hold the repository's slot.
                continue
            claimed_repositories.add(row["repository_id"])
            try:
                results.append(self.integrate_task(row["task_id"], checks=checks))      # (CHECKING is handled work: the sweep collects it)
            except ConductorError as exc:
                results.append({"task_id": row["task_id"], "outcome": "INTEGRATION_DEFERRED", "reason": str(exc)})
            except Exception as exc:
                # An unexpected fault (Git timeout, busy database) defers this task and leaves the rest of the
                # pass intact; the task stays READY_FOR_INTEGRATION and is retried on the next cycle.
                self.record_row_fault("integrate_ready.integrate_task", row, exc)
                results.append({"task_id": row["task_id"], "outcome": "INTEGRATION_DEFERRED", "reason": type(exc).__name__})
        return results
