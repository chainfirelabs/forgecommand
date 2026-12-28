"""Candidate verification, interrupted-verification recovery, and the documentation steps (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Sequence

from . import __version__
from .check_catalog import BINDS, BLOCKED, owner_rule, resolve as resolve_check_catalog
from .database import utc_now
from .machines import LOCAL_MACHINE_ID
from .errors import ConductorError, CheckTimedOut, DeterministicCheckFailure, PolicyBlocked, ValidationFailure
from . import assessment_runs, skill_loading, task_holds
from .documents import Documents
from .scope import scope_matches
from .failures import FailureClass
from .gitops import require_full_commit_sha
from .controller_support import failure_class_for_exception
from .profiles import OperatingPolicyRefusal
from .runtime.acp import CommandPolicy, normalize_omp_terminal_command, normalize_omp_terminal_command
from .security import redact_text, scan_candidate_diff, scan_publication
from .states import TaskState
from .verification import (SANDBOX_UNAVAILABLE_HEADLINE, SANDBOX_UNAVAILABLE_NEXT, CatalogCheck, command_of, documentation_impact, sandbox_unavailable_detail,
                           verify_documentation_files)
from .controller_seams import run_checks
from .check_runs import TIMEOUT_WORDS as CHECK_TIMEOUT_WORDS
from .check_jobs import OUTPUT_LIMIT as CHECK_OUTPUT_LIMIT


def stored_check_output(output: str) -> str:
    """The bounded tail of a failed check's output as it is stored (and so as a backup holds it): known secret forms redacted first,
    over a slightly larger window so a secret cut by the bound is redacted whole."""
    return redact_text(output[-(CHECK_OUTPUT_LIMIT + 4096):])[-CHECK_OUTPUT_LIMIT:]


def _documentation_skip_note(_impact: str) -> str:
    return ("Documentation may need updating: this change touches files that existing documentation covers (commands, settings, the API, deployment, security or migrations) and no documentation worker can run on this "
            "installation, so the task continued without a documentation step.")


class VerificationFlowMixin:
    def _classify_structured_failure(
        self, row: Any, *, required_checks: list[str], write_scope: list[str],
    ) -> tuple[FailureClass, str]:
        """Classify a FAILED packet from durable terminal evidence only.

        A worker may truthfully report that it could not finish, but its status
        and its check-result map are runtime claims.  The controller records a
        deterministic-check failure only when an exact immutable required check
        has a completed nonzero terminal operation bound to this attempt and
        dispatch.  Missing or contradictory records are preserved as a
        fail-closed canonical failure instead of being guessed from text.
        """
        if not required_checks:
            return (
                FailureClass.UNKNOWN_FAILURE,
                "worker reported structured failure without an immutable required check",
            )
        try:
            policy = CommandPolicy(
                worktree=Path(row["worktree_path"]), required_checks=required_checks,
                write_scope=write_scope,
            )
            expected: dict[str, str] = {}
            for check in required_checks:
                executable, arguments = normalize_omp_terminal_command(
                    check, None, arguments_present=False,
                )
                expected[check] = policy.validate(
                    executable, arguments, Path(row["worktree_path"]),
                ).operation_digest
        except (PolicyBlocked, ValidationFailure):
            return (
                FailureClass.VALIDATION_FAILURE,
                "immutable required check cannot be validated against controller command policy",
            )

        expected_digests = tuple(dict.fromkeys(expected.values()))
        placeholders = ",".join("?" for _ in expected_digests)
        terminal_rows = self.db.query(
            f"""SELECT terminal.operation_digest,terminal.state,terminal.exit_code
                FROM terminal_operations AS terminal
                JOIN runtime_runs AS runner ON runner.runner_id=terminal.runner_id
                  AND runner.task_id=? AND runner.attempt_id=terminal.attempt_id
                  AND runner.dispatch_id=terminal.dispatch_id
                WHERE terminal.attempt_id=? AND terminal.dispatch_id=?
                  AND terminal.operation_digest IN ({placeholders})
                ORDER BY terminal.started_at,terminal.terminal_operation_id""",
            (row["task_id"], row["attempt_id"], row["dispatch_id"], *expected_digests),
        )
        by_digest: dict[str, list[Any]] = {digest: [] for digest in expected.values()}
        for terminal in terminal_rows:
            by_digest[terminal["operation_digest"]].append(terminal)

        saw_nonzero = False
        for check, digest in expected.items():
            observations = by_digest[digest]
            if not observations:
                return (
                    FailureClass.UNKNOWN_FAILURE,
                    "worker reported structured failure without controller-owned required-check evidence",
                )
            for terminal in observations:
                if terminal["state"] != "EXITED" or terminal["exit_code"] is None:
                    return (
                        FailureClass.UNKNOWN_FAILURE,
                        "worker reported structured failure with incomplete controller-owned required-check evidence",
                    )
                if int(terminal["exit_code"]) != 0:
                    saw_nonzero = True

        if saw_nonzero:
            return (
                FailureClass.FAILED_DETERMINISTIC_CHECK,
                "controller-owned immutable required check exited nonzero",
            )
        return (
            FailureClass.VALIDATION_FAILURE,
            "worker reported structured failure but controller-owned required checks exited successfully",
        )

    @staticmethod
    def _require_current_attempt(connection: Any, row: Any) -> None:
        """REL-01: refuse (ConductorError, nothing written) when ``row``'s attempt is no longer its task's current attempt, read inside the caller's transaction."""
        current = connection.execute("SELECT current_attempt FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
        if current is not None and int(row["attempt_number"]) != int(current["current_attempt"]):
            raise ConductorError(f"attempt {row['attempt_id']} is superseded by attempt {current['current_attempt']} of its task and is not verified")

    def verify_attempt(self, attempt_id: str, *, checks: str = "inline", start_audit: Callable[[Any], None] | None = None) -> dict[str, Any]:
        """Verify an attempt's result.  ``checks="inline"`` (the default: the command line, qualification runs, environment sagas) runs the required checks
        here, as before.  ``checks="job"`` (the service tick) hands them to the controller's background :class:`~forgecommand.check_runs.CheckRunService` and
        returns ``{"outcome": "CHECKING"}`` ("not yet") while they run; the next tick calls this again to collect them.
        ``start_audit`` (PX-1i r2, S3; default None, which keeps the command line's behaviour) is called with the open connection inside the one transaction that makes the first state
        change (the RUNNING evidence and the move to VERIFYING_CODE), so the caller's start record and the state change are both written or neither."""
        if checks not in {"inline", "job"}:
            raise ConductorError(f"unknown checks mode: {checks}")
        check_mode = checks
        rows = self.db.query(
            """SELECT a.*,t.state,t.repository_id,t.allowed_write_scope_json,t.required_checks_json,
                      t.documentation_policy,w.worktree_path
               FROM attempts a JOIN tasks t ON t.task_id=a.task_id
               JOIN worktrees w ON w.attempt_id=a.attempt_id WHERE a.attempt_id=?""",
            (attempt_id,),
        )
        if not rows:
            raise ConductorError(f"unknown or unowned attempt: {attempt_id}")
        row = rows[0]
        # REL-01: a retry superseded this attempt; its packet is history and must not verify (or move) the task the newer attempt owns.  Judged here first, and again
        # inside every transaction below that writes this attempt's evidence or moves the task (a concurrent `task retry` can move the task on in between).
        with self.db.transaction(immediate=False) as connection:
            self._require_current_attempt(connection, row)
        # FR-29: a restart can leave a task in VERIFYING_CODE with this controller's own RUNNING evidence
        # (checks were interrupted).  Re-running is idempotent: it re-derives every fact from Git and the
        # immutable packet and writes the VERIFIED evidence and both transitions in one transaction.
        resuming = row["state"] == TaskState.VERIFYING_CODE and self._verification_evidence_status(row["verification_json"]) == "RUNNING"
        if row["state"] != TaskState.RESULT_PENDING and not resuming:
            raise ConductorError(f"attempt task is not RESULT_PENDING: {row['state']}")
        self._release_acp_result_ownership_for_verification(attempt_id)
        result = json.loads(row["result_packet_json"] or "null")
        if not isinstance(result, dict):
            raise ConductorError("structured result is missing")
        # Environment execution nodes retain symbolic catalog IDs in the task
        # projection, while their immutable TaskPacket carries the resolved
        # bounded argv verified at dispatch.  Verification must execute that
        # exact packet evidence, not reinterpret a symbolic ID through the
        # current catalog.  Ordinary tasks retain their existing task field.
        required_checks: list[str | CatalogCheck] = json.loads(row["required_checks_json"])
        environment_task = False
        try:
            task_packet = json.loads(row["task_packet_json"])
            if isinstance(task_packet.get("environment_context"), dict):
                environment_task = True
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("attempt task packet is malformed during verification") from exc
        if environment_task:
            required_checks = self._environment_immutable_required_checks(attempt_id, Path(row["worktree_path"]))
        if self._awaits_controller_candidate_finalization(row):
            raise ConductorError(
                "changed ACP result awaits explicit controller candidate finalization"
            )
        if result["status"] == "BLOCKED":
            with self.db.transaction() as connection:
                self._require_current_attempt(connection, row)
                self._transition_in_transaction(connection, row["task_id"], TaskState.BLOCKED, actor="controller", reason="worker reported structured blocker")
            return {"outcome": "BLOCKED", "attempt_id": attempt_id}
        if result["status"] == "FAILED":
            failure_class, reason = self._classify_structured_failure(
                row,
                required_checks=[command_of(check) for check in required_checks],
                write_scope=json.loads(row["allowed_write_scope_json"]),
            )
            with self.db.transaction() as connection:
                self._require_current_attempt(connection, row)
                self._transition_in_transaction(connection, row["task_id"], TaskState.REWORK, actor="controller", reason=reason)
            if environment_task:
                # Slice 6 retains the failed packet and deterministic-check
                # evidence but has no automatic repair authority.
                return {
                    "outcome": "REWORK", "attempt_id": attempt_id,
                    "failure_class": failure_class.value,
                }
            decision = self.record_failure(
                task_id=row["task_id"], attempt_id=attempt_id,
                failure_class=failure_class, reason=reason,
            )
            return {
                "outcome": "REWORK", "attempt_id": attempt_id,
                "failure_class": failure_class.value,
                "retry_decision_id": decision["decision_id"],
            }

        verification_started_at = utc_now()
        prior_job = None
        if check_mode == "job" and resuming:
            try:
                prior = json.loads(row["verification_json"] or "null")
            except (TypeError, json.JSONDecodeError):
                prior = None
            if isinstance(prior, dict) and isinstance(prior.get("check_job"), dict):
                prior_job = prior["check_job"]
                verification_started_at = str(prior.get("started_at") or verification_started_at)
        if start_audit is not None and prior_job is None and not resuming:
            with self.db.transaction() as connection:      # (one transaction: the evidence, the state change and the caller's start record)
                self._require_current_attempt(connection, row)
                connection.execute(
                    "UPDATE attempts SET verification_json=? WHERE attempt_id=?",
                    (json.dumps({"status": "RUNNING", "started_at": verification_started_at}, sort_keys=True), attempt_id),
                )
                self._transition_in_transaction(connection, row["task_id"], TaskState.VERIFYING_CODE, actor="controller", reason="structured result ready for deterministic verification")
                start_audit(connection)
        else:
            with self.db.transaction() as connection:      # (the RUNNING evidence and the move to VERIFYING_CODE now commit together, behind the current-attempt check)
                self._require_current_attempt(connection, row)
                if prior_job is None:
                    connection.execute(
                        "UPDATE attempts SET verification_json=? WHERE attempt_id=?",
                        (json.dumps({"status": "RUNNING", "started_at": verification_started_at}, sort_keys=True), attempt_id),
                    )
                if not resuming:
                    self._transition_in_transaction(connection, row["task_id"], TaskState.VERIFYING_CODE, actor="controller", reason="structured result ready for deterministic verification")
        worktree = Path(row["worktree_path"])
        checks = []
        actual_files: list[str] | None = None
        scan_evidence: dict[str, Any] = {}
        try:
            # FR-05: the policy this attempt was prepared under decides the verification depth and the scans.  An untrusted policy
            # fails verification closed (nothing is accepted, the work is retried or escalated by the retry policy).
            try:
                verification_policy, _verification_policy_digest = self._attempt_effective_policy_standalone(attempt_id)
            except OperatingPolicyRefusal as exc:
                raise PolicyBlocked(f"verification refused: {exc}") from exc
            # Stage 17c (D-036): the request's reference documents in the working copy must be exactly what was placed there (a worker that added, removed or edited
            # one is refused, although the directory is never part of a commit).  A candidate that carries the directory is refused by the candidate check below.
            # FC-20.4a: the skills assigned to the task are checked in the same pass (a changed, removed or added skill file is refused the same way).
            skill_files = skill_loading.verification_listing(task_packet.get("capabilities"))
            summary_files = assessment_runs.verification_listing(task_packet)      # FC-27.2: the previous attempt's assessment summaries (none for a task with no steps)
            problem = Documents.verify_reference_files(worktree, ((task_packet.get("request_context") or {}).get("documents") or []), skill_files, summary_files)
            if problem:
                what = "the read-only reference files placed in its working copy" if skill_files or summary_files else "the request's reference documents"
                raise ValidationFailure(f"the worker changed {what}: {problem}. They are read-only reference material, so the change was not accepted; run the task again and leave them alone")
            if result["status"] == "NO_CHANGE":
                if result["changed_files"] or result["result_commit_sha"] not in {"", row["base_sha"]}:
                    raise ValidationFailure("NO_CHANGE result conflicts with Git/result metadata")
                self.git.assert_no_change_candidate(worktree, base_sha=row["base_sha"])
                actual_files: list[str] = []
                verified_sha = row["base_sha"]
            else:
                raw_candidate_sha = result["result_commit_sha"]
                candidate_sha = row["result_commit_sha"] or raw_candidate_sha
                require_full_commit_sha(candidate_sha, "candidate commit")
                if raw_candidate_sha not in {"", row["base_sha"], candidate_sha}:
                    raise ValidationFailure("worker ResultPacket candidate SHA conflicts with controller evidence")
                candidate = self.git.validate_candidate(
                    worktree, row["base_sha"], candidate_sha,
                    json.loads(row["allowed_write_scope_json"]),
                )
                actual_files = list(candidate.changed_files)
                verified_sha = candidate.result_sha
                if not actual_files:
                    raise ValidationFailure("SUCCESS result has an empty controller-computed diff; a result without changes must be reported as NO_CHANGE")
                if sorted(actual_files) != sorted(result["changed_files"]):
                    raise ValidationFailure("ResultPacket changed_files does not match Git diff")
                self.git.assert_clean_candidate(worktree, candidate_sha=verified_sha)
                scan_evidence = self._candidate_scan_evidence(
                    verification_policy, worktree, base_sha=row["base_sha"], candidate_sha=verified_sha, changed_files=actual_files,
                    stage="verification",
                )
            required_checks = self._checks_for_depth(verification_policy, row["repository_id"], required_checks, environment_task=environment_task)
            if result["status"] == "SUCCESS" and not required_checks and not environment_task and not self.settings.allow_unchecked_results:
                # FR-36: an empty check list would "pass" without verifying anything.  Changed work needs at least one check unless the
                # operator has said, in controller.json, that this deployment accepts results without checks.
                raise PolicyBlocked(
                    "this task changed files but declares no required checks, so nothing could verify the result. A task's checks are fixed when it is submitted, "
                    "so submit it again with at least one check: "
                    "`forgecommand run \"PROMPT\" --repo REPOSITORY_ID --check COMMAND` (repeat --check for more), for example "
                    "--check 'python3 -m unittest discover -s tests'. For work submitted by an automation principal, the checks come from its plan template (`forgecommand plan-template set ... --check COMMAND`)."
                )
            if check_mode == "job" and required_checks:        # (no commands: nothing to run, so no job)
                outcome, found = self._check_job_step(attempt_id, row, prior_job, worktree, required_checks, verification_started_at)
                if outcome == "CHECKING":
                    return {"outcome": "CHECKING", "attempt_id": attempt_id}
                if outcome == "TIMEOUT":
                    raise CheckTimedOut(CHECK_TIMEOUT_WORDS)
                checks = found
            else:
                checks = run_checks(worktree, required_checks) if required_checks or check_mode == "inline" else []
            failed = [check.command for check in checks if not check.passed]
            if any(check.timed_out for check in checks):
                raise CheckTimedOut(f"required checks timed out: {', '.join(check.command for check in checks if check.timed_out)}")
            if failed:
                raise DeterministicCheckFailure(f"required checks failed: {', '.join(failed)}")
        except Exception as exc:
            evidence = {
                "status": "FAILED", "started_at": verification_started_at,
                "completed_at": utc_now(), "changed_files": actual_files,
                "checks": [
                    # A failed check also keeps its bounded output (the inspection refusal's component and repair words survive collection); a passed check's entry is unchanged.
                    {"command": check.command, "passed": check.passed, "returncode": check.returncode,
                     **({"output": stored_check_output(check.output)} if not check.passed and check.output else {})}
                    for check in checks
                ],
            }
            with self.db.transaction() as connection:
                self._require_current_attempt(connection, row)
                connection.execute(
                    "UPDATE attempts SET verification_json=? WHERE attempt_id=?",
                    (json.dumps(evidence, sort_keys=True), attempt_id),
                )
            sandbox_detail = sandbox_unavailable_detail(checks) if isinstance(exc, DeterministicCheckFailure) and not environment_task else None
            if sandbox_detail is not None:
                # The checks could not run because the controller's check sandbox is unavailable: the work was not judged, so this is neither REWORK nor a recorded failure (no retry decision, nothing
                # retries by itself).  The task stops plainly, the evidence above is kept, and a person chooses Retry once the sandbox works (the same BLOCKED edge a missing skill uses).
                reason = f"{SANDBOX_UNAVAILABLE_HEADLINE}: {sandbox_detail}. {SANDBOX_UNAVAILABLE_NEXT}"
                with self.db.transaction() as connection:
                    self._require_current_attempt(connection, row)
                    self.db.audit(
                        connection, actor="controller", event_type="CHECK_SANDBOX_UNAVAILABLE", reason=reason, controller_version=__version__, policy_version=self.policy.version,
                        repository_id=row["repository_id"], task_id=row["task_id"], details={"attempt_id": attempt_id, "detail": sandbox_detail[:300]},
                    )
                    self._transition_in_transaction(connection, row["task_id"], TaskState.BLOCKED, actor="controller", reason=reason)
                return {"outcome": "BLOCKED", "attempt_id": attempt_id, "reason": reason}
            with self.db.transaction() as connection:
                self._require_current_attempt(connection, row)
                self._transition_in_transaction(connection, row["task_id"], TaskState.REWORK, actor="controller", reason=f"code verification failed: {exc}")
            if not environment_task:
                self.record_failure(
                    task_id=row["task_id"], attempt_id=attempt_id,
                    failure_class=failure_class_for_exception(
                        exc, default=FailureClass.INTERNAL_CONTROLLER_FAILURE,
                    ),
                    reason=str(exc),
                )
            return {"outcome": "REWORK", "attempt_id": attempt_id, "reason": str(exc)}

        evidence = {
            "status": "VERIFIED", "started_at": verification_started_at,
            "completed_at": utc_now(), "changed_files": actual_files,
            "candidate_sha": verified_sha,
            "checks": [
                {"command": check.command, "passed": check.passed, "returncode": check.returncode}
                for check in checks
            ],
            # Present only when the policy asked for them, so unflagged evidence is byte-identical to before.
            **scan_evidence,
            **({"depth": "FULL"} if verification_policy.minimum_verification == "FULL" else {}),
        }
        with self.db.transaction() as connection:
            self._require_current_attempt(connection, row)
            connection.execute(
                "UPDATE branches SET head_sha=?,state='VERIFIED' WHERE attempt_id=?",
                (verified_sha, attempt_id),
            )
            connection.execute("UPDATE worktrees SET state='VERIFIED' WHERE attempt_id=?", (attempt_id,))
            connection.execute(
                "UPDATE workers SET state='VERIFIED',last_seen=? WHERE worker_id IN "
                "(SELECT worker_id FROM leases WHERE attempt_id=?)",
                (utc_now(), attempt_id),
            )
            connection.execute(
                "UPDATE attempts SET verification_json=? WHERE attempt_id=?",
                (json.dumps(evidence, sort_keys=True), attempt_id),
            )
            # The VERIFIED evidence and both transitions commit together, so a restart can never observe
            # VERIFIED evidence on a task that is still VERIFYING_CODE or CODE_VALID (FR-29).
            self._transition_in_transaction(
                connection, row["task_id"], TaskState.CODE_VALID, actor="controller",
                reason="Git lineage, scope, result metadata, and required checks passed",
            )
            self._transition_in_transaction(
                connection, row["task_id"], TaskState.DOC_IMPACT_CHECK, actor="controller",
                reason="code verification completed",
            )
        return self._continue_post_verification(attempt_id)

    def _check_job_step(self, attempt_id: str, row: Any, prior_job: Any, worktree: Path, commands: list[str], started_at: str) -> tuple[str, Any]:
        """One tick's dealing with the background check job (P6-02).  Called after every Git, scope, scan and clean-worktree validation has just passed.

        Returns ``("CHECKING", None)`` (a job is running or was just started), ``("TIMEOUT", None)`` (the job outlived its bound and was stopped) or
        ``("DONE", [CheckResult])`` (a stored result that is for exactly this head and these checks, on the current attempt, with the task still in VERIFYING_CODE).
        Anything else starts a new job.  A result is never passed on the strength of the job alone."""
        service = self.check_runs()
        current = self.db.query(
            "SELECT t.state,t.current_attempt,a.attempt_number,a.verification_json FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=?", (attempt_id,))
        if not current or current[0]["state"] != TaskState.VERIFYING_CODE or current[0]["current_attempt"] != current[0]["attempt_number"]:
            return "CHECKING", None       # not the task's current attempt in verification: no result of any job is used and no job is started
        try:
            stored = json.loads(current[0]["verification_json"] or "null")
        except (TypeError, json.JSONDecodeError):
            stored = None
        job = stored.get("check_job") if isinstance(stored, dict) and isinstance(stored.get("check_job"), dict) else None
        head = self.git._git(worktree, "rev-parse", "HEAD").strip()
        action, detail = service.decide(job, head_sha=head, commands=commands, target="attempt", target_id=attempt_id)
        if action == "collect":
            return "DONE", detail
        if action == "wait":
            return "CHECKING", None
        if action == "timeout":
            service.stop_attempt(attempt_id)
            return "TIMEOUT", None
        service.stop_attempt(attempt_id)       # a superseded job (if one is live here) stops; its late write fails the compare-and-set
        fresh = service.new_job(head_sha=head, commands=commands, target="attempt", target_id=attempt_id)
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE attempts SET verification_json=? WHERE attempt_id=?",
                (json.dumps({"status": "RUNNING", "started_at": started_at, "check_job": fresh}, sort_keys=True), attempt_id))
        service.submit(attempt_id, fresh, worktree, commands)
        return "CHECKING", None

    def advance_verifications(self) -> list[str]:
        """The tick's sweep (P6-02): every VERIFYING_CODE task whose evidence holds a check job is looked at again, so a finished job is collected and a lost one is re-run.
        PX-1i r3 (I8r3): so is one whose current attempt has RUNNING evidence with no check job yet and a FINALIZED_RESULT_VERIFICATION_STARTED row for its commit (the controller died between
        that start transaction and the job's first write); it restarts its job idempotently (``resuming`` writes no second start row and no second state change).  This sweep and
        ``verify_finalized_results`` are separate phases of the one maintenance cycle on one thread, so an in-flight start is never resumed twice.  A task without that row (the command line's own
        verify-attempt) is left alone.
        Returns the attempts that left VERIFYING_CODE.  An environment node's task is left to ``advance_environment_checks`` (P6-02 part 3b), which collects its job and continues the saga in one call.  A failure on one row is recorded and does not stop the others."""
        rows = self.db.query(
            """SELECT a.attempt_id,a.task_id,t.repository_id FROM attempts a JOIN tasks t ON t.task_id=a.task_id
                WHERE t.state='VERIFYING_CODE' AND a.attempt_number=t.current_attempt
                  AND (a.verification_json LIKE '%check_job%'
                       OR (a.verification_json LIKE '%"RUNNING"%' AND EXISTS (SELECT 1 FROM audit_events s WHERE s.attempt_id=a.attempt_id      -- (PX-1i r3, I8r3: a started verification
                             AND s.event_type='FINALIZED_RESULT_VERIFICATION_STARTED' AND s.commit_sha=a.result_commit_sha)))                     -- that never stored its check job)
                  AND NOT EXISTS (SELECT 1 FROM environment_execution_nodes e WHERE e.task_id=t.task_id)
                ORDER BY t.created_at""")
        advanced: list[str] = []
        for row in rows:
            try:
                result = self.verify_attempt(row["attempt_id"], checks="job")
                if result.get("outcome") == "CHECKING":
                    continue
                advanced.append(row["attempt_id"])
                if self._needs_automated_review(row["attempt_id"]):
                    self.continue_automated_pipeline(row["attempt_id"])
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("verify.collect_checks", row, exc)
        return advanced

    def _checks_for_depth(self, effective: Any, repository_id: str, required_checks: Sequence[str | CatalogCheck], *, environment_task: bool) -> list[str | CatalogCheck]:
        """The check set verification runs (FR-05 ``require_full_verification`` / ``minimum_verification``).

        STANDARD runs exactly the task's required checks.  FULL means: the task's required checks PLUS every check the policy's check catalog binds to this
        repository, all executed in the same sandbox and all required to pass, and the combined set must not be empty.  Catalog checks are returned as
        ``CatalogCheck`` values so the runner inspects the program just before each spawn; one replaces an equal task string, never the reverse (O9).
        Binding (contract 15.3): a bound entry binds iff its ``repository`` is this repository; an unbound entry whose owner (the id up to its last ``/``)
        contains ``/`` binds to exactly that owner; an unbound single-segment owner equal to this repository's id or its last segment blocks FULL with the rename.
        An environment task's checks are its immutable packet checks, so only the non-empty rule applies to it.
        """
        if effective.minimum_verification != "FULL":
            return list(required_checks)
        combined: list[str | CatalogCheck] = list(required_checks)
        catalog = self.policy_body.get("check_catalog") if isinstance(self.policy_body, dict) else None
        if not environment_task and isinstance(catalog, dict) and isinstance(catalog.get("checks"), dict):
            for check_id in sorted(catalog["checks"]):
                entry = catalog["checks"][check_id]
                if not isinstance(check_id, str) or "/" not in check_id or not isinstance(entry, dict):
                    continue
                verdict, words = owner_rule(check_id, entry, repository_id)
                if verdict == BLOCKED:
                    raise PolicyBlocked(f"FULL verification cannot tell which repository the catalog check {check_id!r} is for: {words}")
                if verdict != BINDS:
                    continue
                _digest, resolved = resolve_check_catalog(self.policy_body, [check_id])
                item = CatalogCheck(check_id, tuple(resolved[0]["argv"]))
                command = command_of(item)
                combined = [other for other in combined if other != command]      # a catalog check replaces an equal task string (O9)
                if all(command_of(other) != command for other in combined):
                    combined.append(item)
        if not combined:
            raise PolicyBlocked(
                "FULL verification is required by this repository's policy profile, but the task has no required checks and the check catalog binds none to "
                "this repository, so nothing could be verified. Add a required check to the task or a catalog check named <repository id>/<check> (with `forgecommand policy set check`, giving that name, then `--` and the program; or on the Admin page choose Policies > Checks > Add a check)."
            )
        return combined

    def _candidate_scan_evidence(self, effective: Any, worktree: Path, *, base_sha: str, candidate_sha: str, changed_files: list[str], stage: str) -> dict[str, Any]:
        """Deterministic secret and sensitive-content scans over the controller-owned candidate (FR-05); findings fail closed.

        ``require_secret_scan`` scans the candidate diff (``scan_candidate_diff``).  ``require_sensitive_content_scan`` scans that diff
        and the full text of every changed file in the worktree (``scan_publication``, which also refuses ``.env`` files and path escapes).
        Only rule names, paths, and line numbers are reported, never the matched text.  Returns evidence to merge into the verification
        record; empty when the policy asks for neither scan.
        """
        secret, sensitive = effective.flags["require_secret_scan"], effective.flags["require_sensitive_content_scan"]
        if not (secret or sensitive):
            return {}
        diff = self.git.review_diff_bytes(worktree, base_sha, candidate_sha)
        try:
            findings = scan_candidate_diff(changed_files, diff.decode("utf-8"), hostnames=sensitive)
        except UnicodeDecodeError as exc:
            raise PolicyBlocked(f"the {stage} secret scan cannot decode the controller's candidate diff, so the candidate is refused") from exc
        evidence: dict[str, Any] = {"secret_scan": {"sha256": hashlib.sha256(diff).hexdigest(), "findings": []}}
        if sensitive:
            findings = [*findings, *scan_publication(worktree, changed_files)]
            evidence["sensitive_content_scan"] = {"files": len(changed_files), "findings": []}
        if findings:
            rendered = ", ".join(sorted({f"{item.path}:{item.line}:{item.rule}" for item in findings}))[:600]
            raise PolicyBlocked(f"the {stage} scan required by the policy profile found sensitive content ({rendered}); the candidate is refused until it is removed")
        return evidence

    @staticmethod
    def _verification_evidence_status(verification_json: Any) -> str | None:
        try:
            evidence = json.loads(verification_json or "null")
        except (TypeError, json.JSONDecodeError):
            return None
        return str(evidence.get("status")) if isinstance(evidence, dict) and isinstance(evidence.get("status"), str) else None

    def _recover_interrupted_verification(self, states: tuple[str, ...]) -> list[str]:
        """Resume verification stranded by a restart, one attempt at a time (FR-29).

        RUNNING evidence on VERIFYING_CODE re-runs verification idempotently.  VERIFIED evidence (written by an
        older controller before the single-transaction fix) advances through the remaining edges and then
        ``_continue_post_verification``.  Nothing here trusts a worker claim or invents acceptance.
        """
        marks = ",".join("?" for _ in states)
        rows = self.db.query(
            f"""SELECT a.attempt_id,a.task_id,a.verification_json,t.state,t.repository_id
                  FROM attempts a JOIN tasks t ON t.task_id=a.task_id
                 WHERE t.state IN ({marks}) AND a.attempt_number=t.current_attempt AND a.verification_json IS NOT NULL
                 ORDER BY a.attempt_number,t.created_at""",
            states,
        )
        resumed: list[str] = []
        for row in rows:
            try:
                status = self._verification_evidence_status(row["verification_json"])
                state = TaskState(row["state"])
                if state == TaskState.VERIFYING_CODE and status == "RUNNING":
                    self.verify_attempt(row["attempt_id"], checks="job")       # P6-02: CHECKING means the checks run in the background; the tick's sweep collects them
                elif status == "VERIFIED" and state in {TaskState.VERIFYING_CODE, TaskState.CODE_VALID, TaskState.DOC_IMPACT_CHECK}:
                    if state != TaskState.DOC_IMPACT_CHECK:
                        with self.db.transaction() as connection:
                            current = connection.execute("SELECT state FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
                            edges = [TaskState.CODE_VALID, TaskState.DOC_IMPACT_CHECK]
                            if current is not None and TaskState(current["state"]) == TaskState.CODE_VALID:
                                edges = edges[1:]
                            elif current is None or TaskState(current["state"]) != TaskState.VERIFYING_CODE:
                                continue
                            for edge in edges:
                                self._transition_in_transaction(
                                    connection, row["task_id"], edge, actor="controller",
                                    reason="restart reconciliation resumed verified code evidence",
                                )
                    self._continue_post_verification(row["attempt_id"])
                else:
                    continue
                resumed.append(row["attempt_id"])
            except Exception as exc:
                self.record_row_fault("recover.interrupted_verification", row, exc)
        return resumed

    def _continue_post_verification(self, attempt_id: str) -> dict[str, Any]:
        """Advance a verified documentation checkpoint from durable evidence.

        This is shared by direct verification and recovery.  It deliberately
        neither inspects the candidate worktree nor reruns deterministic
        checks, so a restart cannot invent fresh verification evidence.
        """
        rows = self.db.query(
            """SELECT a.attempt_id,a.task_id,a.verification_json,t.state,t.documentation_policy
                 FROM attempts a JOIN tasks t ON t.task_id=a.task_id
                WHERE a.attempt_id=?""",
            (attempt_id,),
        )
        if not rows:
            raise ConductorError(f"unknown or unowned attempt: {attempt_id}")
        row = rows[0]
        if row["state"] != TaskState.DOC_IMPACT_CHECK:
            raise ConductorError(f"attempt task is not DOC_IMPACT_CHECK: {row['state']}")
        try:
            verification = json.loads(row["verification_json"] or "null")
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("post-verification continuation lacks durable verification evidence") from exc
        if not isinstance(verification, dict) or verification.get("status") != "VERIFIED":
            raise ConductorError("post-verification continuation requires VERIFIED evidence")
        actual_files, checks = verification.get("changed_files"), verification.get("checks")
        if (
            not isinstance(actual_files, list)
            or not all(isinstance(path, str) and path for path in actual_files)
            or not isinstance(checks, list)
        ):
            raise ConductorError("post-verification continuation evidence is malformed")

        impact = documentation_impact(actual_files)
        docs_required = row["documentation_policy"] == "required" or (
            row["documentation_policy"] == "auto" and impact != "DOC_NONE"
        )
        docs_note: str | None = None
        if docs_required and row["documentation_policy"] == "auto" and not self._documentation_runtime_available(attempt_id):
            # P8-01: nothing here can run a documentation job, so entering DOCUMENTING would strand the task.  Record the skip (same job id, so a
            # restart replays it) and carry on to review or integration with a plain note.
            docs_note = _documentation_skip_note(impact)
            self._record_documentation_skipped(row, attempt_id, impact, docs_note)
            docs_required = False
        if docs_required:
            documentation_job_id = f"docs-{attempt_id}"
            targets = ["README.md", "docs/**", "CHANGELOG.md"]
            with self.db.transaction() as connection:
                existing = connection.execute(
                    """SELECT task_id,attempt_id,impact,targets_json FROM documentation_jobs
                         WHERE documentation_job_id=?""",
                    (documentation_job_id,),
                ).fetchone()
                if existing is None:
                    connection.execute(
                        """INSERT INTO documentation_jobs(documentation_job_id,task_id,attempt_id,impact,targets_json,status,created_at)
                           VALUES(?,?,?,?,?,'QUEUED',?)""",
                        (documentation_job_id, row["task_id"], attempt_id, impact, json.dumps(targets), utc_now()),
                    )
                elif (
                    existing["task_id"] != row["task_id"]
                    or existing["attempt_id"] != attempt_id
                    or existing["impact"] != impact
                    or existing["targets_json"] != json.dumps(targets)
                ):
                    raise ConductorError("documentation job evidence conflicts with verified attempt")
            self.transition(row["task_id"], TaskState.DOCUMENTING, actor="controller", reason=f"documentation gate requires {impact}")
            outcome = "DOCUMENTING"
        elif actual_files and self._needs_automated_review(attempt_id):
            # No run-owned changed candidate may reach integration before an
            # independent reviewer has passed it or escalated to a human.
            self.transition(row["task_id"], TaskState.AUTOMATED_REVIEW, actor="controller", reason="verified run-owned candidate awaits independent automated review")
            outcome = "AUTOMATED_REVIEW"
        else:
            self.transition(row["task_id"], TaskState.READY_FOR_INTEGRATION, actor="controller", reason="documentation policy satisfied")
            outcome = "READY_FOR_INTEGRATION"
        return {
            "outcome": outcome,
            "attempt_id": attempt_id,
            "changed_files": actual_files,
            "documentation_impact": impact,
            "documentation_note": docs_note,
            "checks": checks,
        }

    def _documentation_runtime_available(self, attempt_id: str) -> bool:
        """True when a documentation job for this attempt could be dispatched: the original worker's pane identity is recorded, the attempt
        belongs to this host, and the optional pane runtime is on.  The gate and ``dispatch_documentation`` both use this, so they cannot disagree."""
        rows = self.db.query(
            """SELECT w.herdr_workspace_id,w.herdr_pane_id,COALESCE(wk.machine_id,'local') machine_id
                 FROM worktrees w LEFT JOIN workers wk ON wk.worker_id=w.worker_id WHERE w.attempt_id=?""",
            (attempt_id,),
        )
        return bool(rows) and self._runtime_row_available(rows[0])

    def _runtime_row_available(self, row: Any) -> bool:
        return bool(row["herdr_pane_id"] and row["herdr_workspace_id"] and row["machine_id"] == LOCAL_MACHINE_ID and self.herdr is not None)

    def _record_documentation_skipped(self, row: Any, attempt_id: str, impact: str, reason: str) -> bool:
        """Record the skip: a new SKIPPED job, or a still-QUEUED one (an install from before P8-01) closed as SKIPPED, with one audit event.
        Returns True when it changed anything; a replay, or a job already running or finished, is left alone."""
        documentation_job_id = f"docs-{attempt_id}"
        targets = json.dumps(["README.md", "docs/**", "CHANGELOG.md"])
        with self.db.transaction() as connection:
            existing = connection.execute(
                "SELECT task_id,attempt_id,impact,targets_json,status FROM documentation_jobs WHERE documentation_job_id=?",
                (documentation_job_id,),
            ).fetchone()
            now = utc_now()
            if existing is None:
                connection.execute(
                    """INSERT INTO documentation_jobs(documentation_job_id,task_id,attempt_id,impact,targets_json,status,created_at,completed_at)
                       VALUES(?,?,?,?,?,'SKIPPED',?,?)""",
                    (documentation_job_id, row["task_id"], attempt_id, impact, targets, now, now),
                )
            elif (existing["task_id"] != row["task_id"] or existing["attempt_id"] != attempt_id
                  or existing["impact"] != impact or existing["targets_json"] != targets):
                raise ConductorError("documentation job evidence conflicts with verified attempt")
            elif existing["status"] == "QUEUED":
                connection.execute(
                    "UPDATE documentation_jobs SET status='SKIPPED',completed_at=? WHERE documentation_job_id=? AND status='QUEUED'",
                    (now, documentation_job_id),
                )
            else:
                return False
            self.db.audit(
                connection, actor="controller", event_type="DOCUMENTATION_SKIPPED", reason=reason,
                controller_version=__version__, policy_version=self.policy.version,
                task_id=row["task_id"], attempt_id=attempt_id,
                details={"documentation_job_id": documentation_job_id, "impact": impact},
            )
            return True

    def _skip_stranded_documentation(self) -> list[str]:
        """P8-01 residual: a task already in DOCUMENTING whose queued documentation job no runtime here can run (an install upgraded from before
        the skip) gets the same treatment as a new task: the job is SKIPPED with an audit event and the task continues to review or integration.
        Running, verified, or failed jobs and ``required`` documentation are never touched.  Idempotent."""
        rows = self.db.query(
            # SKIPPED too: a restart between closing the job and moving the task must not strand it again.
            """SELECT t.task_id,t.repository_id,a.attempt_id,a.verification_json,d.impact,d.status
                 FROM tasks t JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt
                 JOIN documentation_jobs d ON d.documentation_job_id='docs-' || a.attempt_id
                WHERE t.state=? AND d.status IN ('QUEUED','SKIPPED') AND t.documentation_policy='auto' ORDER BY t.created_at""",
            (TaskState.DOCUMENTING,),
        )
        continued: list[str] = []
        for row in rows:
            try:
                attempt_id = row["attempt_id"]
                if row["status"] == "QUEUED" and self._documentation_runtime_available(attempt_id):
                    continue
                try:
                    verification = json.loads(row["verification_json"] or "null")
                except (TypeError, json.JSONDecodeError):
                    verification = None
                changed = verification.get("changed_files") if isinstance(verification, dict) else None
                if row["status"] == "QUEUED" and not self._record_documentation_skipped(row, attempt_id, row["impact"], _documentation_skip_note(row["impact"])):
                    continue
                if changed and self._needs_automated_review(attempt_id):
                    self.transition(row["task_id"], TaskState.AUTOMATED_REVIEW, actor="controller",
                                    reason="documentation skipped (no runtime can run it); verified run-owned candidate awaits independent automated review")
                else:
                    self.transition(row["task_id"], TaskState.READY_FOR_INTEGRATION, actor="controller",
                                    reason="documentation skipped (no runtime can run it); documentation policy satisfied")
                continued.append(row["task_id"])
            except Exception as exc:  # noqa: BLE001 - one row's fault is recorded and the others still continue
                self.record_row_fault("recover.stranded_documentation", row, exc)
        return continued

    def dispatch_documentation(self, documentation_job_id: str) -> dict[str, Any]:
        rows = self.db.query(
            """SELECT d.*,t.objective,t.state,t.repository_id,a.base_sha,
                      a.result_commit_sha implementation_sha,a.result_packet_json,
                      w.worktree_path,w.herdr_workspace_id,w.herdr_pane_id,COALESCE(wk.machine_id,'local') machine_id
               FROM documentation_jobs d JOIN tasks t ON t.task_id=d.task_id
               JOIN attempts a ON a.attempt_id=d.attempt_id
               JOIN worktrees w ON w.attempt_id=d.attempt_id
               LEFT JOIN workers wk ON wk.worker_id=w.worker_id
               WHERE d.documentation_job_id=?""",
            (documentation_job_id,),
        )
        if not rows:
            raise ConductorError(f"unknown documentation job: {documentation_job_id}")
        row = rows[0]
        if row["machine_id"] != LOCAL_MACHINE_ID:
            # Pane and worktree lookups are host-local; a remote machine's
            # worker is never addressed through this controller's panes.
            raise ConductorError(
                "documentation runs on the controller host only; this attempt belongs to a remote machine, "
                "so no local pane was contacted"
            )
        if row["status"] == "RUNNING":
            return {
                "documentation_job_id": documentation_job_id,
                "task_id": row["task_id"],
                "attempt_id": row["attempt_id"],
                "worker_pane_id": row["herdr_pane_id"],
                "worker_workspace_id": row["herdr_workspace_id"],
                "status": "RUNNING",
                "idempotent_replay": True,
            }
        with self.db.transaction(immediate=False) as hold_connection:
            task_holds.refuse_if_held(hold_connection, str(row["task_id"]))      # FC-22.3: a hold means no new worker starts for the task; the job stays QUEUED (no failure is recorded) and is dispatched after the release
        if row["state"] != TaskState.DOCUMENTING or row["status"] != "QUEUED":
            raise ConductorError(
                f"documentation job is not dispatchable: task={row['state']} job={row['status']}"
            )
        if not row["herdr_pane_id"] or not row["herdr_workspace_id"]:
            raise ConductorError("original documentation worker runtime identity is unavailable")
        if not self._runtime_row_available(row):   # the same test the gate uses (machine already checked above, so this is the optional runtime being off)
            raise ConductorError("This documentation job needs the optional pane-based runtime its original worker used, which is off, so it was not dispatched. Turn it on in the controller "
                                 "configuration (legacy_pane_runtime) or cancel the task.")
        if not self.herdr.health().get("healthy"):
            raise ConductorError("Herdr named session is unavailable; documentation dispatch refused")

        worktree = Path(row["worktree_path"])
        targets = json.loads(row["targets_json"])
        result = json.loads(row["result_packet_json"] or "{}")
        relevant_docs = [
            path for path in self.git.tracked_files(worktree)
            if any(scope_matches(path, pattern) for pattern in targets)
        ]
        implementation_diff = self.git.diff_text(worktree, row["base_sha"], row["implementation_sha"])
        if len(implementation_diff) > 12000:
            implementation_diff = implementation_diff[:12000] + "\n[diff truncated at 12000 characters]"
        verification_evidence = {
            "changed_files": result.get("changed_files", []),
            "tests_run": result.get("tests_run", []),
            "test_results": result.get("test_results", {}),
            "checks_run": result.get("checks_run", []),
            "check_results": result.get("check_results", {}),
        }
        prompt = "\n".join([
            "Execute the bounded documentation phase for the controller-owned task below.",
            f"Original task objective: {row['objective']}",
            f"Verified implementation commit: {row['implementation_sha']}",
            f"Verified implementation changed files/interfaces: {json.dumps(result.get('changed_files', []), sort_keys=True)}",
            "Verified implementation diff:",
            "```diff",
            implementation_diff or "(no textual diff)",
            "```",
            f"Verification evidence: {json.dumps(verification_evidence, sort_keys=True)}",
            f"Relevant existing documentation paths: {json.dumps(relevant_docs)}",
            f"Required documentation targets: {json.dumps(targets)}",
            "Document the implementation exactly as it exists in the verified code. Do not document planned, speculative, inferred, or unimplemented behavior.",
            "Modify only required documentation targets. Do not alter implementation files, use remote Git operations, or rewrite the verified implementation commit.",
            "Validate UTF-8 and relative links, commit the documentation changes on the current candidate branch, and report the exact resulting commit SHA.",
        ])
        self.herdr.prompt_agent(row["herdr_pane_id"], prompt)
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE documentation_jobs SET status='RUNNING' WHERE documentation_job_id=? AND status='QUEUED'",
                (documentation_job_id,),
            )
            self.db.audit(
                connection, actor="controller", event_type="DOCUMENTATION_WORKER_DISPATCHED",
                reason="bounded documentation phase sent to original verified worker",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=row["repository_id"], task_id=row["task_id"],
                attempt_id=row["attempt_id"], commit_sha=row["implementation_sha"],
                details={
                    "documentation_job_id": documentation_job_id,
                    "worker_workspace_id": row["herdr_workspace_id"],
                    "worker_pane_id": row["herdr_pane_id"],
                    "targets": targets,
                    "relevant_documentation": relevant_docs,
                },
            )
        return {
            "documentation_job_id": documentation_job_id,
            "task_id": row["task_id"],
            "attempt_id": row["attempt_id"],
            "implementation_sha": row["implementation_sha"],
            "worker_pane_id": row["herdr_pane_id"],
            "worker_workspace_id": row["herdr_workspace_id"],
            "status": "RUNNING",
            "idempotent_replay": False,
        }

    def verify_documentation(self, documentation_job_id: str, result_commit_sha: str) -> dict[str, Any]:
        rows = self.db.query(
            """SELECT d.*,a.result_commit_sha implementation_sha,t.state,t.repository_id,w.worktree_path
               FROM documentation_jobs d JOIN attempts a ON a.attempt_id=d.attempt_id
               JOIN tasks t ON t.task_id=d.task_id JOIN worktrees w ON w.attempt_id=d.attempt_id
               WHERE d.documentation_job_id=?""",
            (documentation_job_id,),
        )
        if not rows:
            raise ConductorError(f"unknown documentation job: {documentation_job_id}")
        row = rows[0]
        require_full_commit_sha(result_commit_sha, "documentation candidate")
        if row["status"] == "VERIFIED" and row["result_commit_sha"] == result_commit_sha:
            return {
                "documentation_job_id": documentation_job_id,
                "outcome": "READY_FOR_INTEGRATION",
                "result_commit_sha": result_commit_sha,
                "idempotent_replay": True,
            }
        if row["state"] != TaskState.DOCUMENTING or row["status"] not in {"QUEUED", "RUNNING"}:
            raise ConductorError(
                f"documentation job is not verifiable: task={row['state']} job={row['status']}"
            )
        self.transition(
            row["task_id"], TaskState.VERIFYING_DOCS,
            actor="controller", reason="documentation candidate submitted for verification",
        )
        worktree = Path(row["worktree_path"])
        targets = json.loads(row["targets_json"])
        try:
            candidate = self.git.validate_candidate(
                worktree, row["implementation_sha"], result_commit_sha, targets,
            )
            changed_files = list(candidate.changed_files)
            if not changed_files:
                raise ConductorError("documentation-required task produced no documentation changes")
            errors = verify_documentation_files(worktree, changed_files)
            if errors:
                raise ConductorError("; ".join(errors))
        except Exception as exc:
            with self.db.transaction() as connection:
                connection.execute(
                    "UPDATE documentation_jobs SET status='FAILED',completed_at=?,verification_json=? "
                    "WHERE documentation_job_id=?",
                    (utc_now(), json.dumps({"errors": [str(exc)]}, sort_keys=True), documentation_job_id),
                )
            self.transition(
                row["task_id"], TaskState.REWORK,
                actor="controller", reason=f"documentation verification failed: {exc}",
            )
            return {"documentation_job_id": documentation_job_id, "outcome": "REWORK", "reason": str(exc)}

        evidence = {"changed_files": changed_files, "checks": ["UTF-8", "relative-link-existence"]}
        with self.db.transaction() as connection:
            connection.execute(
                """UPDATE documentation_jobs SET status='VERIFIED',result_commit_sha=?,completed_at=?,
                   verification_json=? WHERE documentation_job_id=?""",
                (result_commit_sha, utc_now(), json.dumps(evidence, sort_keys=True), documentation_job_id),
            )
            connection.execute(
                "UPDATE branches SET head_sha=?,state='VERIFIED_WITH_DOCS' WHERE attempt_id=?",
                (result_commit_sha, row["attempt_id"]),
            )
            self.db.audit(
                connection, actor="controller", event_type="DOCUMENTATION_VERIFIED",
                reason="documentation files and relative links passed deterministic verification",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                commit_sha=result_commit_sha, details=evidence,
            )
        if self._needs_automated_review(row["attempt_id"]):
            self.transition(
                row["task_id"], TaskState.AUTOMATED_REVIEW,
                actor="controller", reason="documentation verification passed; independent review required",
            )
            outcome = "AUTOMATED_REVIEW"
        else:
            self.transition(
                row["task_id"], TaskState.READY_FOR_INTEGRATION,
                actor="controller", reason="documentation verification passed",
            )
            outcome = "READY_FOR_INTEGRATION"
        return {
            "documentation_job_id": documentation_job_id,
            "outcome": outcome,
            "result_commit_sha": result_commit_sha,
            "changed_files": changed_files,
            "idempotent_replay": False,
        }
