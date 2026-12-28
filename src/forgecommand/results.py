"""Result artifact validation, ingestion, and candidate finalization (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import fcntl
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from . import __version__
from . import end_check
from . import model_change as mc
from .database import utc_now
from .endpoint_hold import set_hold
from .errors import ConductorError, PacketValidationError
from .failures import FailureClass
from .gitops import require_full_commit_sha
from .packets import RESULT_CONTROLLER_FILLED, RESULT_STRICT_BINDING, validate_result_packet
from .runtime.acp import sha256 as acp_sha256
from .scope import is_canonical_repo_path
from .states import TaskState, validate_transition


def _bounded_value(value: Any) -> str:
    """Render one worker/template value for audit evidence, capped at 200 characters."""
    try:
        text = json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = repr(value)
    return text if len(text) <= 200 else text[:197] + "..."


class ResultsMixin:
    def _reject_or_defer_result(self, phase: str, row: Any, exc: Exception, **reject: Any) -> bool:
        """Settle an error raised while ingesting or verifying a worker's result.  Returns True when the result was rejected.

        Only the result's own fault rejects it and spends the attempt: a ``PacketValidationError`` or another ``ConductorError`` raised about
        the result.  A controller-side fault (``sqlite3.Error``, ``OSError``, ``subprocess.TimeoutExpired`` and anything else) is recorded as a
        phase fault and the result is left where it is, so the next tick tries again, as ``advance_verifications`` does."""
        if isinstance(exc, ConductorError):
            self._reject_result_artifact(row, exc, **reject)
            return True
        self.record_row_fault(phase, row, exc)
        return False

    def _reject_result_artifact(self, row: Any, exc: Exception, *, start_audit: Callable[[Any], None] | None = None) -> None:
        acp_ownership_released = (
            row["runtime_kind"] != "omp-acp"
            or self._acp_runtime_shutdown_proven(row["attempt_id"], require_normal_exit=False)
        )
        # F-085: once the candidate passed verification, a failure in the controller's own review pipeline is not a rejected worker result.
        if self._escalate_after_controller_failure(row, exc, ownership_released=acp_ownership_released):
            return
        with self.db.transaction() as connection:
            lease = connection.execute(
                "SELECT state FROM leases WHERE lease_id=?", (row["lease_id"],)
            ).fetchone()
            if lease and lease["state"] == "ACTIVE" and acp_ownership_released:
                connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=?", (row["lease_id"],))
            connection.execute(
                "UPDATE workers SET state='FAILED',last_seen=? WHERE worker_id=?",
                (utc_now(), row["worker_id"]),
            )
            connection.execute(
                "UPDATE worktrees SET state='RESULT_REJECTED' WHERE attempt_id=?", (row["attempt_id"],)
            )
            connection.execute(
                "UPDATE attempts SET status='RESULT_REJECTED' WHERE attempt_id=?", (row["attempt_id"],)
            )
            if acp_ownership_released:
                connection.execute(
                    "UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'",
                    (utc_now(), row["attempt_id"]),
                )
            task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            reworked = False
            if task and TaskState(task["state"]) in {
                TaskState.LEASED, TaskState.RUNNING, TaskState.RESULT_PENDING, TaskState.VERIFYING_CODE,
            }:
                validate_transition(TaskState(task["state"]), TaskState.REWORK)
                connection.execute(
                    "UPDATE tasks SET state=?,updated_at=? WHERE task_id=?",
                    (TaskState.REWORK, utc_now(), row["task_id"]),
                )
                reworked = True
            if start_audit is not None:      # PX-1i r2 (S3): the start record of a finalized result's verification, in this same transaction (both or neither)
                start_audit(connection)
            rejected_audit_id = self.db.audit(
                connection, actor="controller", event_type="RESULT_REJECTED",
                reason=f"structured result rejected: {exc}",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=row["repository_id"], task_id=row["task_id"],
                attempt_id=row["attempt_id"], details={
                    "result_path": row["result_path"],
                    "acp_ownership_released": acp_ownership_released,
                },
            )
            if reworked:
                self._append_presentation_event(
                    connection, category="FAILURE", condition="FAILED_CHECK", source_kind="TASK_STATE",
                    source_id=str(rejected_audit_id), repository_id=row["repository_id"], task_id=row["task_id"],
                    attempt_id=row["attempt_id"],
                )
        self.record_failure(
            task_id=row["task_id"], attempt_id=row["attempt_id"],
            failure_class=(
                FailureClass.MALFORMED_RESULT
                if isinstance(exc, PacketValidationError)
                else FailureClass.FAILED_DETERMINISTIC_CHECK
            ),
            reason=str(exc),
        )

    def _open_bound_result_packet(self, path: str | Path, expected_path: str) -> int:
        """Open the exact controller-owned result file without symlink traversal."""
        try:
            supplied = os.fspath(path)
        except TypeError as exc:
            raise PacketValidationError("ResultPacket path is invalid") from exc
        if not isinstance(supplied, str) or supplied != expected_path:
            raise PacketValidationError("ResultPacket path does not match the controller-owned attempt path")
        expected = Path(expected_path)
        try:
            relative = expected.relative_to(self.settings.results_dir)
        except ValueError as exc:
            raise ConductorError("attempt ResultPacket path is outside controller-owned result storage") from exc
        if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
            raise ConductorError("attempt ResultPacket path is malformed")
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory_fd: int | None = None
        file_fd: int | None = None
        try:
            directory_fd = os.open(self.settings.results_dir, directory_flags)
            for component in relative.parts[:-1]:
                next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
            file_fd = os.open(relative.parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
            details = os.fstat(file_fd)
            if not stat.S_ISREG(details.st_mode):
                os.close(file_fd)
                file_fd = None
                raise PacketValidationError("controller-owned ResultPacket must be a regular file")
            opened_file_fd, file_fd = file_fd, None
            return opened_file_fd
        except OSError as exc:
            raise PacketValidationError("controller-owned ResultPacket path is unavailable or unsafe") from exc
        finally:
            if file_fd is not None:
                os.close(file_fd)
            if directory_fd is not None:
                os.close(directory_fd)

    def _load_bound_result_packet(self, path: str | Path, expected_path: str) -> dict[str, Any]:
        """Read one ResultPacket from its verified controller-owned descriptor."""
        file_fd = self._open_bound_result_packet(path, expected_path)
        try:
            with os.fdopen(file_fd, "r", encoding="utf-8") as stream:
                result = json.load(stream)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PacketValidationError("ResultPacket is not valid JSON") from exc
        if not isinstance(result, dict):
            raise PacketValidationError("ResultPacket must be a JSON object")
        return result

    def _bound_result_path(self, path: str | Path, expected_path: str) -> Path:
        """Validate the exact result location while preserving malformed evidence."""
        file_fd = self._open_bound_result_packet(path, expected_path)
        os.close(file_fd)
        return Path(expected_path)

    @staticmethod
    def _validate_result_dispatch_binding(
        connection: Any, attempt: Any, result: dict[str, Any], *, normalize: bool = True,
    ) -> list[dict[str, str]]:
        """Bind ResultPacket identity to the immutable worker dispatch record.

        Identity fields must match the controller-owned template exactly.  The
        descriptive controller-filled fields (``RESULT_CONTROLLER_FILLED``) are
        replaced in ``result`` with the template values when the worker's copy
        is missing or differs; the replacements are returned (bounded) so the
        caller can audit them.  ``normalize=False`` keeps every field strict
        for already-retained evidence.
        """
        bindings = connection.execute(
            """SELECT l.worker_id,w.model_identity FROM leases l
               JOIN workers w ON w.worker_id=l.worker_id WHERE l.attempt_id=?""",
            (attempt["attempt_id"],),
        ).fetchall()
        if len(bindings) != 1:
            raise ConductorError("attempt has no unique durable worker binding")
        worker_id, model_identity = bindings[0]["worker_id"], bindings[0]["model_identity"]
        try:
            template = json.loads(attempt["task_packet_json"])["result_template"]
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ConductorError("attempt has no valid immutable result template") from exc
        if any(field not in template for field in RESULT_STRICT_BINDING + RESULT_CONTROLLER_FILLED):
            raise ConductorError("attempt has incomplete immutable result template")
        if template.get("worker_identity") != worker_id or template.get("model_identity") != model_identity:
            raise ConductorError("durable worker record conflicts with immutable result template")
        if any(result.get(field) != template[field] for field in RESULT_STRICT_BINDING):
            raise PacketValidationError("ResultPacket immutable fields do not match its controller-owned template")
        replaced: list[dict[str, str]] = []
        for field in RESULT_CONTROLLER_FILLED:
            if field in result and result[field] == template[field]:
                continue
            if not normalize:
                raise PacketValidationError("ResultPacket immutable fields do not match its controller-owned template")
            replaced.append({
                "field": field,
                "worker_value": _bounded_value(result[field]) if field in result else "<missing>",
                "template_value": _bounded_value(template[field]),
            })
            result[field] = json.loads(json.dumps(template[field]))
        return replaced

    def _audit_result_normalization(
        self, connection: Any, result: dict[str, Any], replaced: list[dict[str, str]], *, repository_id: str | None,
    ) -> None:
        """Record one bounded event naming each controller-filled field that was replaced."""
        if not replaced:
            return
        self.db.audit(
            connection, actor="controller", event_type="RESULT_FIELDS_NORMALIZED",
            reason="the worker's copy of controller-filled ResultPacket fields differed; the controller's template values were recorded",
            controller_version=__version__, policy_version=self.policy.version,
            repository_id=repository_id, task_id=result["task_id"], attempt_id=result["attempt_id"],
            details={"fields": replaced},
        )

    def _capture_cancel_requested_result(self, row: Any) -> str:
        """Preserve a race-winning ResultPacket without revoking cancellation.

        A cancellation request is authoritative for lifecycle state, but an
        atomically published result that arrived first remains audit evidence.
        It is fully schema/identity checked and retained without being allowed
        to enter verification or acceptance after the operator's cancellation.
        """
        result = self._load_bound_result_packet(row["result_path"], row["result_path"])
        validate_result_packet(result)
        with self.db.transaction() as connection:
            attempt = connection.execute(
                "SELECT * FROM attempts WHERE attempt_id=?", (row["attempt_id"],)
            ).fetchone()
            task = connection.execute(
                "SELECT state,repository_id FROM tasks WHERE task_id=?", (row["task_id"],)
            ).fetchone()
            if attempt is None or task is None or task["state"] != TaskState.CANCEL_REQUESTED:
                raise ConductorError("canceled result cannot be captured outside cancellation reconciliation")
            for key in ("task_id", "attempt_id", "dispatch_id", "base_sha"):
                if result[key] != attempt[key]:
                    raise ConductorError(f"canceled result {key} does not match immutable attempt record")
            replaced = self._validate_result_dispatch_binding(connection, attempt, result)
            self._require_result_commit_sha_shape(result)
            if attempt["result_packet_json"]:
                if json.loads(attempt["result_packet_json"]) == result:
                    return "duplicate-identical"
                raise ConductorError("conflicting canceled ResultPacket")
            self._audit_result_normalization(connection, result, replaced, repository_id=task["repository_id"])
            connection.execute(
                """UPDATE attempts SET result_packet_json=?,result_commit_sha=?,status=?,completed_at=?
                   WHERE attempt_id=?""",
                (json.dumps(result, sort_keys=True), result["result_commit_sha"],
                 "CANCELED_RESULT_EVIDENCE", result["completed_at"], row["attempt_id"]),
            )
            self.db.audit(
                connection, actor=result["worker_identity"], event_type="CANCELED_RESULT_CAPTURED",
                reason="result-first restart reconciliation retained validated evidence after cancellation request",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=task["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                commit_sha=result["result_commit_sha"], details={"status": result["status"], "accepted": False},
            )
        return "captured"

    @staticmethod
    def _require_result_commit_sha_shape(result: dict[str, Any]) -> None:
        """A worker may report no commit (empty) or one full lowercase hex SHA, never a movable name."""
        value = result.get("result_commit_sha")
        if value != "":
            require_full_commit_sha(value, "ResultPacket result_commit_sha")

    @staticmethod
    def _awaits_controller_candidate_finalization(row: Any) -> bool:
        """Return whether a changed ACP result needs its controller commit.

        ACP workers are deliberately forbidden to mint a candidate commit.  A
        changed ``SUCCESS`` packet therefore retains the immutable worker
        snapshot with an empty/base SHA until the explicit controller-owned
        finalization step records the candidate SHA on the attempt.  This is
        not an error or a reason to rework the task.
        """
        try:
            result = json.loads(row["result_packet_json"] or "null")
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(result, dict) or result.get("status") != "SUCCESS":
            return False
        raw_sha = result.get("result_commit_sha")
        recorded_sha = row["result_commit_sha"]
        return bool(
            result.get("changed_files")
            and raw_sha in {"", row["base_sha"]}
            and recorded_sha in {"", row["base_sha"]}
        )

    def ingest_result(self, path: str | Path) -> str:
        try:
            supplied_path = os.fspath(path)
        except TypeError as exc:
            raise PacketValidationError("ResultPacket path is invalid") from exc
        if not isinstance(supplied_path, str):
            raise PacketValidationError("ResultPacket path is invalid")
        path_rows = self.db.query(
            "SELECT attempt_id,result_path FROM attempts WHERE result_path=?", (supplied_path,)
        )
        if len(path_rows) != 1:
            raise PacketValidationError("ResultPacket path is not owned by exactly one controller attempt")
        result = self._load_bound_result_packet(supplied_path, path_rows[0]["result_path"])
        validate_result_packet(result)
        checked = self._observe_end_check(result["attempt_id"])      # FC-43b1: the endpoint is read before, and outside, the ingestion transaction
        with self.db.transaction() as connection:
            attempt = connection.execute("SELECT * FROM attempts WHERE attempt_id=?", (result["attempt_id"],)).fetchone()
            if attempt is None:
                raise ConductorError("result references unknown attempt")
            self._bound_result_path(path, attempt["result_path"])
            for key in ("task_id", "dispatch_id", "base_sha"):
                if result[key] != attempt[key]:
                    raise ConductorError(f"result {key} does not match immutable attempt record")
            replaced = self._validate_result_dispatch_binding(connection, attempt, result)
            self._require_result_commit_sha_shape(result)
            if attempt["result_packet_json"]:
                existing = json.loads(attempt["result_packet_json"])
                if existing == result:
                    return "duplicate-identical"
                raise ConductorError("conflicting duplicate result")
            prior_attempt_status = attempt["status"]
            connection.execute(
                "UPDATE attempts SET result_packet_json=?,result_commit_sha=?,status=?,completed_at=? WHERE attempt_id=?",
                (json.dumps(result, sort_keys=True), result["result_commit_sha"], result["status"], result["completed_at"], result["attempt_id"]),
            )
            task = connection.execute(
                "SELECT state,repository_id,current_attempt FROM tasks WHERE task_id=?",
                (result["task_id"],),
            ).fetchone()
            if task["state"] == TaskState.LEASED:
                validate_transition(TaskState.LEASED, TaskState.RUNNING)
                connection.execute(
                    "UPDATE tasks SET state=?,updated_at=? WHERE task_id=?",
                    (TaskState.RUNNING, utc_now(), result["task_id"]),
                )
                self.db.audit(
                    connection, actor="controller", event_type="TASK_STATE_CHANGED",
                    reason="result reconciliation confirmed worker progress after controller interruption",
                    controller_version=__version__, policy_version=self.policy.version,
                    repository_id=task["repository_id"], task_id=result["task_id"],
                    attempt_id=result["attempt_id"],
                    details={"from": TaskState.LEASED, "to": TaskState.RUNNING},
                )
                task = connection.execute(
                    "SELECT state,repository_id,current_attempt FROM tasks WHERE task_id=?",
                    (result["task_id"],),
                ).fetchone()
            late_result = task["state"] == TaskState.STALLED
            # FR-36: a result may only advance the task when it belongs to the task's current attempt, in every state.
            if attempt["attempt_number"] != task["current_attempt"]:
                raise ConductorError("result does not belong to the task's current attempt")
            if late_result and prior_attempt_status not in {"LEASE_EXPIRED", "MISSING_RESULT", "STALLED"}:
                raise ConductorError("late result does not belong to the latest recoverable attempt")
            if task["state"] not in {TaskState.RUNNING, TaskState.STALLED}:
                raise ConductorError(f"result arrived while task state is {task['state']}; reconciliation required")
            validate_transition(TaskState(task["state"]), TaskState.RESULT_PENDING)
            connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.RESULT_PENDING, utc_now(), result["task_id"]))
            runtime = connection.execute(
                "SELECT state FROM runtime_runs WHERE attempt_id=? AND runtime_kind='omp-acp' AND machine_id='local'",
                (result["attempt_id"],),
            ).fetchone()
            runner_is_live = runtime is not None
            connection.execute(
                "UPDATE workers SET state='RESULT_PENDING',last_seen=? WHERE worker_id IN "
                "(SELECT worker_id FROM leases WHERE attempt_id=?)",
                (utc_now(), result["attempt_id"]),
            )
            if not runner_is_live:
                connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (result["attempt_id"],))
                connection.execute(
                    "UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'",
                    (utc_now(), result["attempt_id"]),
                )
            self._audit_result_normalization(connection, result, replaced, repository_id=task["repository_id"])
            self.db.audit(
                connection, actor=result["worker_identity"],
                event_type="LATE_RESULT_RECOVERED" if late_result else "RESULT_INGESTED",
                reason=(
                    "latest expired attempt published a valid structured result before any retry"
                    if late_result else "structured result accepted for verification"
                ),
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=task["repository_id"], task_id=result["task_id"], attempt_id=result["attempt_id"],
                commit_sha=result["result_commit_sha"], details={"status": result["status"], "runner_still_live": runner_is_live},
            )
            self._settle_end_check(connection, checked, task_id=result["task_id"], repository_id=task["repository_id"])
        return "accepted"

    # ------------------------------------------------------------------ FC-43b1: the end check
    def _observe_end_check(self, attempt_id: str) -> end_check.EndCheck | None:
        """Read the endpoint the attempt ran on (outside any transaction) when the attempt still has a PENDING end check; ``None`` otherwise."""
        seams = getattr(self, "end_check_seams", None) or mc.default_seams()      # (tests install their own seams; production reads the real sources)
        return end_check.observe_end_check(self.db, self.settings, attempt_id, seams)

    def _settle_end_check(self, connection: Any, checked: end_check.EndCheck | None, *, task_id: str, repository_id: str) -> bool:
        """Settle the attempt's end check in the transaction that records its result.  True when the task was sent back for another attempt.

        The row is settled by compare-and-set, so a replay or a duplicate does nothing more.  On CHANGED the endpoint is held and ``MODEL_CHANGED_DURING_ATTEMPT`` is appended; an unreadable source
        sets no hold.  On CHANGED or UNCONFIRMED the result stays as recorded evidence (the trust rule keeps it from being accepted) and the task goes through the one generic retry
        decision, so it is tried again until ``attempt_limit`` and then reaches the existing attempts-used-up state.  The failure class is ``UNAVAILABLE_INFERENCE_ENDPOINT``: the work could not
        be relied on because the inference endpoint was not the qualified one, or could not be confirmed to be; that is the class the retry rules already treat as a bounded, delayed retry,
        and it keeps the cause visible in the decision.  (Policy denial would never retry, and a deterministic-check failure would blame the worker.)"""
        if checked is None or not end_check.settle(connection, checked, at=utc_now()):
            return False
        if checked.outcome == end_check.MATCH:
            return False
        changed = checked.outcome == end_check.CHANGED
        names = {"differs_in": list(checked.differing)} if changed else {"could_not_read": list(checked.unreadable)}
        self.db.audit(
            connection, actor="controller", event_type=end_check.CHANGED_EVENT if changed else end_check.UNCONFIRMED_EVENT, reason=checked.words(),
            controller_version=__version__, policy_version=self.policy.version, repository_id=repository_id, task_id=task_id, attempt_id=checked.attempt_id,
            details={"endpoint_id": checked.endpoint_id, "fleet_id": checked.fleet_id, "observed": dict(checked.observed), **names,
                     **({"machine_id": checked.machine_id, "not_compared": list(checked.not_compared)} if checked.machine_id != "local" else {})},
        )
        if changed:
            set_hold(connection, checked.hold_key(), reason_code=end_check.CHANGED_EVENT, source="end_check", actor="controller", at=utc_now(),      # (a remote machine's mismatch holds only that machine's endpoint)
                     detail={"attempt_id": checked.attempt_id, "fleet_id": checked.fleet_id, "differs_in": list(checked.differing), **({"machine_id": checked.machine_id} if checked.machine_id != "local" else {})})
        if connection.execute("SELECT 1 FROM environment_execution_nodes WHERE task_id=?", (task_id,)).fetchone() is not None:
            return False      # a coordinator-owned task has no generic retry; the trust rule still keeps its output from being accepted
        state = connection.execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()["state"]
        validate_transition(TaskState(state), TaskState.REWORK)
        connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.REWORK, utc_now(), task_id))
        self.db.audit(
            connection, actor="controller", event_type="TASK_STATE_CHANGED", reason=checked.words(), controller_version=__version__, policy_version=self.policy.version,
            repository_id=repository_id, task_id=task_id, attempt_id=checked.attempt_id, details={"from": state, "to": TaskState.REWORK},
        )
        self._record_failure_in_transaction(
            connection, task_id=task_id, attempt_id=checked.attempt_id, failure_class=FailureClass.UNAVAILABLE_INFERENCE_ENDPOINT,
            reason=checked.words(), observed=datetime.now(UTC),
        )
        return True

    def _candidate_finalization_lock(self, attempt_id: str) -> int:
        """Take a nonblocking controller-owned lock for one finalization."""
        if not isinstance(attempt_id, str) or not attempt_id:
            raise ConductorError("candidate finalization requires an immutable attempt identity")
        directory = self.settings.runtime_dir / "candidate-finalization-locks"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        # The lock-file name is derived from the immutable identity so task IDs
        # never become filesystem syntax and historical task IDs stay usable.
        path = directory / f"{acp_sha256(attempt_id)}.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise ConductorError("candidate finalization is already in progress for this attempt") from exc
        return fd

    def finalize_candidate(self, attempt_id: str, *, expected_paths: list[str], actor: str = "human",
                           authorize: Callable[[Any], None] | None = None) -> dict[str, Any]:
        """Perform exactly one controller-owned candidate commit per attempt.

        ``authorize`` (PX-1i r3, I1r3; default None keeps every other caller unchanged) is called with the open connection inside the one SQLite write transaction that records COMMITTED, the result
        commit and CANDIDATE_FINALIZED, so a revocation (a write to the same database) is either committed before it, and the hook refuses, or after the finalization.  A refusal records nothing:
        the Git commit already in the worktree stays PREPARED and a later authorized finalize adopts it through the reconcile path."""
        if not isinstance(expected_paths, list) or not expected_paths or not all(is_canonical_repo_path(path) for path in expected_paths):
            raise ConductorError("candidate finalization needs a manifest of plain repository paths; an entry written another way (./a, a//b, a/../b, absolute, backslash, empty) is refused, so nothing was finalized")      # (I10r3)
        lock_fd = self._candidate_finalization_lock(attempt_id)
        try:
            return self._finalize_candidate_locked(attempt_id, expected_paths=expected_paths, actor=actor, authorize=authorize)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    def _finalize_candidate_locked(self, attempt_id: str, *, expected_paths: list[str], actor: str = "human",
                                   authorize: Callable[[Any], None] | None = None) -> dict[str, Any]:
        """Perform the explicit human-routed candidate commit for one attempt.

        This is intentionally separate from worker execution and ResultPacket
        ingestion.  It never guesses a write scope or absorbs unrelated dirty
        paths, and it has no remote or integration authority.
        """
        rows = self.db.query(
            """SELECT a.*,t.state,t.repository_id,t.allowed_write_scope_json,w.worktree_path
               FROM attempts a JOIN tasks t ON t.task_id=a.task_id
               JOIN worktrees w ON w.attempt_id=a.attempt_id WHERE a.attempt_id=?""",
            (attempt_id,),
        )
        if len(rows) != 1:
            raise ConductorError("candidate finalization requires one controller-owned attempt")
        row = rows[0]
        if row["state"] != TaskState.RESULT_PENDING:
            raise ConductorError("candidate finalization requires a result-pending task")
        # A changed ACP worktree is stable only after the same normal-exit and
        # ownership-release gate used by direct and reconciled verification.
        self._release_acp_result_ownership_for_verification(attempt_id)
        result = json.loads(row["result_packet_json"] or "null")
        if not isinstance(result, dict) or result.get("status") != "SUCCESS":
            raise ConductorError("candidate finalization requires a structured SUCCESS ResultPacket")
        if result.get("result_commit_sha") not in {"", row["base_sha"]}:
            raise ConductorError("worker ResultPacket may not predeclare a candidate commit")
        if not isinstance(expected_paths, list) or sorted(expected_paths) != sorted(result.get("changed_files", [])):
            raise ConductorError("approved candidate manifest must exactly match ResultPacket changed_files")
        allowed_scope = json.loads(row["allowed_write_scope_json"])
        if not isinstance(allowed_scope, list):
            raise ConductorError("candidate finalization found malformed immutable write scope")
        manifest_digest = acp_sha256({
            "attempt_id": attempt_id, "base_sha": row["base_sha"], "expected_paths": sorted(expected_paths),
        })
        with self.db.transaction() as connection:
            intent = connection.execute(
                "SELECT * FROM candidate_finalizations WHERE attempt_id=?", (attempt_id,)
            ).fetchone()
            if intent is None:
                connection.execute(
                    """INSERT INTO candidate_finalizations(attempt_id,task_id,base_sha,expected_paths_json,
                       manifest_digest,state,created_at) VALUES(?,?,?,?,?,'PREPARED',?)""",
                    (attempt_id, row["task_id"], row["base_sha"], json.dumps(sorted(expected_paths)),
                     manifest_digest, utc_now()),
                )
                committed_sha = None
                expected_tree_sha = None
            else:
                if intent["manifest_digest"] != manifest_digest or intent["base_sha"] != row["base_sha"]:
                    raise ConductorError("candidate finalization intent does not match immutable manifest")
                committed_sha = intent["candidate_sha"]
                expected_tree_sha = intent["expected_tree_sha"]

        worktree = Path(row["worktree_path"])
        message = f"forgecommand candidate {attempt_id}"
        # READ_COMPATIBILITY: a commit prepared before the rebrand carries the
        # legacy subject; adopt it exactly rather than refusing recovery.
        recovered = self.git.reconcile_controller_candidate(
            worktree, base_sha=row["base_sha"], expected_paths=expected_paths, allowed_scope=allowed_scope,
            expected_tree_sha=expected_tree_sha, message=(message, f"herdr candidate {attempt_id}"),
        )
        if committed_sha:
            if recovered is None or recovered.result_sha != committed_sha:
                raise ConductorError("durable candidate finalization does not match candidate worktree")
            candidate = recovered
        elif recovered is not None:
            # A process died after `git commit` but before SQLite recorded the
            # candidate SHA. The prepared intent binds this exact recovery.
            candidate = recovered
        else:
            prepared_tree_sha = self.git.prepare_controller_candidate(
                worktree, base_sha=row["base_sha"], expected_paths=expected_paths, allowed_scope=allowed_scope,
            )
            with self.db.transaction() as connection:
                intent = connection.execute(
                    "SELECT manifest_digest,expected_tree_sha,candidate_sha FROM candidate_finalizations WHERE attempt_id=?",
                    (attempt_id,),
                ).fetchone()
                if intent is None or intent["manifest_digest"] != manifest_digest:
                    raise ConductorError("candidate finalization intent disappeared before tree preparation")
                if intent["candidate_sha"] is not None:
                    raise ConductorError("candidate finalization completed while tree preparation was in progress")
                if intent["expected_tree_sha"] not in {None, prepared_tree_sha}:
                    raise ConductorError("prepared candidate tree conflicts with durable finalization intent")
                connection.execute(
                    "UPDATE candidate_finalizations SET expected_tree_sha=? WHERE attempt_id=?",
                    (prepared_tree_sha, attempt_id),
                )
            candidate = self.git.finalize_controller_candidate(
                worktree, base_sha=row["base_sha"], expected_paths=expected_paths,
                allowed_scope=allowed_scope, message=message, expected_tree_sha=prepared_tree_sha,
            )
        if sorted(candidate.changed_files) != sorted(expected_paths):
            raise ConductorError("controller candidate commit differs from approved change manifest")
        with self.db.transaction() as connection:
            if authorize is not None:
                authorize(connection)      # (I1r3: the write lock is held; a refusal rolls this transaction back and records nothing)
            intent = connection.execute(
                "SELECT manifest_digest,state,candidate_sha FROM candidate_finalizations WHERE attempt_id=?", (attempt_id,)
            ).fetchone()
            if intent is None or intent["manifest_digest"] != manifest_digest:
                raise ConductorError("candidate finalization intent disappeared before completion")
            if intent["candidate_sha"] not in {None, candidate.result_sha}:
                raise ConductorError("candidate finalization intent conflicts with candidate SHA")
            connection.execute(
                "UPDATE candidate_finalizations SET state='COMMITTED',candidate_sha=?,completed_at=? WHERE attempt_id=?",
                (candidate.result_sha, utc_now(), attempt_id),
            )
            connection.execute(
                "UPDATE attempts SET result_commit_sha=? WHERE attempt_id=?",
                (candidate.result_sha, attempt_id),
            )
            self.db.audit(
                connection, actor=actor, event_type="CANDIDATE_FINALIZED",
                reason="explicit controller-owned candidate finalization",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=attempt_id,
                commit_sha=candidate.result_sha,
                details={"expected_paths": expected_paths, "base_sha": candidate.base_sha,
                         "result_packet_preserved": True},
            )
        return {"attempt_id": attempt_id, "candidate_sha": candidate.result_sha, "changed_files": list(candidate.changed_files)}
