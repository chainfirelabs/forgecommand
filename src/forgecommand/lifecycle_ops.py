"""Operator lifecycle operations: switches, cancellation, review decisions, recovery, and garbage-collection candidates (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from collections.abc import Mapping
from typing import Any

from . import __version__, attempt_binding, dependency_state, end_check, task_holds, task_refusals
from .beta_execution_policy import BetaExecutionPolicy
from .database import utc_now
from .machines import LOCAL_MACHINE_ID
from .errors import ConfigurationError, ConductorError, PolicyBlocked
from .profiles import OperatingPolicyRefusal
from .runtime.acp import ACPProcessRunner, ProcessIdentity
from .states import TaskState
from .legacy_translation import LEGACY_OVERSEER_ACTOR
from .controller_seams import process_absent, process_identity, process_matches


class LifecycleOpsMixin:
    def task_detail(self, task_id: str) -> dict[str, Any]:
        """Return one task and bounded, durable ACP failure evidence."""
        rows = self.db.query("SELECT * FROM tasks WHERE task_id=?", (task_id,))
        if len(rows) != 1:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        detail = dict(rows[0])
        detail["acp_failed_runtimes"] = [
            self._acp_failure_projection(row) for row in self._failed_acp_runtime_rows(task_id)
        ]
        if detail.get("state") in {"QUEUED", "READY"}:
            # F-072: the same precise reason the request card shows (the shared controller-derived words), so `task show` never says only "queued".
            from . import queue_reason
            with self.db.transaction(immediate=False) as connection:
                detail["queued_reason"] = queue_reason.for_task(connection, task_id, state=str(detail["state"]), settings=self.settings)
                from . import stopped_work
                space = stopped_work.space_note(connection, task_id)
                if space is not None:
                    detail["space_reason"] = space
        if detail.get("state") == "REWORK":
            from . import stopped_work
            with self.db.transaction(immediate=False) as connection:
                stranded = stopped_work.stranded_rework(connection, task_id)
            if stranded is not None:
                detail["stranded_rework"] = stranded      # (REWORK with nothing queued to move it: it waits for a person)
        with self.db.transaction(immediate=False) as connection:
            hold = task_holds.hold_of(connection, task_id)      # FC-22.3: present only while a person holds the task
        if hold is not None:
            detail["hold"] = hold
        with self.db.transaction(immediate=False) as connection:
            # D-042 (F-092) and D-041: a step started from the approved or reviewed change of earlier steps says so, and names the branch that holds all of them (its own).
            built = dependency_state.built_on(connection, task_id)
            if built:
                own = connection.execute("SELECT b.branch_name FROM branches b JOIN attempts a ON a.attempt_id=b.attempt_id WHERE b.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (task_id,)).fetchone()
                detail["built_on"] = built
                detail["own_branch"] = str(own[0]) if own is not None else None
            member = dependency_state.set_member(connection, task_id)
            if member is not None:
                detail["change_set"] = {"set_id": member["set_id"], "group_id": member["group_id"], "request_id": member["request_id"], "current": member["current"]}
        if detail.get("state") in {"HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"}:
            # F-086: a SHADOW approval is recorded and the task stays here; say so and say where the approved change is.
            from .operator_state import approved_change
            with self.db.transaction(immediate=False) as connection:
                approval = approved_change(connection, task_id)
            if approval is not None:
                detail["approval"] = approval
        return detail

    def _metadata_flag(self, key: str) -> bool:
        rows = self.db.query("SELECT value FROM controller_metadata WHERE key=?", (key,))
        return bool(rows and rows[0][0] == "true")

    def set_switch(
        self, key: str, enabled: bool, actor: str = "human", reason: str | None = None, owner: Mapping[str, str] | None = None,
    ) -> None:
        """Turn one controller switch on or off and record who did it.

        ``owner`` (QTA-s4) is an optional, additive mark merged into the audit details (for example ``{"requalify_job_id": ...}``), so a later reader can tell which
        automated job wrote the newest change to a switch without matching reason text.  Without it nothing differs from before."""
        if key not in {"paused", "workers_drain", "emergency_stop"}:
            raise ConductorError("unknown controller switch")
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                (key, "true" if enabled else "false", utc_now()),
            )
            self.db.audit(
                connection, actor=actor, event_type="KILL_SWITCH_CHANGED",
                reason=reason or f"{key}={enabled}",
                controller_version=__version__, policy_version=self.policy.version,
                details={**{str(name): str(value)[:160] for name, value in (owner or {}).items() if name not in {"switch", "enabled"}}, "switch": key, "enabled": enabled},
            )

    def pause_repository(self, repository_id: str, paused: bool, *, actor: str) -> None:
        """Pause or resume a repository.  ``actor`` is who asked, in ledger form (``intents.ledger_actor``)."""
        self.registry.get(repository_id)
        with self.db.transaction() as connection:
            connection.execute("UPDATE repositories SET paused=?,updated_at=? WHERE repository_id=?", (int(paused), utc_now(), repository_id))
            self.db.audit(
                connection, actor=actor[:128], event_type="REPOSITORY_PAUSE_CHANGED", reason=f"paused={paused}",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=repository_id, details={"paused": paused},
            )

    def interrupt_task(self, task_id: str) -> dict[str, Any]:
        """Stop the worker that is running a task right now and leave the task retryable (Stage 17c, D-036 amendment).

        The worker is stopped exactly as a cancellation stops it (authenticated runner shutdown, working copy and partial result preserved as recoverable evidence), but the
        task is not cancelled: it ends STALLED, the state a person's retry starts a new attempt from.  Only a task a local worker is executing can be interrupted."""
        return self.cancel_task(task_id, interrupt=True)

    @staticmethod
    def _declare_ended_hint(runner_id: str) -> str:
        return ("If the run's program was killed and the machine has not restarted, an administrator can declare the run ended: "
                f"forgecommand runtime declare-ended {runner_id} --reason \"why\"")

    def cancel_task(self, task_id: str, *, interrupt: bool = False, attempt_id: str | None = None, actor: str | None = None, reason: str | None = None,
                    actor_kind: str | None = None, actor_name: str | None = None, system: bool = False) -> dict[str, Any]:
        """Cancel a task (see :meth:`_cancel_task_recorded`) and say how many of its security-assessment runs are being stopped (FC-37.15f).

        Nothing is sent and nothing is waited for here: ``assessment_runs_stopping`` counts the steps of the task's current attempt whose newest event is ``SUBMITTED`` or ``POLLED``, read after the cancel is
        recorded; the runner stops those runs on its next cycles (``AssessmentRunService``), and ``assessment_words`` says so in plain words when the count is above 0.  An interrupt (which keeps the task
        retryable) says nothing of the kind."""
        result = self._cancel_task_recorded(task_id, interrupt=interrupt, attempt_id=attempt_id, actor=actor, reason=reason, actor_kind=actor_kind, actor_name=actor_name, system=system)
        if interrupt or not isinstance(result, dict):
            return result
        from . import assessment_runs
        try:
            stopping = assessment_runs.stopping_count(self.db, task_id)
        except Exception:  # noqa: BLE001 - the count is information; a cancel that was recorded is never undone or hidden by it
            stopping = 0
        result["assessment_runs_stopping"] = stopping
        if stopping > 0:
            result["assessment_words"] = assessment_runs.stopping_words(stopping)
        return result

    def _stop_check_job_for_cancel(self, task_id: str) -> None:
        """Stop the background check job of the task's current attempt and wait (bounded) until its process is gone.  Never raises: the cancel is already recorded."""
        try:
            rows = self.db.query("SELECT a.attempt_id FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE t.task_id=? AND a.attempt_number=t.current_attempt", (task_id,))
            service = getattr(self, "_check_runs", None)
            if rows and service is not None and service.stop_attempt(str(rows[0]["attempt_id"])):
                if service.wait_stopped(str(rows[0]["attempt_id"])):
                    service.mark_stopped("attempts", str(rows[0]["attempt_id"]))      # the thread is gone: the evidence no longer says RUNNING (retention reads it)
        except Exception:  # noqa: BLE001
            pass

    def _cancel_task_recorded(self, task_id: str, *, interrupt: bool = False, attempt_id: str | None = None, actor: str | None = None, reason: str | None = None,
                              actor_kind: str | None = None, actor_name: str | None = None, system: bool = False) -> dict[str, Any]:
        """Cancel a task (or, with ``interrupt``, stop its running step and leave it retryable).

        ``attempt_id`` (FC-22.3, D-064) names the execution instance the person aimed at.  When given, the task's current attempt is resolved inside the transaction that starts the
        cancellation, and a mismatch raises ``AttemptMoved`` before anything is changed.  Without it nothing differs from before.

        ``actor`` and ``reason`` (FC-31.2, D-090) are who asked and why, as the intent pipeline knows them: the real principal and the person's reason.  They are recorded on the audit row of the
        move to CANCEL_REQUESTED and on a ``TASK_CANCEL_REQUESTED`` row that the Status log tells in plain words (``actor_kind`` is ``person`` or ``automation``; ``actor_name`` is the account's
        name when it has one).  When ``system`` is true (a controller canceling its own work, R27-FIXED-ACTORS) the actor is recorded on the move only, since the Status log would call
        it a person; the caller says so, because a person's device may carry any name.  Without them (the controller's own cancellations, the command line) the actor is ``human`` and the reason the fixed words, exactly as before."""
        who = (actor or "human")[:128]
        why = " ".join(str(reason).split())[:300] if reason else "operator requested cancellation"
        task_rows = self.db.query("SELECT state,current_attempt,attempt_limit FROM tasks WHERE task_id=?", (task_id,))
        if not task_rows:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        if attempt_id is not None:
            with self.db.transaction(immediate=False) as connection:
                attempt_binding.check(connection, task_id, attempt_id)
        current_state = TaskState(task_rows[0]["state"])
        if interrupt:
            if current_state not in {TaskState.LEASED, TaskState.RUNNING}:
                raise task_refusals.mark(ConductorError(f"task {task_id} is not being worked on right now ({current_state}), so there is no running step to interrupt"), "interrupt_not_running", task_id)
            if int(task_rows[0]["current_attempt"] or 0) >= int(task_rows[0]["attempt_limit"] or 0):
                raise task_refusals.mark(ConductorError(f"task {task_id} has used all of its attempts, so a new attempt could not be started after interrupting it"), "interrupt_no_attempts", task_id)
        elif current_state == TaskState.CANCELED:
            return {"task_id": task_id, "state": TaskState.CANCELED, "idempotent_replay": True}
        elif current_state != TaskState.CANCEL_REQUESTED:
            if attempt_id is None and actor is None:
                self.transition(
                    task_id, TaskState.CANCEL_REQUESTED,
                    actor="human", reason="operator requested cancellation",
                )
            else:
                with self.db.transaction() as connection:      # (the attempt is judged again in the very transaction that records the cancellation)
                    if attempt_id is not None:
                        attempt_binding.check(connection, task_id, attempt_id)
                    source = self._transition_in_transaction(connection, task_id, TaskState.CANCEL_REQUESTED, actor=who, reason=why)
                    if actor is not None and not system:      # FC-31.2: who asked and why, for the Status log (the controller cleaning up after itself is nobody's request)
                        repository = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
                        self.db.audit(connection, actor=who, event_type="TASK_CANCEL_REQUESTED", reason=why, controller_version=__version__, policy_version=self.policy.version,
                                      repository_id=None if repository is None else str(repository["repository_id"]), task_id=task_id, attempt_id=attempt_id,
                                      details={"from": source, "by": actor_kind if actor_kind in {"person", "automation"} else "person",
                                               **({"name": actor_name[:40]} if actor_name else {}), "reason_given": bool(reason)})
        self.end_runs_from_previous_boot()   # a run recorded under an earlier boot ended with it; settle that first
        if not interrupt:
            self._stop_check_job_for_cancel(task_id)       # P6-02: a running check job is killed before anything can touch the worktree
            self._stop_integration_jobs_of_task(task_id, wait=True)
        rows = self.db.query(
            """SELECT t.repository_id,a.attempt_id,a.dispatch_id,a.result_path,l.lease_id,l.state lease_state,l.machine_id lease_machine,
                      w.worker_id,w.runtime_kind,w.herdr_workspace_id,w.herdr_pane_id,wt.worktree_id,
                      wt.worktree_path,wt.branch_name,r.runner_id,r.state runtime_state,
                      r.pid,r.boot_id,r.process_start_ticks,r.control_socket_path,r.token_digest,r.session_id,
                      r.evidence_json,r.cancellation_evidence_json
               FROM tasks t LEFT JOIN attempts a ON a.task_id=t.task_id
               LEFT JOIN leases l ON l.attempt_id=a.attempt_id
               LEFT JOIN workers w ON w.worker_id=l.worker_id
               LEFT JOIN worktrees wt ON wt.attempt_id=a.attempt_id
               LEFT JOIN runtime_runs r ON r.attempt_id=a.attempt_id AND r.runtime_kind='omp-acp'
               WHERE t.task_id=? ORDER BY a.attempt_number DESC LIMIT 1""",
            (task_id,),
        )
        # A dispatch that was refused before launch (for example by a full capacity pool) leaves a CREATED
        # attempt with no lease, worker, worktree, or runner: nothing ever started, so it cancels like a queued task.
        unlaunched_attempt = bool(rows) and rows[0]["attempt_id"] is not None and not any(
            rows[0][key] for key in ("lease_id", "worker_id", "worktree_id", "runner_id"))
        if interrupt and (not rows or rows[0]["attempt_id"] is None or unlaunched_attempt
                          or self.db.query("SELECT 1 FROM environment_execution_nodes WHERE task_id=?", (task_id,))):
            raise task_refusals.mark(ConductorError(f"task {task_id} is not running under a worker of this controller, so it cannot be interrupted and run again; cancel it instead if you want it stopped"),
                                     "interrupt_no_worker", task_id)
        if not rows or rows[0]["attempt_id"] is None or unlaunched_attempt:
            with self.db.transaction() as connection:
                current = connection.execute(
                    "SELECT state,repository_id FROM tasks WHERE task_id=?", (task_id,),
                ).fetchone()
                if current is None or current["state"] != TaskState.CANCEL_REQUESTED:
                    raise ConductorError("cancellation state changed before queued cancellation completed")
                if unlaunched_attempt:
                    connection.execute(
                        "UPDATE attempts SET status='CANCELED',completed_at=? WHERE attempt_id=? AND status IN ('CREATED','DISPATCHING')",
                        (utc_now(), rows[0]["attempt_id"]),
                    )
                self._record_direct_task_transition(
                    connection, task_id=task_id, repository_id=str(current["repository_id"]),
                    attempt_id=rows[0]["attempt_id"] if unlaunched_attempt else None,
                    source=TaskState.CANCEL_REQUESTED, target=TaskState.CANCELED,
                    reason="queued task canceled before dispatch",
                )
                environment = connection.execute(
                    "SELECT execution_id,node_id FROM environment_execution_nodes WHERE task_id=?", (task_id,),
                ).fetchall()
                if len(environment) > 1:
                    raise ConductorError("task is ambiguously bound to multiple environment nodes")
                if environment:
                    self._append_environment_event(
                        connection, execution_id=str(environment[0]["execution_id"]), event_type="CANCELED",
                        node_id=str(environment[0]["node_id"]), task_id=task_id, attempt_id=None,
                        actor="controller", reason="queued environment task canceled before dispatch",
                        part_cancel=True,      # (ECO-D-238: this part only; its dependents follow on the next advance)
                    )
            return {"task_id": task_id, "state": TaskState.CANCELED, "worktree_preserved": False}

        row = rows[0]
        if row["lease_machine"] is not None and row["lease_machine"] != LOCAL_MACHINE_ID:
            return self._interrupt_remote(task_id, row) if interrupt else self._cancel_remote(task_id, row)
        if row["lease_state"] == "ACTIVE" and row["runtime_kind"] == "omp-acp":
            # An absent supervisor after launch does not prove its OMP child
            # never existed or stopped.  Only the exact controller-written
            # record for a Popen failure before any supervisor existed may
            # release startup ownership without authenticated child shutdown.
            prelaunch_spawn_failure = self._acp_prelaunch_spawn_failure_proven(
                state=str(row["runtime_state"]), pid=row["pid"], evidence_json=row["evidence_json"],
            )
            failed_runner_shutdown_proven = self._acp_failure_shutdown_proven(
                runner_id=str(row["runner_id"]), state=str(row["runtime_state"]), pid=row["pid"],
                evidence_json=row["evidence_json"], boot_id=row["boot_id"],
            )
            # A normally completed controller-owned supervisor has already
            # waited for its exact OMP child and released every mediated
            # terminal before it durably records EXITED.  Treat that existing
            # proof exactly as result-first reconciliation does; requiring a
            # cancellation-specific record after the runner has naturally
            # exited would strand an otherwise safe CANCEL_REQUESTED attempt.
            normal_runner_shutdown_proven = self._acp_runtime_shutdown_proven(
                str(row["attempt_id"]), require_normal_exit=True,
            )
            no_live_runner_proven = (
                prelaunch_spawn_failure
                or failed_runner_shutdown_proven
                or normal_runner_shutdown_proven
            )
            with self.db.transaction() as connection:
                if not no_live_runner_proven:
                    connection.execute(
                        "UPDATE runtime_runs SET state='CANCEL_REQUESTED' WHERE runner_id=? AND state IN ('PREPARED','STARTING','READY','RUNNING')",
                        (row["runner_id"],),
                    )
            if no_live_runner_proven:
                with self.db.transaction() as connection:
                    connection.execute(
                        "UPDATE runtime_runs SET state='EXITED',completed_at=?,cancellation_evidence_json=? WHERE runner_id=? AND state='FAILED'",
                        (
                            utc_now(),
                            json.dumps(
                                {
                                    "cancellation": "not_required_controller_failure_shutdown",
                                    "prelaunch_spawn_failure": prelaunch_spawn_failure,
                                },
                                sort_keys=True,
                            ),
                            row["runner_id"],
                        ),
                    )
            elif not isinstance(row["pid"], int) or not row["boot_id"] or not row["process_start_ticks"]:
                raise ConductorError("ACP runner lacks durable process identity; cancellation remains protected")
            else:
                expected = ProcessIdentity(int(row["pid"]), str(row["boot_id"]), str(row["process_start_ticks"]))
                observed = process_identity(expected.pid)
            if no_live_runner_proven:
                expected = None
                observed = None
            if not no_live_runner_proven and observed is not None and observed != expected:
                raise ConductorError(f"ACP runner PID was reused or identity is ambiguous; cancellation remains protected. {self._declare_ended_hint(str(row['runner_id']))}")
            if not no_live_runner_proven and observed is None and not process_absent(expected.pid):
                raise ConductorError("ACP runner process state is unreadable; cancellation remains protected")
            fake_control = False
            control_failure: Exception | None = None
            if not no_live_runner_proven and observed == expected:
                token = self._load_acp_runner_token(
                    control_socket_path=row["control_socket_path"], expected_digest=row["token_digest"],
                )
                control_path = Path(str(row["control_socket_path"]))
                try:
                    if control_path.exists():
                        ACPProcessRunner.request_control(
                            path=control_path, token=token, runner_id=str(row["runner_id"]),
                            expected=expected, operation="cancel",
                        )
                    else:
                        # Only deterministic fake runners lack a socket.  A live
                        # production runner without it remains protected below.
                        owned = self._acp_runners.get(str(row["runner_id"]))
                        if owned is None or not owned[0].stop(token):
                            raise ConductorError("ACP runner control socket is unavailable")
                        fake_control = True
                except Exception as exc:
                    # The supervisor may be finishing its own normal exit (its
                    # OMP child already EXITED) and have closed the control
                    # socket.  That is confirmed below from existing evidence
                    # only; nothing is signalled and an unproven runner stays
                    # protected.
                    control_failure = exc
                # The authenticated supervisor may acknowledge after its OMP child
                # stops but before the supervisor's own finally block exits.  Wait
                # for a bounded period for this exact PID/boot/start identity; an
                # unproven or still-live runner remains protected.
                deadline = time.monotonic() + 7
                while (
                    not fake_control
                    and process_matches(expected.pid, expected.boot_id, expected.start_ticks)
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)
                if control_failure is not None:
                    unconfirmed = ConductorError(
                        "ACP cancellation could not authenticate or confirm the runner; state remains CANCEL_REQUESTED"
                    )
                    # Benign only when the exact runner identity is gone and the
                    # controller already holds its normal-exit proof (EXITED,
                    # completed, every terminal stopped).
                    if (process_matches(expected.pid, expected.boot_id, expected.start_ticks)
                            or not process_absent(expected.pid)
                            or not self._acp_runtime_shutdown_proven(str(row["attempt_id"]), require_normal_exit=True)):
                        raise unconfirmed from control_failure
                    fake_control = True
                if not fake_control and process_matches(expected.pid, expected.boot_id, expected.start_ticks):
                    raise ConductorError("ACP runner did not terminate after authenticated cancellation")
                if not fake_control and not process_absent(expected.pid):
                    raise ConductorError("ACP runner termination is ambiguous; cancellation remains protected")
            elif not no_live_runner_proven:
                # PID absence alone is not a release condition. The trusted
                # detached supervisor must have recorded authenticated child
                # termination while it still possessed the per-run token.
                try:
                    evidence = json.loads(row["cancellation_evidence_json"] or "{}")
                except (TypeError, json.JSONDecodeError) as exc:
                    raise ConductorError("ACP cancellation evidence is malformed; cancellation remains protected") from exc
                if evidence != {
                    "cancellation": "authenticated_omp_child_terminated",
                    "runner_pid": expected.pid,
                    "runner_boot_id": expected.boot_id,
                    "runner_start_ticks": expected.start_ticks,
                }:
                    raise ConductorError(f"ACP runner death lacks authenticated cancellation evidence; cancellation remains protected. {self._declare_ended_hint(str(row['runner_id']))}")
            owned = self._acp_runners.pop(str(row["runner_id"]), None)
            if owned is not None and hasattr(owned[0], "close"):
                owned[0].close()
            with self.db.transaction() as connection:
                connection.execute(
                    "UPDATE runtime_runs SET state='EXITED',completed_at=?,evidence_json=? WHERE runner_id=? AND state='CANCEL_REQUESTED'",
                    (utc_now(), json.dumps({"reason": "operator cancellation"}, sort_keys=True), row["runner_id"]),
                )
            self._sweep_cancelled_runner_directory(row)
        if row["lease_state"] == "ACTIVE" and row["herdr_workspace_id"]:
            try:
                if self.herdr is None:
                    raise ConductorError("the optional pane-based runtime is off, so the pane this worker lived in was not closed")
                self.herdr.close_workspace(row["herdr_workspace_id"])
            except Exception as exc:
                with self.db.transaction() as connection:
                    self.db.audit(
                        connection, actor="controller", event_type="CANCELLATION_STOP_FAILED",
                        reason=f"worker stop could not be confirmed: {exc}",
                        controller_version=__version__, policy_version=self.policy.version,
                        repository_id=row["repository_id"], task_id=task_id,
                        attempt_id=row["attempt_id"],
                        details={
                            "workspace_id": row["herdr_workspace_id"],
                            "pane_id": row["herdr_pane_id"],
                            "worktree_preserved": True,
                        },
                    )
                raise ConductorError(
                    f"cancellation requested but worker stop could not be confirmed: {exc}"
                ) from exc

        worktree = Path(row["worktree_path"])
        try:
            partial_state = self.git.worktree_snapshot(worktree)
        except Exception as exc:
            partial_state = {"capture_error": str(exc)}
        result_path = Path(row["result_path"])
        result_capture = {
            "path": str(result_path),
            "exists": result_path.exists(),
            "size_bytes": result_path.stat().st_size if result_path.exists() else 0,
        }
        with self.db.transaction() as connection:
            current = connection.execute(
                "SELECT state FROM tasks WHERE task_id=?", (task_id,)
            ).fetchone()
            if current is None or current["state"] != (TaskState.CANCEL_REQUESTED if not interrupt else current_state):
                raise ConductorError("cancellation state changed before worker preservation completed" if not interrupt else "the task changed state before the interruption completed; nothing was retried")
            if row["lease_id"]:
                connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=?", (row["lease_id"],))
            connection.execute(
                "UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'",
                (utc_now(), row["attempt_id"]),
            )
            if row["worker_id"]:
                connection.execute(
                    "UPDATE workers SET state=?,last_seen=? WHERE worker_id=?",
                    ("INTERRUPTED" if interrupt else "CANCELED", utc_now(), row["worker_id"]),
                )
            if row["worktree_id"]:
                connection.execute(
                    "UPDATE worktrees SET state='PRESERVED' WHERE worktree_id=?", (row["worktree_id"],)
                )
                connection.execute(
                    "UPDATE branches SET state='PRESERVED',head_sha=? "
                    "WHERE repository_id=? AND branch_name=?",
                    (partial_state.get("head_sha"), row["repository_id"], row["branch_name"]),
                )
            connection.execute(
                "UPDATE attempts SET status=?,completed_at=? WHERE attempt_id=?",
                ("INTERRUPTED" if interrupt else "CANCELED", utc_now(), row["attempt_id"]),
            )
            self._record_direct_task_transition(
                connection, task_id=task_id, repository_id=str(row["repository_id"]),
                attempt_id=str(row["attempt_id"]), source=current_state if interrupt else TaskState.CANCEL_REQUESTED,
                target=TaskState.STALLED if interrupt else TaskState.CANCELED,
                reason="worker stopped by a person's direction; partial state preserved" if interrupt else "worker stopped and partial state preserved",
            )
            environment = connection.execute(
                "SELECT execution_id,node_id FROM environment_execution_nodes WHERE task_id=?", (task_id,),
            ).fetchall()
            if len(environment) > 1:
                raise ConductorError("task is ambiguously bound to multiple environment nodes")
            if environment:
                self._append_environment_event(
                    connection, execution_id=str(environment[0]["execution_id"]), event_type="CANCELED",
                    node_id=str(environment[0]["node_id"]), task_id=task_id,
                    attempt_id=str(row["attempt_id"]), actor="controller",
                    reason="environment worker stopped and partial state preserved",
                    part_cancel=True,      # (ECO-D-238: this part only; its dependents follow on the next advance)
                )
            self.db.audit(
                connection, actor="controller", event_type="ATTEMPT_INTERRUPTED" if interrupt else "CANCELLATION_COMPLETED",
                reason="worker stopped by a person's direction; partial state preserved" if interrupt else "worker stopped and partial state preserved",
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=row["repository_id"], task_id=task_id,
                attempt_id=row["attempt_id"],
                details={
                    "lease_id": row["lease_id"],
                    "workspace_id": row["herdr_workspace_id"],
                    "pane_id": row["herdr_pane_id"],
                    "worktree": str(worktree),
                    "worktree_preserved": True,
                    "partial_state": partial_state,
                    "result_capture": result_capture,
                },
                correlation=self._correlation(connection, row["attempt_id"], lease_id=row["lease_id"], outcome_class="CANCELED"),
            )
        return {
            "task_id": task_id,
            "attempt_id": row["attempt_id"],
            "state": TaskState.STALLED if interrupt else TaskState.CANCELED,
            "worktree": str(worktree),
            "worktree_preserved": True,
            "partial_state": partial_state,
            "result_capture": result_capture,
        }

    _REVIEW_DECISION_SOURCES: dict[str, frozenset[TaskState]] = {
        # FR-08: an approval is only meaningful where a human decision is pending; elsewhere it would record
        # TASK_APPROVED with no effect and look like authority that was never exercised.
        "approve": frozenset({TaskState.HUMAN_APPROVAL_REQUIRED, TaskState.PUBLICATION_REVIEW_REQUIRED}),
        "reject": frozenset({TaskState.HUMAN_APPROVAL_REQUIRED, TaskState.PUBLICATION_REVIEW_REQUIRED}),
        "retry": frozenset({
            TaskState.REWORK, TaskState.BLOCKED, TaskState.BLOCKED_REMOTE_CONNECTIVITY, TaskState.STALLED,
        }),
    }

    def review_task(self, task_id: str, decision: str, reason: str, actor: str = LEGACY_OVERSEER_ACTOR, *, attempt_id: str | None = None, with_direction: bool = False, guard: Any = None) -> None:
        """A person's (or the controller's) decision on a step: approve, reject or retry.  ``attempt_id`` (FC-22.3, D-064) is only for ``retry``: the attempt the person aimed at, judged inside the
        transaction that re-queues the step (``AttemptMoved`` before anything changes); without it nothing differs.  ``with_direction`` (FC-33.2) is only for ``approve``: the approval's audit row says a direction
        travels with it, so the work project's thread shows the one message "Approved with direction" and not a second, plain "Approved" for the same act."""
        rows = self.db.query("SELECT state,repository_id FROM tasks WHERE task_id=?", (task_id,))
        if not rows:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        state = TaskState(rows[0]["state"])
        if decision not in {"approve", "reject", "retry"}:
            raise ConductorError("unknown review decision")
        # FR-28: a decision is only offered from states whose lifecycle it can legally change.  Rejecting a
        # RUNNING or INTEGRATING task would orphan its lease or integration job, and the state machine has
        # no edge from HUMAN_APPROVAL_REQUIRED or POLICY_BLOCKED back to QUEUED, so those are refused plainly.
        if decision in {"approve", "reject"}:
            with self.db.transaction(immediate=False) as connection:
                member = dependency_state.set_member(connection, task_id)
            if member is not None:
                # D-041: a step of a set of work across a group's repositories is decided with the whole set, so changes that only work together never land apart.
                raise task_refusals.mark(ConductorError(
                    f"Task {task_id} is one step of a set of work across the repository group {member['group_id']}, and the whole set is approved or rejected together so that changes that "
                    f"only work together never land apart. Look at the set with: forgecommand changeset show {member['set_id']} (then changeset approve or changeset reject)."), "set_member", task_id)
        allowed_sources = self._REVIEW_DECISION_SOURCES.get(decision)
        if allowed_sources is not None and state not in allowed_sources:
            raise task_refusals.mark(ConductorError(
                f"{decision} is not available while task {task_id} is {state}; it applies only to "
                + ", ".join(sorted(str(item) for item in allowed_sources))
                + ". Wait for the task to reach one of those states or cancel it."
            ), "decision_unavailable", task_id)
        if decision == "retry":
            from . import stopped_work
            with self.db.transaction(immediate=False) as connection:
                refusal = stopped_work.retry_refusal(connection, task_id)
            if refusal is not None:
                raise ConductorError(refusal)  # Stage 16g: never a retry that cannot succeed
            with self.db.transaction(immediate=False) as connection:
                escalation = stopped_work.same_plan_refusal(connection, task_id)      # (the one rule; the page and the command use the same function)
            if escalation:
                target = BetaExecutionPolicy.from_root(self.settings.root).repeated_deterministic_failure_escalation()
                with self.db.transaction() as connection:
                    self.db.audit(
                        connection, actor=actor, event_type="BETA_ESCALATION_REQUIRED",
                        reason="a required check failed again, so the same plan is not retried; a corrected plan is needed",
                        controller_version=__version__, policy_version=self.policy.version,
                        repository_id=rows[0]["repository_id"], task_id=task_id,
                        details={
                            "retry_decision_id": escalation["decision_id"],
                            "execution_profile_id": escalation["execution_profile_id"],
                            "required_route": target,
                        },
                    )
                raise ConductorError(escalation["words"])
        if decision in {"reject", "retry"}:
            # One transaction: the state is re-checked under the write lock, and a retry's re-queue commits
            # together with the supersession of waiting retry decisions.
            with self.db.transaction() as connection:
                current = connection.execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()
                if current is None or TaskState(current["state"]) not in self._REVIEW_DECISION_SOURCES[decision]:
                    raise task_refusals.mark(ConductorError(f"task {task_id} changed state before {decision} could be applied; review it again"), "state_moved", task_id)
                if decision == "retry":
                    attempt_binding.check(connection, task_id, attempt_id)
                if decision == "reject":
                    self._transition_in_transaction(connection, task_id, TaskState.REWORK, actor=actor, reason=reason)
                    self._requeue_after_reject(connection, task_id, actor=actor, directions=reason)
                    return
                self._transition_in_transaction(connection, task_id, TaskState.QUEUED, actor=actor, reason=reason)
                connection.execute(
                    """UPDATE retry_decisions SET status='SUPERSEDED',applied_at=?
                       WHERE task_id=? AND status IN ('PENDING','WAITING_APPROVAL')""",
                    (utc_now(), task_id),
                )
            return
        # Approve: the state decides the effect, so it is re-read under the write lock (BEGIN IMMEDIATE) and the
        # effect is applied in that same transaction.  This is what lets the command run beside a live controller.
        with self.db.transaction() as connection:
            if guard is not None:      # (FC-33.2: judged under the write lock, before the approval is written)
                guard(connection)
            self._apply_approval(connection, task_id, actor=actor, reason=reason, extra={"with_direction": True} if with_direction else None)

    def _requeue_after_reject(self, connection: Any, task_id: str, *, actor: str, directions: str) -> str:
        """A person's reject sends the step back for another attempt, inside the reject's own transaction: REWORK -> QUEUED, waiting retry decisions superseded (exactly as a set reject and a
        retry do), and the person's words recorded as ``TASK_DIRECTIONS_RECORDED`` for the next attempt, the record dispatch reads into the packet's ``operator_directions`` (as
        ``StoppedWork.retry_with_directions`` does).  Returns ``QUEUED``, ``ATTEMPTS_SPENT`` or ``POLICY_UNTRUSTED``.

        What decides that it stays in REWORK is dispatch's own rule for a retry: the attempts counted by ``_attempts_used`` against the attempt limit of the latest attempt's effective policy
        (``_attempt_effective_policy``, as ``_record_retry_decision`` applies it), and a policy that cannot be trusted (``OperatingPolicyRefusal``), for which dispatch's retry decision asks a
        person.  The person's reject is itself the human decision a retry policy's approval would ask for, so nothing else holds it.  A task left in REWORK has no retry decision waiting,
        so ``stopped_work.stranded_rework`` lists it as waiting for a person (retry with directions re-plans it, or cancel)."""
        task = connection.execute("SELECT repository_id,current_attempt,attempt_limit FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        latest = connection.execute("SELECT attempt_id FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,)).fetchone()
        limit = int(task["attempt_limit"] or 0)
        why = "QUEUED"
        if latest is not None:
            try:
                effective, _digest = self._attempt_effective_policy(connection, str(latest["attempt_id"]))
                limit = effective.limit("attempt_limit", limit)
            except (OperatingPolicyRefusal, ConfigurationError):
                why = "POLICY_UNTRUSTED"
        used = self._attempts_used(connection, task_id)
        if why == "QUEUED" and used >= limit:
            why = "ATTEMPTS_SPENT"
        if why != "QUEUED":
            self.db.audit(connection, actor="controller", event_type="TASK_REJECT_NOT_REQUEUED",
                          reason="the attempts are spent, so no new attempt starts" if why == "ATTEMPTS_SPENT" else "the policy for this work cannot be trusted, so no new attempt starts by itself",
                          controller_version=__version__, policy_version=self.policy.version, repository_id=task["repository_id"], task_id=task_id,
                          details={"why": why, "attempts_used": used, "attempt_limit": limit})
            return why
        self._transition_in_transaction(connection, task_id, TaskState.QUEUED, actor=actor, reason="Queued again with the direction given when the change was rejected")
        connection.execute("UPDATE retry_decisions SET status='SUPERSEDED',applied_at=? WHERE task_id=? AND status IN ('PENDING','WAITING_APPROVAL')", (utc_now(), task_id))
        text = str(directions or "").strip()      # (the person's own words, as retry_with_directions keeps them: stripped, bounded below)
        self.db.audit(connection, actor=actor, event_type="TASK_DIRECTIONS_RECORDED", reason="a person gave directions for the next attempt",
                      controller_version=__version__, policy_version=self.policy.version, repository_id=task["repository_id"], task_id=task_id,
                      details={"directions": text[:1000], "for_attempt": int(task["current_attempt"] or 0) + 1, "cause": "REJECTED", "checks_and_scope_unchanged": True})
        return why

    def _apply_approval(self, connection: Any, task_id: str, *, actor: str, reason: str, extra: dict[str, Any] | None = None) -> str:
        """The effect of a person's approval of one step, inside the caller's transaction: ``RECORDED`` (SHADOW: an audit row, the state and the files untouched) or ``MOVED`` (the
        step goes to integration).  The one place that does it, so a single step's approval and the approval of a whole set (Stage 17b.3b) are exactly the same act.

        In SHADOW mode the approved candidate commit is also kept on the rows of the steps that depend on this one (F-092, D-042), in the same transaction, so a dependent step can
        build on it; it never changes this step's state."""
        current = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if current is None:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        state = TaskState(current["state"])
        if state == TaskState.HUMAN_APPROVAL_REQUIRED and self.settings.rollout_mode == "SHADOW":
            # FC-37.13d1: the approval names exactly what it approved (the newest attempt and its candidate commit), in the same transaction, so a later write to a person's folder can be held to it.
            candidate = dependency_state.candidate_attempt(connection, task_id)
            self.db.audit(
                connection, actor=actor, event_type="TASK_APPROVED", reason=reason,
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=current["repository_id"], task_id=task_id,
                details={"state": state, "rollout_mode": "SHADOW", "state_unchanged": True,
                         **({"attempt_id": candidate[0], "candidate_sha": candidate[1]} if candidate else {}), **(extra or {})},
            )
            if candidate:
                connection.execute("UPDATE dependencies SET approved_sha=? WHERE depends_on_task_id=?", (candidate[1], task_id))
            return "RECORDED"
        if state in {TaskState.HUMAN_APPROVAL_REQUIRED, TaskState.PUBLICATION_REVIEW_REQUIRED}:
            # FR-05: outside SHADOW, approval hands the work to a controller that may merge it, so the policy's merge permissions
            # (controller_can_push and self_merge) must allow that before the approval takes effect.
            refusal = self._approval_merge_refusal(connection, task_id)
            if refusal:
                raise task_refusals.carry(ConductorError(f"approval refused: {refusal}"), refusal)
            # The move names the attempt and commit the person approved, so integration can tell this approval from any other move a person makes (REL-01).
            approved = dependency_state.candidate_attempt(connection, task_id)
            self._transition_in_transaction(connection, task_id, TaskState.READY_FOR_INTEGRATION, actor=actor, reason=reason,
                                            attempt_id=approved[0] if approved else None, commit_sha=approved[1] if approved else None)
            return "MOVED"
        raise task_refusals.mark(ConductorError(f"task {task_id} changed state before approve could be applied; review it again"), "state_moved", task_id)

    def _approval_merge_refusal(self, connection: Any, task_id: str) -> str | None:
        """Merge-authority reason an approval cannot take effect outside SHADOW, else None (SHADOW approval is audit-only)."""
        row = connection.execute(
            "SELECT t.repository_id,t.risk_class,a.attempt_id FROM tasks t LEFT JOIN attempts a ON a.task_id=t.task_id "
            "WHERE t.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (task_id,)).fetchone()
        if row is None or row["attempt_id"] is None:
            return None
        try:
            effective, _digest = self._attempt_effective_policy(connection, str(row["attempt_id"]))
            visibility = self.registry.get(str(row["repository_id"])).visibility
        except (OperatingPolicyRefusal, ConfigurationError) as exc:
            return f"the policy for this work cannot be trusted ({exc})"
        policy_refusal = effective.integration_refusal(risk=str(row["risk_class"]), visibility=visibility, shadow=self.settings.rollout_mode == "SHADOW")
        if policy_refusal or self.settings.rollout_mode == "SHADOW":
            return policy_refusal
        return self._unmerged_base_refusal(connection, task_id, self.registry.get(str(row["repository_id"])))

    def _unmerged_base_refusal(self, connection: Any, task_id: str, repository: Any) -> str | None:
        """D-042 (F-092): outside SHADOW, a step that was started from approved or reviewed work that the main branch does not hold yet cannot be approved first: merging it would carry that
        other work in without anyone having accepted it.  The steps of one set are approved together, so a step built on another step of its own set is not held back by it."""
        own = dependency_state.set_member(connection, task_id)
        head = None
        waiting: list[str] = []
        for item in dependency_state.built_on(connection, task_id):
            earlier = dependency_state.set_member(connection, item["task_id"])
            if own is not None and earlier is not None and earlier["set_id"] == own["set_id"] and own["current"] and earlier["current"]:
                continue
            head = head or self.git.resolve_branch(repository.local_checkout, repository.default_branch)
            if not item["commit"] or not self.git.is_ancestor(repository.local_checkout, item["commit"], head):
                waiting.append(item["task_id"])
        if not waiting:
            return None
        return task_refusals.words(f"this step was built on the change of {', '.join(waiting)}, which the main branch does not hold yet, so approving it would merge that work too. "
                                   "Approve and merge the earlier step first, or reject this step so it is done again on the main branch.", "earlier_unmerged", waiting[0])

    def remote_action(self, action: str, task_id: str | None = None) -> None:
        # Every remote write is refused today; the policy is consulted first only so the operator sees the most specific reason.
        if self.settings.rollout_mode != "SHADOW" and task_id is not None:
            reason = self._remote_action_policy_refusal(action, task_id)
            if reason:
                raise PolicyBlocked(f"{action} is not permitted by the repository's policy: {reason}")
        if self.settings.rollout_mode == "SHADOW":
            raise PolicyBlocked(f"{action} is disabled in SHADOW mode")
        if self._metadata_flag("paused") or self._metadata_flag("emergency_stop"):
            raise PolicyBlocked(f"{action} is disabled by controller switch")
        raise PolicyBlocked(f"{action} is not enabled in controller version {__version__}")

    def _remote_action_policy_refusal(self, action: str, task_id: str) -> str | None:
        operation = {"publish": "publish", "push": "push", "merge": "merge"}.get(action, action)
        rows = self.db.query(
            "SELECT t.repository_id,t.risk_class,a.attempt_id FROM tasks t LEFT JOIN attempts a ON a.task_id=t.task_id "
            "WHERE t.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (task_id,))
        if not rows or rows[0]["attempt_id"] is None:
            return None
        try:
            effective, _digest = self._attempt_effective_policy_standalone(str(rows[0]["attempt_id"]))
            visibility = self.registry.get(str(rows[0]["repository_id"])).visibility
        except (OperatingPolicyRefusal, ConfigurationError) as exc:
            return f"the policy for this work cannot be trusted ({exc})"
        return effective.remote_write_refusal(operation, risk=str(rows[0]["risk_class"]), visibility=visibility, shadow=False)

    def _reset_interrupted_dispatches(self) -> list[str]:
        with self.db.transaction() as connection:
            rows = [row["attempt_id"] for row in connection.execute(
                "SELECT attempt_id FROM attempts a WHERE status='DISPATCHING' "
                "AND NOT EXISTS (SELECT 1 FROM worktrees w WHERE w.attempt_id=a.attempt_id)")]
            for attempt_id in rows:
                connection.execute("UPDATE attempts SET status='CREATED' WHERE attempt_id=? AND status='DISPATCHING'", (attempt_id,))
        return rows

    def _sweep_cancelled_runner_directory(self, row: Any) -> None:
        """After a cancellation is confirmed, remove that runner's directory once its process, lock, and identity prove it gone (F-044)."""
        try:
            socket_path = row["control_socket_path"]
            if not socket_path:
                return
            directory = Path(str(socket_path)).parent
            self.sweep_runner_directories(only=[directory.name], namespaces=[directory.parent], grace_seconds=0)
        except Exception as exc:  # noqa: BLE001 - housekeeping never undoes a confirmed cancellation
            self.record_phase_fault("cancel_task.sweep_runner_directory", exc)

    def _settle_ended_pending_end_checks(self) -> list[str]:
        """FC-43b2: an attempt that has ended but whose end check is still PENDING (a crash between the result and the settle, or an attempt that was not qualified) settles UNCONFIRMED.

        Nothing is observed: the endpoint may have changed since, and a reading now says nothing about the end of that work.  Compare-and-set, with its audit event in the same transaction; no hold is set
        (UNCONFIRMED never holds).  A row that was settled in the meantime is left alone, and one row's fault does not stop the others."""
        rows = self.db.query(
            """SELECT e.attempt_id,t.task_id,t.repository_id,q.capability_id,q.fleet_id FROM attempt_end_checks e
               JOIN attempts a ON a.attempt_id=e.attempt_id JOIN tasks t ON t.task_id=a.task_id
               LEFT JOIN attempt_qualifications q ON q.attempt_id=e.attempt_id
               WHERE e.outcome='PENDING' AND a.status NOT IN ('CREATED','DISPATCHING','LEASED','RUNNING') ORDER BY e.created_at,e.attempt_id"""
        )
        settled: list[str] = []
        for row in rows:
            try:
                capability = str(row["capability_id"] or "")
                endpoint_id = capability.split(":", 1)[1] if ":" in capability else capability
                checked = end_check.EndCheck(row["attempt_id"], endpoint_id, str(row["fleet_id"] or ""), end_check.UNCONFIRMED, unreadable=("not observed: settled at controller start",))
                with self.db.transaction() as connection:
                    if not end_check.settle(connection, checked, at=utc_now()):
                        continue
                    self.db.audit(
                        connection, actor="controller", event_type=end_check.UNCONFIRMED_EVENT, reason=checked.words(), controller_version=__version__, policy_version=self.policy.version,
                        repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                        details={"endpoint_id": checked.endpoint_id, "fleet_id": checked.fleet_id, "observed": {}, "could_not_read": list(checked.unreadable)},
                    )
                settled.append(row["attempt_id"])
            except Exception as exc:  # noqa: BLE001 - one row's fault is recorded and the others still settle
                self.record_row_fault("recover.settle_pending_end_check", row, exc)
        return settled

    def recover(self) -> dict[str, Any]:
        self.isolated_phase("recover.end_runs_from_previous_boot", self.end_runs_from_previous_boot, default=[])
        expired, missing_runtime, untracked_results, recovered_results, rejected_results = [], [], [], [], []
        automated_continued: list[str] = []
        authenticated_failed_runtimes: list[str] = []
        released_capacity_claims: list[str] = []
        integration_reconciled: list[dict[str, Any]] = []
        integration_deferred: list[str] = []
        cancellation_reconciled: list[dict[str, Any]] = []
        cancellation_deferred: list[str] = []
        environment_reconciled: list[dict[str, Any]] = []
        environment_deferred: list[str] = []
        publication_attention: list[str] = []
        orphan_claims = self.db.query(
            """SELECT cc.attempt_id FROM capability_claims cc
               LEFT JOIN leases l ON l.attempt_id=cc.attempt_id AND l.state IN ('ACTIVE','SUSPENDED')
               WHERE cc.state='ACTIVE' AND l.lease_id IS NULL"""
        )
        for claim in orphan_claims:
            try:
                if self._release_capability_claim(
                    claim["attempt_id"], reason="restart reconciliation released claim without an active lease",
                ):
                    released_capacity_claims.append(claim["attempt_id"])
            except Exception as exc:
                self.record_row_fault("recover.release_orphan_claim", claim, exc)
        # A DISPATCHING claim without a worktree is a dispatch that died before it leased anything.  Recovery runs
        # only under the controller lock, so no live dispatcher can own it: hand the packet back for reuse.
        dispatches_reset = self.isolated_phase("recover.reset_interrupted_dispatch", self._reset_interrupted_dispatches, default=[]) or []
        end_checks_settled = self.isolated_phase("recover.pending_end_checks", self._settle_ended_pending_end_checks, default=[]) or []
        cancellation_rows = self.db.query(
            """SELECT t.task_id,a.attempt_id,a.dispatch_id,a.base_sha,a.result_path
               FROM tasks t JOIN attempts a ON a.task_id=t.task_id
               WHERE t.state='CANCEL_REQUESTED' AND a.attempt_number=t.current_attempt
               ORDER BY t.created_at"""
        )
        for row in cancellation_rows:
            result_path = Path(row["result_path"])
            if result_path.exists():
                untracked_results.append(str(result_path))
                try:
                    self._capture_cancel_requested_result(row)
                    recovered_results.append(row["attempt_id"])
                except Exception:
                    rejected_results.append(row["attempt_id"])
        for row in cancellation_rows:
            try:
                cancellation_reconciled.append(self.cancel_task(row["task_id"]))
            except ConductorError as exc:
                cancellation_deferred.append(f"{row['task_id']}: {exc}")
            except Exception as exc:
                self.record_row_fault("recover.cancel_task", row, exc)
                cancellation_deferred.append(f"{row['task_id']}: {type(exc).__name__}")
        for row in self._active_runtime_rows():
            try:
                result_path = Path(row["result_path"])
                if not result_path.exists() or row["state"] not in {TaskState.LEASED, TaskState.RUNNING}:
                    continue
                untracked_results.append(str(result_path))
                try:
                    self.ingest_result(result_path)
                    if row["runtime_kind"] == "omp-acp":
                        continue
                    self.verify_attempt(row["attempt_id"], checks="job")     # (CHECKING: "not yet"; the result is recovered and the tick's sweep collects the checks)
                    recovered_results.append(row["attempt_id"])
                except Exception as exc:
                    if self._reject_or_defer_result("recover.ingest_active_result", row, exc):
                        rejected_results.append(row["attempt_id"])
            except Exception as exc:
                self.record_row_fault("recover.ingest_active_result", row, exc)
        authenticated_failed_runtimes = self.isolated_phase(
            "recover.authenticated_failed_runtimes", self._reconcile_authenticated_failed_acp_runtimes, default=[],
        ) or []
        # A restart may occur after capacity ownership was released but before
        # review ran.  These records have immutable finalization/verification
        # evidence, so continuation is result-first and idempotent; no worker
        # claim is recreated here.
        review_recovered = self.isolated_phase("recover.controller_rejected_reviews", self._recover_controller_rejected_reviews, default=[]) or []
        self.isolated_phase("recover.stranded_review_rework", self._recover_stranded_review_rework, default=[])   # P8-05
        verification_resumed = self._recover_interrupted_verification(("VERIFYING_CODE", "CODE_VALID"))
        pending_automation = self.db.query(
            """SELECT a.attempt_id FROM attempts a JOIN tasks t ON t.task_id=a.task_id
               JOIN plan_nodes pn ON pn.task_id=t.task_id
               JOIN structured_invocations si ON si.resulting_plan_id=pn.plan_id
              WHERE t.state IN ('RESULT_PENDING','DOC_IMPACT_CHECK','AUTOMATED_REVIEW')
                AND a.attempt_number=t.current_attempt
                AND si.invocation_kind='PLANNER' AND si.status='SUCCEEDED'
                AND t.risk_class IN ('LOW','MEDIUM')
              ORDER BY a.attempt_number"""
        )
        for row in pending_automation:
            try:
                self.continue_automated_pipeline(row["attempt_id"])
                automated_continued.append(row["attempt_id"])
            except Exception as exc:
                # Result/terminal proof remains authoritative for a result that is still arriving.  But once the candidate has been verified, a
                # failure here is the controller's own, and a task left in a review state with nothing moving is worse than asking a person (F-085).
                if not isinstance(exc, ConductorError):
                    self.record_row_fault("recover.continue_automated_pipeline", row, exc)
                try:
                    self._escalate_after_controller_failure(row, exc)
                except Exception as inner:   # noqa: BLE001 - tried again at the next start
                    self.record_row_fault("recover.escalate_after_controller_failure", row, inner)
        verification_resumed += self._recover_interrupted_verification(("DOC_IMPACT_CHECK",))
        late_rows = self.db.query(
            """SELECT a.attempt_id,a.result_path FROM attempts a
               JOIN tasks t ON t.task_id=a.task_id
               WHERE t.state='STALLED' AND a.result_packet_json IS NULL
                 AND a.attempt_number=t.current_attempt
                 AND a.status IN ('LEASE_EXPIRED','MISSING_RESULT','STALLED')"""
        )
        for row in late_rows:
            result_path = Path(row["result_path"])
            if not result_path.exists():
                continue
            untracked_results.append(str(result_path))
            try:
                self.ingest_result(result_path)
                self.verify_attempt(row["attempt_id"], checks="job")     # (CHECKING: "not yet")
                recovered_results.append(row["attempt_id"])
            except Exception:
                rejected_results.append(row["attempt_id"])
        for attempt in self.db.query("SELECT result_path FROM attempts WHERE result_packet_json IS NULL"):
            if Path(attempt["result_path"]).exists() and attempt["result_path"] not in untracked_results:
                untracked_results.append(attempt["result_path"])
        machine_reconciliation = self.isolated_phase("recover.reconcile_remote_machines", self.reconcile_remote_machines, default={}) or {}
        expired = self.isolated_phase("recover.expire_stale_leases", self.expire_stale_leases, default=[]) or []
        legacy_workers = self.db.query(
            "SELECT worker_id,herdr_pane_id FROM workers "
            "WHERE state IN ('LEASED','RUNNING') AND herdr_pane_id IS NOT NULL AND machine_id='local'"
        )
        if legacy_workers and self.herdr is None:   # the optional pane-based runtime is off, so a worker that lived in a pane cannot be shown to be alive
            missing_runtime.extend(row["worker_id"] for row in legacy_workers)
        elif legacy_workers:
            try:
                runtime_agents = self.herdr.list_agents()
                runtime_panes = {str(agent.get("pane_id")) for agent in runtime_agents}
                for row in legacy_workers:
                    if row["herdr_pane_id"] not in runtime_panes:
                        missing_runtime.append(row["worker_id"])
            except Exception:
                missing_runtime = ["HERDR_UNAVAILABLE"]
        # FR-01: a RUNNING job whose task has already left INTEGRATING (rejected, canceled, failed) can never
        # finish; close it so the repository's single writer slot is released, then resume only live jobs.
        integration_abandoned = self._abandon_orphaned_integration_jobs()
        intents_interrupted = self._finalize_interrupted_intents()
        active_integration = self.db.query(
            "SELECT task_id,integration_job_id,repository_id,attempt_id FROM integration_jobs WHERE status='RUNNING' ORDER BY created_at"
        )
        if self._metadata_flag("paused") or self._metadata_flag("emergency_stop"):
            integration_deferred = [row["task_id"] for row in active_integration]
        else:
            for row in active_integration:
                try:
                    integration_reconciled.append(self.integrate_task(row["task_id"], checks="job"))
                except Exception as exc:
                    # One failing job (Git timeout, busy database, unexpected state) must not stop recovery or
                    # serve startup; the job stays RUNNING and is retried by the next recovery.
                    self.record_row_fault("recover.integrate_task", row, exc)
                    integration_deferred.append(row["task_id"])
        # Schema-22 executions already exist durably; recovery only resumes
        # their result-first advance boundary and never materializes a saga.
        for row in self.db.query("SELECT execution_id FROM environment_executions ORDER BY sequence_id"):
            try:
                environment_reconciled.append({"execution_id": row["execution_id"], "nodes": self.environment_advance(row["execution_id"], reason="restart environment reconciliation", _allow_launch=False, checks="job")})
            except ConductorError as exc:
                environment_deferred.append(f"{row['execution_id']}: {exc}")
            except Exception as exc:
                self.record_row_fault("recover.environment_advance", row, exc)
                environment_deferred.append(f"{row['execution_id']}: {type(exc).__name__}")
        applied_retries = self.isolated_phase("recover.apply_due_retries", self.apply_due_retries, default=[]) or []
        # Publication recovery is observational only: status performs local
        # fact inspection but never invokes the exact-ref observer or appends.
        for row in self.db.query("SELECT intent_id FROM environment_publication_intents ORDER BY sequence_id"):
            try:
                status = self.environment_publication_status(row["intent_id"])
                if status["command_state"] in {"EXPIRED", "INVALIDATED"}: publication_attention.append(row["intent_id"])
            except ConductorError:
                publication_attention.append(row["intent_id"])
            except Exception as exc:
                self.record_row_fault("recover.publication_status", row, exc)
                publication_attention.append(row["intent_id"])
        # F-044: runner directories of runners killed with their controller (or abandoned qualification roots) are removed once
        # their process, lock, and recorded identity prove them gone; a runner that may still exist is kept and reported.
        runner_directories = self.isolated_phase("recover.sweep_runner_directories", lambda: self.sweep_runner_directories().summary(), default=None)
        # FC-27.2 (D-077): security-assessment steps a restart interrupted are settled from the database alone (no network): a submission not yet confirmed is resubmitted by the next cycle with the same key while the
        # service still keeps it, a submitted run is polled again, and anything else ends as an error in plain words.
        assessments_settled = self.isolated_phase("recover.assessment_runs", lambda: self.assessment_runs().recover(), default={}) or {}
        # D-029: a dashboard Fleet requalification whose process is gone is ended and the dispatch switches it turned on are restored from its record.
        from . import fleet_requalify
        requalify_settled = self.isolated_phase("recover.fleet_requalify_jobs", lambda: fleet_requalify.recover_jobs(self), default=[]) or []
        stranded_documentation = self.isolated_phase("recover.stranded_documentation", self._skip_stranded_documentation, default=[]) or []
        return {
            "expired_leases": expired,
            "machine_reconciliation": machine_reconciliation,
            "runner_directories": runner_directories,
            "released_capacity_claims": released_capacity_claims,
            "workers_missing_from_runtime": missing_runtime,
            "untracked_results": untracked_results,
            "recovered_results": recovered_results,
            "rejected_results": rejected_results,
            "authenticated_failed_runtimes": authenticated_failed_runtimes,
            "automated_continued": automated_continued,
            "stranded_documentation_skipped": stranded_documentation,
            "verification_resumed": verification_resumed,
            "review_recovered": review_recovered,
            "cancellation_reconciled": cancellation_reconciled,
            "cancellation_deferred": cancellation_deferred,
            "integration_reconciled": integration_reconciled,
            "integration_deferred": integration_deferred,
            "integration_abandoned": integration_abandoned,
            "intents_interrupted": intents_interrupted,
            "requalify_jobs_settled": requalify_settled,
            "interrupted_dispatches_reset": dispatches_reset,
            "end_checks_settled_unconfirmed": end_checks_settled,
            "environment_reconciled": environment_reconciled,
            "environment_deferred": environment_deferred,
            "applied_retries": applied_retries,
            "publication_attention": publication_attention,
            "assessments_settled": assessments_settled,
        }

    def _finalize_interrupted_intents(self) -> list[str]:
        """Finalize PENDING operator intents past their expiry as FAILED ``interrupted`` (FR-23).

        An intent still PENDING after its expiry was cut short (the controller stopped between acceptance and
        completion).  It is never reported as done; the ledger's finalize-once rule allows exactly this change.
        The operator replays with a new idempotency key after checking the target.
        """
        finalized: list[str] = []
        try:
            rows = self.db.query(
                "SELECT intent_id,intent_type,target FROM controller_intents WHERE outcome='PENDING' AND expires_at<? ORDER BY created_at",
                (utc_now(),),
            )
        except sqlite3.OperationalError:
            return finalized  # a database older than the intent ledger has nothing to finalize
        for row in rows:
            try:
                with self.db.transaction() as connection:
                    closed = connection.execute(
                        "UPDATE controller_intents SET outcome='FAILED',result_json=?,completed_at=? WHERE intent_id=? AND outcome='PENDING'",
                        (json.dumps({"error": "interrupted"}, sort_keys=True), utc_now(), row["intent_id"]),
                    )
                    if closed.rowcount:
                        self.db.audit(
                            connection, actor="controller", event_type="INTENT_INTERRUPTED",
                            reason=f"{row['intent_type']} was still pending after its expiry; recorded as interrupted",
                            controller_version=__version__, policy_version=self.policy.version,
                            details={"intent_type": row["intent_type"], "target": row["target"], "outcome": "FAILED"},
                            correlation={"intent_id": row["intent_id"], "outcome_class": "FAILED"},
                        )
                        finalized.append(row["intent_id"])
            except Exception as exc:
                self.record_row_fault("recover.finalize_interrupted_intent", row, exc)
        return finalized

    def _abandon_orphaned_integration_jobs(self) -> list[str]:
        """Mark RUNNING integration jobs whose task is not INTEGRATING as ABANDONED (FR-01), one job at a time."""
        abandoned: list[str] = []
        rows = self.db.query(
            """SELECT j.integration_job_id,j.task_id,j.attempt_id,j.repository_id,j.candidate_sha,t.state task_state
               FROM integration_jobs j LEFT JOIN tasks t ON t.task_id=j.task_id
               WHERE j.status='RUNNING' ORDER BY j.created_at"""
        )
        for row in rows:
            if row["task_state"] == TaskState.INTEGRATING:
                continue
            self._stop_integration_job(row["integration_job_id"], wait=True)       # P6-02: a check job is stopped before its worktree can be touched
            try:
                with self.db.transaction() as connection:
                    closed = connection.execute(
                        "UPDATE integration_jobs SET status='ABANDONED',completed_at=?,verification_json=? "
                        "WHERE integration_job_id=? AND status='RUNNING'",
                        (utc_now(), json.dumps({"abandoned": "task is no longer INTEGRATING", "task_state": row["task_state"]}, sort_keys=True), row["integration_job_id"]),
                    )
                    if closed.rowcount:
                        self.db.audit(
                            connection, actor="controller", event_type="INTEGRATION_ABANDONED",
                            reason="restart reconciliation closed an integration job whose task left INTEGRATING",
                            controller_version=__version__, policy_version=self.policy.version,
                            repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                            commit_sha=row["candidate_sha"], details={"task_state": row["task_state"], "worktree_preserved": True},
                            correlation=self._correlation(connection, row["attempt_id"], integration_job_id=row["integration_job_id"], outcome_class="RECOVERED"),
                        )
                        abandoned.append(row["integration_job_id"])
            except Exception as exc:
                self.record_row_fault("recover.abandon_integration_job", row, exc)
        return abandoned

    def gc_candidates(self) -> dict[str, list[str]]:
        protected_states = {
            TaskState.RUNNING, TaskState.BLOCKED, TaskState.VERIFYING_CODE, TaskState.DOCUMENTING,
            TaskState.VERIFYING_DOCS, TaskState.READY_FOR_INTEGRATION, TaskState.AUTOMATED_REVIEW, TaskState.INTEGRATING,
            TaskState.CANCEL_REQUESTED,
        }
        rows = self.db.query(
            """SELECT w.worktree_path,t.state,w.state worktree_state FROM worktrees w
               JOIN tasks t ON t.task_id=w.task_id"""
        )
        safe = [row["worktree_path"] for row in rows if TaskState(row["state"]) not in protected_states and row["worktree_state"] in {"OBSOLETE","ABANDONED"}]
        return {"worktrees": safe, "branches": [], "results": [], "sessions": []}
