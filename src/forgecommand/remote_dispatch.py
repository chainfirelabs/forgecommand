"""Remote machine dispatch, lease reconciliation, cancellation, and capability registration (FR-43: moved verbatim from controller.py)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from . import __version__, folder_snapshot
from .capabilities import WorkerCapability
from .database import utc_now
from .machines import LOCAL_MACHINE_ID, InspectState, MachineContactError, load_machine_snapshot
from .errors import ConductorError
from .project_cache import ACCESS_RELEASE_PREFIX, CACHE_RELEASE_PREFIX, SPACE_GUARD_CHARGED_REASON, SPACE_GUARD_UNCHARGED_REASON, SPACE_PREFIX, UNCHARGED_ATTEMPT_STATUS, UNCHARGED_LIMIT, UNCHARGED_PREFIX
from .result_transfer_controller import TRANSIENT_REJECTIONS, TransferBlocked
from .qualification_gate import runtime_adapter_of
from .runtime.acp import RUNTIME_ADAPTER_ID, RUNTIME_SESSION_REUSED, SESSION_REUSED_NEXT_STEP, SESSION_REUSED_WORDS, is_session_reuse, sha256 as acp_sha256
from .states import TaskState, validate_transition
from .worker_protocol import SILENT_MACHINE_SECONDS


def remote_slots(packet: Any) -> int:
    """The slots a remote step claims: its plan's capability requirement, else one.  An environment packet has no plan context, so it claims one, the same
    as the environment claim (RC-E1 pins the two together)."""
    return int((packet.get("plan_context") or {}).get("capability_requirement", {}).get("slots", 1))


class InterruptPending(ConductorError):
    """An interrupt of a step on another machine was sent but the machine has not confirmed the stop yet; the restart it owes is recorded and happens when it does."""


class RemoteDispatchMixin:
    def _active_remote_rows(self) -> list[Any]:
        return self.db.query(
            """SELECT w.worker_id,l.machine_id,l.lease_id,l.state lease_state,l.lease_expires,l.attempt_id,
                      a.dispatch_id,t.task_id,t.state task_state,t.repository_id,r.runner_id,r.state runtime_state
               FROM leases l JOIN workers w ON w.worker_id=l.worker_id
               JOIN attempts a ON a.attempt_id=l.attempt_id JOIN tasks t ON t.task_id=l.task_id
               LEFT JOIN runtime_runs r ON r.attempt_id=a.attempt_id AND r.runtime_kind='omp-acp'
               WHERE l.machine_id<>'local' AND l.state IN ('ACTIVE','SUSPENDED')
               ORDER BY l.lease_started,l.lease_id"""
        )

    def _inspect_remote(self, row: Any) -> Any:
        """Ask the adapter; any failure, missing adapter, or unknown machine is no evidence."""
        adapter = self.machine_adapter
        if adapter is None or not row["runner_id"]:
            return None
        with self.db.transaction(immediate=False) as connection:
            snapshot = load_machine_snapshot(connection, str(row["machine_id"]))
        if snapshot is None:
            return None
        try:
            return adapter.inspect(
                str(row["machine_id"]), runner_id=str(row["runner_id"]), dispatch_id=str(row["dispatch_id"]),
            ).normalized()
        except MachineContactError:
            return None
        except Exception:
            # An adapter that misbehaves is untrusted evidence, not a verdict.
            return None

    def _suspend_remote_lease(self, row: Any, *, reason: str) -> bool:
        """One transaction: task RECONCILE_PENDING, lease SUSPENDED, claim untouched, no failure recorded."""
        with self.db.transaction() as connection:
            lease = connection.execute("SELECT state FROM leases WHERE lease_id=?", (row["lease_id"],)).fetchone()
            task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            if lease is None or lease["state"] != "ACTIVE" or task is None:
                return False
            if TaskState(task["state"]) not in {TaskState.LEASED, TaskState.RUNNING}:
                return False
            connection.execute("UPDATE leases SET state='SUSPENDED' WHERE lease_id=?", (row["lease_id"],))
            self._record_direct_task_transition(
                connection, task_id=str(row["task_id"]), repository_id=str(task["repository_id"]),
                attempt_id=str(row["attempt_id"]), source=TaskState(task["state"]),
                target=TaskState.RECONCILE_PENDING, reason=reason,
            )
            self.db.audit(
                connection, actor="controller", event_type="REMOTE_LEASE_SUSPENDED", reason=reason,
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=task["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                details={"lease_id": row["lease_id"], "machine_id": row["machine_id"], "claim": "held", "failure_recorded": False},
                correlation=self._correlation(connection, row["attempt_id"], lease_id=row["lease_id"], machine_id=row["machine_id"], outcome_class="DEFERRED"),
            )
        return True

    def _resolve_remote_lease(self, row: Any, *, target: TaskState, reason: str, evidence_digest: str | None = None) -> bool:
        """Apply adapter evidence for a remote lease: back to RUNNING, or to the RESULT_PENDING gate."""
        with self.db.transaction() as connection:
            lease = connection.execute("SELECT state FROM leases WHERE lease_id=?", (row["lease_id"],)).fetchone()
            task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            if lease is None or task is None or lease["state"] not in {"ACTIVE", "SUSPENDED"}:
                return False
            source = TaskState(task["state"])
            if source == target:
                return False
            if source not in {TaskState.LEASED, TaskState.RUNNING, TaskState.RECONCILE_PENDING}:
                # FR-01: the task already left the states adapter evidence can resolve (for example it was moved to
                # REWORK before the machine reported EXITED).  Refuse without raising so the pass continues; the lease
                # stays held and the refusal is recorded once per distinct situation.
                refusal = {"lease_id": str(row["lease_id"]), "task_state": str(source), "requested_target": str(target), "claim": "held"}
                encoded = json.dumps(refusal, sort_keys=True)
                if connection.execute(
                    "SELECT 1 FROM audit_events WHERE event_type='REMOTE_RECONCILE_REFUSED' AND attempt_id=? AND details_json=? LIMIT 1",
                    (row["attempt_id"], encoded),
                ).fetchone() is None:
                    self.db.audit(
                        connection, actor="controller", event_type="REMOTE_RECONCILE_REFUSED",
                        reason="machine evidence arrived after the task left a state it can resolve; the lease stays held",
                        controller_version=__version__, policy_version=self.policy.version,
                        repository_id=task["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                        details=refusal,
                        correlation=self._correlation(connection, row["attempt_id"], lease_id=row["lease_id"], machine_id=row["machine_id"], outcome_class="DENIED"),
                    )
                return False
            now = datetime.now(UTC)
            connection.execute(
                "UPDATE leases SET state='ACTIVE',last_heartbeat=?,lease_expires=? WHERE lease_id=?",
                (now.isoformat(timespec="seconds"), (now + timedelta(seconds=300)).isoformat(timespec="seconds"), row["lease_id"]),
            )
            if source == TaskState.LEASED and target == TaskState.RESULT_PENDING:
                self._record_direct_task_transition(
                    connection, task_id=str(row["task_id"]), repository_id=str(task["repository_id"]),
                    attempt_id=str(row["attempt_id"]), source=source, target=TaskState.RUNNING, reason=reason,
                )
                source = TaskState.RUNNING
            self._record_direct_task_transition(
                connection, task_id=str(row["task_id"]), repository_id=str(task["repository_id"]),
                attempt_id=str(row["attempt_id"]), source=source, target=target, reason=reason,
            )
            if target == TaskState.RESULT_PENDING and row["runner_id"]:
                connection.execute(
                    "UPDATE runtime_runs SET state='EXITED',completed_at=?,evidence_json=? WHERE runner_id=? AND state NOT IN ('EXITED','FAILED','LOST')",
                    (now.isoformat(timespec="seconds"), json.dumps({
                        "remote_exit_evidence_digest": evidence_digest, "provenance": "machine-adapter",
                        # The digest is sha256 of the canonical ResultManifest (result_transfer.ResultManifest.digest);
                        # a transfer is authorized only when a fresh manifest hashes to exactly this value.
                        "evidence_digest_definition": "sha256(canonical ResultManifest 1.0)",
                    }, sort_keys=True), row["runner_id"]),
                )
            self.db.audit(
                connection, actor="controller", event_type="REMOTE_RECONCILED", reason=reason,
                controller_version=__version__, policy_version=self.policy.version,
                repository_id=task["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                details={"lease_id": row["lease_id"], "machine_id": row["machine_id"], "outcome": str(target),
                         "evidence_digest": evidence_digest, "claim": "held", "accepted": False},
                correlation=self._correlation(connection, row["attempt_id"], lease_id=row["lease_id"], machine_id=row["machine_id"], outcome_class="RECOVERED"),
            )
        return True

    def _finalize_remote_cancel(self, row: Any, *, proof: str) -> bool:
        with self.db.transaction() as connection:
            task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            if task is None or task["state"] != TaskState.CANCEL_REQUESTED:
                return False
            connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=?", (row["lease_id"],))
            connection.execute(
                "UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'",
                (utc_now(), row["attempt_id"]),
            )
            connection.execute("UPDATE workers SET state='CANCELED',last_seen=? WHERE worker_id=?", (utc_now(), row["worker_id"]))
            connection.execute("UPDATE attempts SET status='CANCELED',completed_at=? WHERE attempt_id=?", (utc_now(), row["attempt_id"]))
            self._record_direct_task_transition(
                connection, task_id=str(row["task_id"]), repository_id=str(task["repository_id"]),
                attempt_id=str(row["attempt_id"]), source=TaskState.CANCEL_REQUESTED, target=TaskState.CANCELED,
                reason="remote machine proved the worker stopped",
            )
            self.db.audit(
                connection, actor="controller", event_type="CANCELLATION_COMPLETED",
                reason="remote machine proved the worker stopped", controller_version=__version__,
                policy_version=self.policy.version, repository_id=task["repository_id"], task_id=row["task_id"],
                attempt_id=row["attempt_id"], details={"lease_id": row["lease_id"], "machine_id": row["machine_id"], "proof": proof[:200]},
                correlation=self._correlation(connection, row["attempt_id"], lease_id=row["lease_id"], machine_id=row["machine_id"], outcome_class="CANCELED"),
            )
        return True

    def reconcile_remote_machines(self) -> dict[str, list[str]]:
        """Reconcile every remote lease through the adapter; never through local evidence.

        Missing, stale, UNKNOWN, or unauthenticated adapter answers keep work
        held.  Only RUNNING, EXITED with an evidence digest, or ABSENT with a
        proof change anything; an EXITED result stops at RESULT_PENDING and is
        never accepted here (its bundle is then transferred, quarantined and
        verified by the controller; Stage 18a does that transfer automatically).

        Stage 18a: a machine that stays silent for ten minutes in RECONCILE_PENDING is
        declared silent and its step is retried elsewhere (or offered, by policy); a machine
        that stopped itself after losing contact is treated the same way; an interrupt
        completes on the machine's stop proof.
        """
        outcome: dict[str, list[str]] = {
            "suspended": [], "resumed": [], "result_pending": [], "stalled": [], "pending": [],
            "canceled": [], "orphan_machine_claims": [], "interrupted": [], "silent": [], "transferred": [],
        }
        now = utc_now()
        for row in self._active_remote_rows():
            try:
                self._reconcile_remote_row(row, outcome, now)
            except Exception as exc:
                self.record_row_fault("reconcile_remote_machines.row", row, exc)
        outcome["result_transfers_resumed"] = self.reconcile_result_transfers()
        try:
            folder_snapshot.mark_unconfirmed(self.db, datetime.now(UTC))      # RC-F2b: a shared-folder copy whose machine has not confirmed its removal
        except Exception as exc:  # noqa: BLE001 - the copy sweep never stops the reconcile; the fault is recorded
            self.record_phase_fault("reconcile_remote_machines.copies", exc)
        return outcome

    def _reconcile_remote_row(self, row: Any, outcome: dict[str, list[str]], now: str) -> None:
        """Reconcile one remote lease through the adapter (the whole pass runs this for every row; an interrupt or a cancel runs it for the one row it is waiting on)."""
        label = f"{row['worker_id']}:{row['machine_id']}"
        state = TaskState(row["task_state"])
        with self.db.transaction(immediate=False) as connection:
            known = load_machine_snapshot(connection, str(row["machine_id"])) is not None
        if not known:
            # An orphan claim on an unregistered machine is held, visibly.
            outcome["orphan_machine_claims"].append(label)
            self._record_release_withheld(
                str(row["lease_id"]), attempt_id=str(row["attempt_id"]), task_id=str(row["task_id"]),
                pane_id=None, code="MACHINE_UNKNOWN", requested_reason="orphan claim on an unregistered machine",
            )
        inspected = self._inspect_remote(row) if known else None
        if state == TaskState.CANCEL_REQUESTED:
            if inspected is not None and inspected.state == InspectState.ABSENT:
                if self._finalize_remote_cancel(row, proof=str(inspected.proof)):
                    outcome["canceled"].append(label)
            elif inspected is not None and inspected.state == InspectState.EXITED:
                if self._finalize_remote_cancel(row, proof=f"exited:{inspected.evidence_digest}"):
                    outcome["canceled"].append(label)
            else:
                outcome["pending"].append(label)
            return
        if state == TaskState.RESULT_PENDING and row["lease_state"] == "ACTIVE":
            if self._auto_transfer_remote_result(row):
                outcome["transferred"].append(label)
            return  # the remote result awaits repatriation; nothing else to reconcile
        if inspected is None or inspected.state == InspectState.UNKNOWN:
            if row["lease_state"] == "ACTIVE" and row["lease_expires"] < now:
                if self._suspend_remote_lease(row, reason="contact with the machine is stale; waiting to reconcile"):
                    outcome["suspended"].append(label)
                    return
            if row["lease_state"] == "SUSPENDED" or state == TaskState.RECONCILE_PENDING:
                if self._silent_for_too_long(row) and self._stall_silent_machine(row, why="the machine did not answer for ten minutes"):
                    outcome["silent"].append(label)
                    return
                outcome["pending"].append(label)
            return
        if inspected.state == InspectState.RUNNING:
            if row["lease_state"] == "SUSPENDED":
                if self._resolve_remote_lease(row, target=TaskState.RUNNING, reason="machine reports the runner is still running"):
                    outcome["resumed"].append(label)
            elif row["lease_state"] == "ACTIVE":
                if str(row["lease_expires"]) > (datetime.now(UTC) + timedelta(seconds=150)).isoformat(timespec="seconds"):
                    return   # the lease was extended a moment ago; one heartbeat row per pass would only fill the table
                try:
                    self.leases.heartbeat(str(row["lease_id"]), "thinking", "machine", {"runner_id": row["runner_id"]})
                    outcome["resumed"].append(label)
                except ConductorError:
                    outcome["pending"].append(label)
            return
        if inspected.state == InspectState.EXITED:
            if self._resolve_remote_lease(
                row, target=TaskState.RESULT_PENDING, reason="machine reports the runner exited; result awaits repatriation",
                evidence_digest=inspected.evidence_digest,
            ):
                outcome["result_pending"].append(label)
            return
        if inspected.state == InspectState.ABSENT:
            adapter = self.machine_adapter
            pending = getattr(adapter, "pending_command", None)
            if pending is not None and pending(str(row["dispatch_id"]), "interrupt"):
                if self._finalize_remote_interrupt(row, proof=str(inspected.proof)):
                    outcome["interrupted"].append(label)
                    self._perform_owed_interrupt_retry(row)
                return
            if self._job_stop_kind(row) == "fenced":
                if self._stall_silent_machine(row, why="the machine stopped the agent itself after losing contact with the controller"):
                    outcome["silent"].append(label)
                return
            if self.prerequisite_failed_uncharged(row) and self._stall_active_lease(
                    str(row["lease_id"]), reason="the machine accepted the step and then could not prepare the project copy, so the step never ran; it is not charged",
                    lease_state="RELEASED", worker_state="MISSING_RESULT", attempt_status=UNCHARGED_ATTEMPT_STATUS, machine_proof=str(inspected.proof), uncharged=True):
                outcome["stalled"].append(label)
                return
            ran = self._space_stop_ran(row)      # P2 (ECO-D-133): a job the controller recorded as accepted was stopped by the worker's runtime free-space guard: it WAS running
            if self.space_refused_uncharged(row) and self._stall_active_lease(
                    str(row["lease_id"]), reason=(SPACE_GUARD_UNCHARGED_REASON if ran else
                                                  "the machine refused the step for want of disk space before it made the working copy, so the step never ran; it is not charged"),
                    lease_state="RELEASED", worker_state="MISSING_RESULT", attempt_status=UNCHARGED_ATTEMPT_STATUS, machine_proof=str(inspected.proof), uncharged=True):
                outcome["stalled"].append(label)
                return
            if self._released_by_access_removal(row) and self._stall_active_lease(
                    str(row["lease_id"]), reason="the step was released before the machine accepted it (its access was removed), so the step never ran; it is not charged",
                    lease_state="RELEASED", worker_state="MISSING_RESULT", attempt_status=UNCHARGED_ATTEMPT_STATUS, machine_proof=str(inspected.proof), uncharged=True):
                outcome["stalled"].append(label)
                return
            if self.cache_released_uncharged(row) and self._stall_active_lease(
                    str(row["lease_id"]), reason="the step was released before the machine accepted it (its project copy missed twice), so the step never ran; it is not charged",
                    lease_state="RELEASED", worker_state="MISSING_RESULT", attempt_status=UNCHARGED_ATTEMPT_STATUS, machine_proof=str(inspected.proof), uncharged=True):
                outcome["stalled"].append(label)
                return
            cache_charged = self._cache_release_marker(row)      # ECO-D-130: the charged fourth cache release still tells the person it was the project copy
            space_charged = self._space_marker(row)      # B2 (ECO-D-130): the charged fourth refusal still tells the person it was disk space
            if self._stall_active_lease(
                str(row["lease_id"]), reason=((SPACE_GUARD_CHARGED_REASON if ran else
                                               "the machine refused the step for want of disk space (insufficient disk space) and has done so too often, so this attempt is charged; free disk space on the machine or choose another")
                                              if space_charged else
                                              "the machine's project copy missed twice too often (the step was released before the machine accepted it, more than three times), so this attempt is charged; check the machine's project copy or choose another"
                                              if cache_charged else "machine proved the runner absent without a ResultPacket"),
                lease_state="RELEASED", worker_state="MISSING_RESULT", attempt_status="MISSING_RESULT",
                machine_proof=str(inspected.proof),
            ):
                outcome["stalled"].append(label)


    _AUTO_TRANSFER_PAUSE_SECONDS = 30.0

    def _silent_for_too_long(self, row: Any) -> bool:
        """True when the step has been waiting in RECONCILE_PENDING for longer than the silent-machine time (judged on the controller's clock from its own suspension record)."""
        rows = self.db.query(
            "SELECT occurred_at FROM audit_events WHERE event_type='REMOTE_LEASE_SUSPENDED' AND attempt_id=? ORDER BY audit_id DESC LIMIT 1", (row["attempt_id"],))
        if not rows:
            return False
        limit = (datetime.now(UTC) - timedelta(seconds=SILENT_MACHINE_SECONDS)).isoformat(timespec="seconds")
        return str(rows[0]["occurred_at"]) <= limit

    def prerequisite_failed_uncharged(self, row: Any) -> bool:
        """FC-PX-11 (a): True when the job's stop record is the controller's own marker for a prerequisite that failed after accept (written by ``WorkerService.stopped``), and the step has
        not already been released this way ``UNCHARGED_LIMIT`` times (a machine that fails every time is charged like any other failure)."""
        rows = self.db.query("SELECT stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (row["dispatch_id"],))
        if not rows or rows[0]["stop_kind"] != "failed" or not str(rows[0]["stop_proof"] or "").startswith(UNCHARGED_PREFIX):
            return False
        used = self.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=? AND status=?", (row["task_id"], UNCHARGED_ATTEMPT_STATUS))[0][0]
        return int(used) < UNCHARGED_LIMIT

    def _space_marker(self, row: Any) -> bool:
        rows = self.db.query("SELECT stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (row["dispatch_id"],))
        return bool(rows) and rows[0]["stop_kind"] == "failed" and str(rows[0]["stop_proof"] or "").startswith(SPACE_PREFIX)

    def _space_stop_ran(self, row: Any) -> bool:
        """P2 (ECO-D-133): True when the disk-space stop record is for a job the controller itself recorded as accepted (``accepted_at``), which is the worker's runtime free-space guard stopping a step
        that WAS running; a refusal before the working copy (never accepted) is False.  The decision is the controller's own record, not the proof text the worker sent."""
        rows = self.db.query("SELECT accepted_at FROM worker_jobs WHERE job_id=?", (row["dispatch_id"],))
        return bool(rows) and rows[0]["accepted_at"] is not None and self._space_marker(row)

    def space_refused_uncharged(self, row: Any) -> bool:
        """ECO-D-121(a): True when the job's stop record is the controller's own marker for a refusal for want of disk space (written by ``WorkerService.stopped``) and the step has not
        already been released uncharged ``UNCHARGED_LIMIT`` times (the counter is shared with the prerequisite release).  Re-offer behaviour: each uncharged release is an immediate retry
        that may go to any eligible machine; from the fourth refusal on the stop is charged like any other failure, so attempt_limit ends the retries and the step is never re-offered
        endlessly."""
        rows = self.db.query("SELECT stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (row["dispatch_id"],))
        if not rows or rows[0]["stop_kind"] != "failed" or not str(rows[0]["stop_proof"] or "").startswith(SPACE_PREFIX):
            return False
        used = self.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=? AND status=?", (row["task_id"], UNCHARGED_ATTEMPT_STATUS))[0][0]
        return int(used) < UNCHARGED_LIMIT

    def _never_accepted_proof(self, row: Any) -> str | None:
        rows = self.db.query("SELECT stop_kind,stop_proof FROM worker_jobs WHERE job_id=? AND state IN ('WITHDRAWN','STOPPED')", (row["dispatch_id"],))
        if not rows or rows[0]["stop_kind"] != "never-accepted":
            return None
        return str(rows[0]["stop_proof"] or "")

    def _released_by_access_removal(self, row: Any) -> bool:
        """ECO-D-114: True when the job was handed out but not accepted and an access removal released it (the controller's own marker in the never-accepted stop record).  It never ran, so the
        attempt is not charged, however often it happens: the removal is a person's act, not the machine's fault, and the machine no longer has the access to be chosen again."""
        return (self._never_accepted_proof(row) or "").startswith(ACCESS_RELEASE_PREFIX)

    def _cache_release_marker(self, row: Any) -> bool:
        return (self._never_accepted_proof(row) or "").startswith(CACHE_RELEASE_PREFIX)

    def cache_released_uncharged(self, row: Any) -> bool:
        """ECO-D-130 (C8): True when the controller released the job before accept because the machine's project copy missed twice, and the step has not already been released uncharged
        ``UNCHARGED_LIMIT`` times (the counter is shared with the prerequisite and space releases).  A machine whose copy misses every time is charged like any other failure from the fourth
        release on, so attempt_limit ends the retries and the step is never re-offered endlessly."""
        if not self._cache_release_marker(row):
            return False
        used = self.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=? AND status=?", (row["task_id"], UNCHARGED_ATTEMPT_STATUS))[0][0]
        return int(used) < UNCHARGED_LIMIT

    def _job_stop_kind(self, row: Any) -> str | None:
        rows = self.db.query("SELECT stop_kind FROM worker_jobs WHERE job_id=?", (row["dispatch_id"],))
        return None if not rows else rows[0]["stop_kind"]

    def _stall_silent_machine(self, row: Any, *, why: str) -> bool:
        """The machine went silent: stall the attempt, release its claim, and decide the retry by the ``remote.silent_machine`` setting.  Whatever the machine still holds is
        asked for when it returns (``recover``) and is never applied."""
        from .settings_store import SettingsStore
        mode = SettingsStore(self.db).current().silent_machine
        # RC-E2: an environment part has no generic retry.  Its attempt (known by its binding row) stops for a person, in the same transaction as the stall, and
        # is never restarted or sent again.  The words name the machine (the controller's own record of it) and the part.
        environment = self.db.query("SELECT execution_id,node_id FROM environment_attempt_bindings WHERE attempt_id=?", (row["attempt_id"],))
        stop_words = None
        if environment:
            from .environment_saga import ENVIRONMENT_SILENT_POLICY, machine_lost_words
            mode = ENVIRONMENT_SILENT_POLICY
            stop_words = machine_lost_words(self._machine_display_name(str(row["machine_id"])), str(environment[0]["node_id"]), fenced=self._job_stop_kind(row) == "fenced")

        def together(connection: Any) -> None:
            connection.execute("UPDATE worker_jobs SET state='SILENT',silent_at=? WHERE job_id=? AND state IN ('OFFERED','GRANTED','ACCEPTED')", (utc_now(), row["dispatch_id"]))
            # (a machine adapter that keeps no job record has nothing to ask for; the command needs the job row it belongs to)
            connection.execute("INSERT OR IGNORE INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) SELECT ?,?,?,?,? WHERE EXISTS (SELECT 1 FROM worker_jobs WHERE job_id=?)",
                               (row["dispatch_id"], "recover", utc_now(), "controller", "the controller moved on; hand over the partial work", row["dispatch_id"]))
            if environment:
                node = connection.execute("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND node_id=?",
                                          (environment[0]["execution_id"], environment[0]["node_id"])).fetchone()
                if node is not None:
                    self._stop_environment_for_human_on(connection, str(environment[0]["execution_id"]), node, str(row["attempt_id"]), actor="controller", reason=str(stop_words))
            self.db.audit(
                connection, actor="controller", event_type="MACHINE_SILENT", reason=f"the machine went silent: {why}",
                controller_version=__version__, policy_version=self.policy.version, task_id=row["task_id"], attempt_id=row["attempt_id"],
                details={"machine_id": row["machine_id"], "policy": mode, "claim": "released", "partial_work": "asked for when the machine returns; never applied"},
                correlation=self._correlation(connection, row["attempt_id"], lease_id=row["lease_id"], machine_id=row["machine_id"], outcome_class="DEFERRED"),
            )

        stalled = self._stall_active_lease(
            str(row["lease_id"]), reason=f"the machine went silent: {why}", lease_state="EXPIRED", worker_state="STALLED", attempt_status="STALLED", silent_machine=mode, inside=together,
        )
        if stalled:
            # No new work goes to a machine that is not answering: its reachability is recorded as not ready until it reports again.
            try:
                observed = datetime.now(UTC)
                self.machines.record_observation(str(row["machine_id"]), "REACHABILITY", "NOT_READY", observed_at=observed, stale_after=observed + timedelta(seconds=300),
                                                 evidence={"reason": "the machine went silent"}, actor="controller")
            except ConductorError:
                pass
        return stalled

    def _finalize_remote_interrupt(self, row: Any, *, proof: str) -> bool:
        """The machine proved the agent stopped after an interrupt: the step ends STALLED (the state a retry starts from) with its partial work kept, exactly as a local interrupt."""
        with self.db.transaction() as connection:
            task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            if task is None or TaskState(task["state"]) not in {TaskState.LEASED, TaskState.RUNNING, TaskState.RECONCILE_PENDING}:
                return False
            connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id=?", (row["lease_id"],))
            connection.execute("UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'", (utc_now(), row["attempt_id"]))
            connection.execute("UPDATE workers SET state='INTERRUPTED',last_seen=? WHERE worker_id=?", (utc_now(), row["worker_id"]))
            connection.execute("UPDATE worktrees SET state='PRESERVED' WHERE attempt_id=?", (row["attempt_id"],))
            connection.execute("UPDATE attempts SET status='INTERRUPTED',completed_at=? WHERE attempt_id=?", (utc_now(), row["attempt_id"]))
            self._record_direct_task_transition(
                connection, task_id=str(row["task_id"]), repository_id=str(task["repository_id"]), attempt_id=str(row["attempt_id"]),
                source=TaskState(task["state"]), target=TaskState.STALLED, reason="worker stopped by a person's direction; partial state preserved",
            )
            self.db.audit(
                connection, actor="controller", event_type="ATTEMPT_INTERRUPTED", reason="worker stopped by a person's direction; partial state preserved",
                controller_version=__version__, policy_version=self.policy.version, repository_id=task["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                details={"lease_id": row["lease_id"], "machine_id": row["machine_id"], "proof": proof[:200], "partial_work": "kept as evidence when the machine hands it over; never applied"},
                correlation=self._correlation(connection, row["attempt_id"], lease_id=row["lease_id"], machine_id=row["machine_id"], outcome_class="CANCELED"),
            )
        return True

    def _auto_transfer_remote_result(self, row: Any) -> bool:
        """Bring a finished remote result home: the existing transfer, quarantine, re-creation and verification, unchanged, started by the controller instead of a person.

        A result the controller rejects (a damaged bundle, a change outside the task's scope) is rejected like any worker result: the step goes to rework.  A transfer that could
        not finish for a reason that is not the worker's (the controller's disk, a timeout) is tried again after a pause."""
        import time as _time
        paused = getattr(self, "_auto_transfer_after", None)
        if paused is None:
            paused = self._auto_transfer_after = {}
        attempt_id = str(row["attempt_id"])
        if paused.get(attempt_id, 0.0) > _time.monotonic() or self.machine_adapter is None:
            return False
        standing = self.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (row["machine_id"],))
        if not standing or standing[0]["state"] != "APPROVED":
            # A machine that is no longer approved (revoked or refused after it ran the step) is not trusted to hand a result in by itself.  Nothing is fetched or verified; the step
            # waits for a person, who can retry it on another machine or cancel it.  (A person can still ask for the transfer with `result transfer`.)
            if not self.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_RESULT_HELD' AND attempt_id=?", (attempt_id,)):
                with self.db.transaction() as connection:
                    self.db.audit(
                        connection, actor="controller", event_type="REMOTE_RESULT_HELD",
                        reason=f"machine {self._machine_display_name(str(row['machine_id']))} finished this step but is no longer approved, so its result was not fetched; retry the step on another machine or cancel it",
                        controller_version=__version__, policy_version=self.policy.version, repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=attempt_id,
                        details={"machine_id": row["machine_id"], "machine_state": None if not standing else standing[0]["state"]})
            return False
        existing = self._transfer_rows(attempt_id)
        if any(item["state"] == "REJECTED" for item in existing) and not any(item["state"] in ("REQUESTED", "RECEIVED", "QUARANTINED", "VERIFIED") for item in existing):
            rejected = [item for item in existing if item["state"] == "REJECTED"]
            if rejected[-1]["rejection_code"] not in TRANSIENT_REJECTIONS:
                return False   # rejected for the result's own reason: the step was sent to rework then, or a person asks again with `result transfer`
            if self.transient_rejection_count(attempt_id) >= self.MAX_TRANSIENT_TRANSFER_REJECTIONS:
                self.alert_transfer_needs_person(attempt_id, f"It tried {self.MAX_TRANSIENT_TRANSFER_REJECTIONS} times and each try failed because of a problem on the controller.", code=str(rejected[-1]["rejection_code"]))
                return False
        paused[attempt_id] = _time.monotonic() + self._AUTO_TRANSFER_PAUSE_SECONDS
        try:
            result = self.transfer_result(attempt_id, actor="controller", reason="the machine finished; the controller fetched and checked its result")
        except TransferBlocked as exc:
            self.alert_transfer_needs_person(attempt_id, str(exc))
            return False
        except ConductorError:
            return False
        self.settle_transfer_outcome(attempt_id, result)
        if result.get("outcome") == "VERIFIED":
            self._continue_after_remote_transfer(attempt_id)
            return True
        return False

    def _continue_after_remote_transfer(self, attempt_id: str) -> None:
        """The result is home, quarantined and re-created as the controller's own candidate: verification, review and integration continue exactly as for a local worker's result."""
        context = self._transfer_context(attempt_id)
        try:
            if self._needs_automated_review(attempt_id):
                self.continue_automated_pipeline(attempt_id)
            else:
                self.verify_attempt(attempt_id, checks="job")      # CHECKING: not yet; the tick's sweep collects the result and continues
        except Exception as exc:  # noqa: BLE001 - the same handling a local result gets
            self._reject_result_artifact({
                "runtime_kind": "machine-adapter", "attempt_id": attempt_id, "lease_id": context["lease_id"], "worker_id": context["worker_id"],
                "repository_id": context["repository_id"], "task_id": context["task_id"], "result_path": context["result_path"],
            }, exc)

    def _continue_transferred_results(self) -> list[str]:
        """After a restart (or a failure between the transfer and its follow-up): results that came home verified but have not been verified by the controller yet continue now."""
        found: list[str] = []
        for row in self.db.query(
            """SELECT a.attempt_id FROM attempts a JOIN tasks t ON t.task_id=a.task_id JOIN result_transfers r ON r.attempt_id=a.attempt_id
               WHERE t.state='RESULT_PENDING' AND r.state='VERIFIED' AND a.result_packet_json IS NOT NULL AND a.attempt_number=t.current_attempt
                 AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.attempt_id=a.attempt_id AND l.state IN ('ACTIVE','SUSPENDED'))"""):
            try:
                self._continue_after_remote_transfer(str(row["attempt_id"]))
                found.append(str(row["attempt_id"]))
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("continue_transferred_results", row, exc)
        return found

    def _cancel_remote(self, task_id: str, row: Any) -> dict[str, Any]:
        """Cancel remote work: request a stop, keep the claim until the machine proves it stopped."""
        adapter = self.machine_adapter
        stop_requested = False
        if adapter is not None and row["runner_id"]:
            try:
                stop_requested = bool(adapter.request_stop(
                    str(row["lease_machine"]), runner_id=str(row["runner_id"]), dispatch_id=str(row["dispatch_id"]),
                ))
            except Exception:
                stop_requested = False
        self._reconcile_one_remote(str(row["attempt_id"]))
        state = self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]
        return {
            "task_id": task_id, "attempt_id": row["attempt_id"], "state": state,
            "remote_stop_requested": stop_requested,
            "capacity": "released" if state == TaskState.CANCELED else "held until the machine proves the worker stopped",
        }

    INTERRUPT_WAIT_SECONDS = 30.0

    def _interrupt_remote(self, task_id: str, row: Any) -> dict[str, Any]:
        """Interrupt a step running on another machine (D-036, Stage 18a): the stop travels with the machine's next heartbeat, and the interrupt completes only on the machine's
        stop proof - the step ends STALLED with its partial work kept, exactly as a local interrupt.  The controller waits a little for that proof; if the machine has not answered
        yet it says so plainly and the interrupt still completes on its own when the machine does."""
        import time as _time
        adapter = self.machine_adapter
        if adapter is None or not row["runner_id"]:
            raise ConductorError(f"task {task_id} runs on machine {row['lease_machine']!r}, which this controller cannot reach right now, so it cannot be interrupted; nothing was stopped")
        try:
            requested = bool(adapter.request_stop(str(row["lease_machine"]), runner_id=str(row["runner_id"]), dispatch_id=str(row["dispatch_id"]), kind="interrupt"))
        except TypeError:
            raise ConductorError(f"the machine adapter for {row['lease_machine']!r} cannot interrupt a step; cancel it instead if you want it stopped") from None
        if not requested:
            raise ConductorError(f"the interrupt could not be sent to machine {row['lease_machine']!r}; nothing was stopped")
        deadline = _time.monotonic() + self.INTERRUPT_WAIT_SECONDS
        while True:
            self._reconcile_one_remote(str(row["attempt_id"]))      # (this step only: the other steps' transfers and checks are not run inside a person's request)
            state = self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]
            if state == TaskState.STALLED:
                return {"task_id": task_id, "attempt_id": row["attempt_id"], "state": state, "worktree_preserved": True, "machine_id": row["lease_machine"], "remote_stop_requested": True}
            if _time.monotonic() >= deadline:
                break
            _time.sleep(0.5)
        # The stop is still on its way.  The restart this interrupt owes (the person's direction was recorded) is recorded durably and performed when the machine proves the stop.
        with self.db.transaction() as connection:
            self.db.audit(
                connection, actor="controller", event_type="REMOTE_INTERRUPT_RETRY_OWED", reason="the machine had not confirmed the stop yet; the step starts again with the direction when it does",
                controller_version=__version__, policy_version=self.policy.version, repository_id=row["repository_id"], task_id=task_id, attempt_id=row["attempt_id"],
                details={"machine_id": row["lease_machine"]})
        raise InterruptPending(f"machine {row['lease_machine']!r} has not confirmed yet that it stopped task {task_id}. The interrupt is still waiting for it: when the machine answers, the step stops "
                               "and starts again with your direction by itself. Cancel the task instead if you do not want to wait")

    def _reconcile_one_remote(self, attempt_id: str) -> None:
        """The reconciliation of one remote step (a cancel or an interrupt waiting for the machine's proof)."""
        row = next((item for item in self._active_remote_rows() if item["attempt_id"] == attempt_id), None)
        if row is None:
            return
        outcome: dict[str, list[str]] = {key: [] for key in ("suspended", "resumed", "result_pending", "stalled", "pending", "canceled", "orphan_machine_claims", "interrupted", "silent", "transferred")}
        try:
            self._reconcile_remote_row(row, outcome, utc_now())
        except Exception as exc:  # noqa: BLE001
            self.record_row_fault("reconcile_remote_machines.row", row, exc)

    def _perform_owed_interrupt_retry(self, row: Any) -> None:
        """An interrupt that was still waiting for the machine when the person's request returned has now completed: start the step again, as the request would have."""
        owed = self.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_INTERRUPT_RETRY_OWED' AND attempt_id=?", (row["attempt_id"],))
        done = self.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_INTERRUPT_RETRY_DONE' AND attempt_id=?", (row["attempt_id"],))
        if not owed or done:
            return
        outcome, detail = "restarted", ""
        try:
            self.review_task(str(row["task_id"]), "retry", "Started again after a direction from a person", actor="controller")
        except ConductorError as exc:
            outcome, detail = "left stopped", str(exc)[:300]
        with self.db.transaction() as connection:
            self.db.audit(
                connection, actor="controller", event_type="REMOTE_INTERRUPT_RETRY_DONE", reason=f"the interrupt completed after the request returned; the step was {outcome}",
                controller_version=__version__, policy_version=self.policy.version, repository_id=row["repository_id"], task_id=row["task_id"], attempt_id=row["attempt_id"],
                details={"outcome": outcome, "detail": detail})

    def _task_targets_remote_machine(self, task_id: str) -> bool:
        rows = self.db.query(
            """SELECT wc.machine_id FROM plan_nodes pn JOIN worker_capabilities wc ON wc.capability_id=pn.assigned_capability_id
               WHERE pn.task_id=?""", (task_id,),
        )
        return bool(rows) and rows[0]["machine_id"] != LOCAL_MACHINE_ID

    def register_machine_capability(
        self, *, machine_id: str, capability_id: str, endpoint_id: str, runtime_adapter: str,
        cost_rank: int = 1, max_risk: str = "LOW", context_capacity: int = 65536,
        model_roles: tuple[str, ...] = ("implementation",),
        tool_permissions: tuple[str, ...] = ("read", "edit", "write", "bash"),
        ttl_seconds: int = 3600, slot_count: int | None = None, evidence_extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Register one capability on an imported machine (never on 'local').

        The identifier must end in ``@<machine_id>`` so existing local identifiers
        are unchanged and a remote capability can never shadow one.  Eligibility
        is still decided per task by the machine registry and re-checked at claim.
        """
        if machine_id == LOCAL_MACHINE_ID:
            raise ConductorError("local capabilities are derived from the runtime; register remote machines only")
        if not capability_id.endswith(f"@{machine_id}") or len(capability_id) > 128:
            raise ConductorError(f"capability identifiers on a machine must end with '@{machine_id}'")
        endpoint = self.settings.endpoint(endpoint_id)
        with self.db.transaction() as connection:
            snapshot = load_machine_snapshot(connection, machine_id)
            if snapshot is None:
                raise ConductorError(f"machine {machine_id!r} is not imported; import its manifest first")
            if runtime_adapter not in snapshot.machine.runtime_adapter_ids:
                raise ConductorError(f"machine {machine_id!r} does not declare runtime adapter {runtime_adapter!r}")
            now = datetime.now(UTC)
            evidence = {
                "health_source": "machine-registry-v1", "inference_endpoint_id": endpoint.endpoint_id,
                "inference_model_identity": endpoint.model_identity, "machine_id": machine_id,
                "manifest_digest": snapshot.machine.manifest_digest, **(evidence_extra or {}),
            }
            capability = WorkerCapability(
                capability_id=capability_id, runtime_adapter=runtime_adapter, model_identity=endpoint.model_identity,
                model_roles=tuple(model_roles), availability="AVAILABLE", dispatchable=True,
                slot_count=snapshot.machine.configured_concurrency if slot_count is None else int(slot_count), context_capacity=context_capacity,
                tool_permissions=tuple(tool_permissions), repository_access=tuple(snapshot.machine.repository_ids),
                max_risk=max_risk, current_load=0, cost_rank=cost_rank, reliability_successes=0, reliability_failures=0,
                observed_at=now.isoformat(timespec="seconds"),
                stale_after=(now + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds"),
                evidence=evidence, capability_tier=endpoint.capability_tier, machine_id=machine_id,
            )
            capability.validate()
            connection.execute(
                """INSERT INTO worker_capabilities
                   (capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,
                    slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,
                    reliability_successes,reliability_failures,observed_at,stale_after,evidence_json,capability_tier,machine_id)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(capability_id) DO UPDATE SET
                    runtime_adapter=excluded.runtime_adapter,model_identity=excluded.model_identity,
                    model_roles_json=excluded.model_roles_json,availability=excluded.availability,
                    dispatchable=excluded.dispatchable,slot_count=excluded.slot_count,context_capacity=excluded.context_capacity,
                    tool_permissions_json=excluded.tool_permissions_json,repository_access_json=excluded.repository_access_json,
                    max_risk=excluded.max_risk,cost_rank=excluded.cost_rank,observed_at=excluded.observed_at,
                    stale_after=excluded.stale_after,evidence_json=excluded.evidence_json,capability_tier=excluded.capability_tier
                   WHERE machine_id=excluded.machine_id""",
                (
                    capability.capability_id, capability.schema_version, capability.runtime_adapter, capability.model_identity,
                    json.dumps(capability.model_roles), capability.availability, int(capability.dispatchable), capability.slot_count,
                    capability.context_capacity, json.dumps(capability.tool_permissions), json.dumps(capability.repository_access),
                    capability.max_risk, 0, capability.cost_rank, 0, 0, capability.observed_at, capability.stale_after,
                    json.dumps(evidence, sort_keys=True), capability.capability_tier, machine_id,
                ),
            )
        return {"capability_id": capability_id, "machine_id": machine_id, "slot_count": capability.slot_count}

    def refresh_machine_readiness(self, machine_id: str, *, ttl_seconds: int = 300) -> dict[str, Any]:
        """Ask the installed adapter for readiness and append it as untrusted evidence."""
        adapter = self.machine_adapter
        if adapter is None:
            raise ConductorError("no remote runtime adapter is installed; readiness cannot be observed")
        try:
            observations = adapter.readiness(machine_id)
        except MachineContactError as exc:
            raise ConductorError(f"machine {machine_id!r} could not be contacted: {exc}") from exc
        observed = datetime.now(UTC)
        recorded = []
        for item in observations:
            recorded.append(self.machines.record_observation(
                machine_id, item.category, item.outcome, observed_at=observed,
                stale_after=observed + timedelta(seconds=ttl_seconds), evidence=dict(item.evidence), actor="controller",
            )["observation_id"])
        return {"machine_id": machine_id, "observations": recorded}

    def _dispatch_remote(self, task_id: str, packet: dict[str, Any], capability: Any, *, lease_seconds: int) -> dict[str, Any]:
        """Launch through the machine adapter only; ownership is durable before launch."""
        from . import directory_grants
        directory_grants.refuse_unsupported(packet, "on another machine")        # FC-32.2: no remote adapter can bind a shared directory; refused before anything is owned (the dispatcher refuses earlier, this is the last word)
        machine_id = str(capability["machine_id"])
        self._remote_adapter(machine_id)
        # (ACP by the capability's recorded runtime adapter or by its id's adapter prefix: either one names it, so an oddly spelled id cannot skip the check)
        if RUNTIME_ADAPTER_ID in (runtime_adapter_of(str(capability["capability_id"])), capability["runtime_adapter"] if "runtime_adapter" in capability.keys() else None):
            # FC-48d1a (decision D5): the step carries the qualified agent tool; the worker runs only its own stored copy with these bytes.  Refused here, before anything is staged or owned.
            tool = self._remote_agent_tool(task_id, packet)
            template = dict(packet.get("result_template") or {})
            packet = {**packet, "result_template": {**template, "worker_configuration": {**(template.get("worker_configuration") or {}), "agent_tool": tool}}}
            with self.db.transaction() as connection:
                # The record of what the worker was given must be what it was given.
                connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=? AND status='DISPATCHING'", (json.dumps(packet, sort_keys=True), packet["attempt_id"]))
        # An adapter that ships the work to the machine (the pull adapter) stages the packet, the base commit and the documents BEFORE anything is owned, so a refusal
        # (a machine that was revoked, a repository too large to ship) leaves nothing behind.
        self._remote_stage_inputs(machine_id, packet, capability)
        owned = self._remote_write_lease_rows(task_id, packet, capability, lease_seconds=lease_seconds)
        return self._remote_launch(task_id=task_id, machine_id=machine_id, repository_id=owned["repository_id"], attempt_id=owned["attempt_id"],
                                   dispatch_id=owned["dispatch_id"], worker_id=owned["worker_id"], worktree_id=owned["worktree_id"], lease_id=owned["lease_id"],
                                   runner_id=owned["runner_id"], packet_digest=owned["packet_digest"])

    def _remote_adapter(self, machine_id: str) -> Any:
        """The installed machine adapter, or a refusal before anything is owned."""
        adapter = self.machine_adapter
        if adapter is None:
            raise ConductorError(
                f"machine {machine_id!r} has no installed remote runtime adapter; dispatch refused and nothing was started"
            )
        return adapter

    def _remote_stage_inputs(self, machine_id: str, packet: dict[str, Any], capability: Any) -> None:
        """RC-E1, step one of three: stage the packet and its inputs on an adapter that ships them (the generic and the environment callers both use it)."""
        prepare = getattr(self._remote_adapter(machine_id), "prepare_inputs", None)
        if callable(prepare):
            prepare(machine_id, packet=packet, capability=capability)

    def _remote_write_lease_rows(self, task_id: str, packet: dict[str, Any], capability: Any, *, lease_seconds: int) -> dict[str, Any]:
        """RC-E1, step two of three (the generic caller): claim the slots and write the worker, worktree, lease and runner rows before launch."""
        machine_id = str(capability["machine_id"])
        attempt_id, dispatch_id = str(packet["attempt_id"]), str(packet["dispatch_id"])
        slots = remote_slots(packet)
        task = self.db.query("SELECT * FROM tasks WHERE task_id=?", (task_id,))[0]
        attempt = self.db.query("SELECT attempt_number FROM attempts WHERE attempt_id=?", (attempt_id,))[0]
        self._acquire_capability_claim(
            capability_id=str(capability["capability_id"]), task_id=task_id, attempt_id=attempt_id, slots=slots,
        )
        repo = self.registry.get(task["repository_id"])
        worker_id, worktree_id, lease_id, runner_id = (
            f"worker-{attempt_id}", f"worktree-{attempt_id}", f"lease-{attempt_id}", f"runner-{attempt_id}",
        )
        packet_digest = hashlib.sha256(json.dumps(packet, sort_keys=True).encode("utf-8")).hexdigest()
        now = datetime.now(UTC)
        try:
            with self.db.transaction() as connection:
                connection.execute(
                    """INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at,last_seen,machine_id)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (worker_id, "omp-acp", str(capability["model_identity"]),
                     json.dumps({"capability_id": capability["capability_id"], "machine_id": machine_id}), "LEASED", utc_now(), utc_now(), machine_id),
                )
                connection.execute(
                    """INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,
                       worktree_path,worker_id,state,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (worktree_id, repo.repository_id, task_id, attempt_id, self.git.branch_name(task_id, int(attempt["attempt_number"])),
                     packet["base_sha"], f"remote://{machine_id}/{attempt_id}", worker_id, "REMOTE", utc_now()),
                )
                connection.execute(
                    """INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,
                       lease_expires,last_heartbeat,state,machine_id) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (lease_id, worker_id, task_id, attempt_id, worktree_id, now.isoformat(timespec="seconds"),
                     (now + timedelta(seconds=lease_seconds)).isoformat(timespec="seconds"), now.isoformat(timespec="seconds"), "ACTIVE", machine_id),
                )
                connection.execute("UPDATE attempts SET status='LEASED',started_at=? WHERE attempt_id=?", (utc_now(), attempt_id))
                connection.execute(
                    """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                       configuration_digest,state,token_digest,started_at,machine_id,evidence_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (runner_id, task_id, attempt_id, dispatch_id, "omp-acp", self.settings.omp_execution_protocol_version,
                     packet_digest, "PREPARED", acp_sha256(f"remote:{machine_id}:{dispatch_id}".encode("utf-8")), utc_now(), machine_id,
                     json.dumps({"remote": True, "provenance": "machine-adapter"}, sort_keys=True)),
                )
                validate_transition(TaskState.READY, TaskState.LEASED)
                connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.LEASED, utc_now(), task_id))
                self.db.audit(
                    connection, actor="controller", event_type="ATTEMPT_LEASED", reason="remote machine lease created before launch",
                    controller_version=__version__, policy_version=self.policy.version, repository_id=repo.repository_id,
                    task_id=task_id, attempt_id=attempt_id, commit_sha=packet["base_sha"],
                    details={"worker_id": worker_id, "lease_id": lease_id, "machine_id": machine_id},
                    correlation=self._correlation(connection, attempt_id, dispatch_id=dispatch_id, lease_id=lease_id, machine_id=machine_id, capability_id=str(capability["capability_id"]), outcome_class="SUCCEEDED"),
                )
        except Exception:
            self._release_capability_claim(attempt_id, reason="remote dispatch ownership was not committed")
            raise
        return {"repository_id": repo.repository_id, "attempt_id": attempt_id, "dispatch_id": dispatch_id, "worker_id": worker_id, "worktree_id": worktree_id,
                "lease_id": lease_id, "runner_id": runner_id, "packet_digest": packet_digest}

    def _remote_launch(self, *, task_id: str, machine_id: str, repository_id: str, attempt_id: str, dispatch_id: str, worker_id: str, worktree_id: str,
                       lease_id: str, runner_id: str, packet_digest: str) -> dict[str, Any]:
        """RC-E1, step three of three: launch on the machine once its rows are owned.  An unknown outcome holds the lease for reconciliation, never a restart."""
        adapter = self._remote_adapter(machine_id)
        try:
            receipt = adapter.launch(machine_id, dispatch_id=dispatch_id, runner_id=runner_id, packet_digest=packet_digest)
        except Exception as exc:
            # The launch may or may not have happened: hold everything and
            # reconcile.  This is never a failure and never a redispatch.
            self._suspend_remote_lease(
                {"lease_id": lease_id, "task_id": task_id, "attempt_id": attempt_id, "machine_id": machine_id},
                reason="remote launch outcome is unknown; waiting to reconcile",
            )
            raise ConductorError(
                f"remote launch on machine {machine_id!r} could not be confirmed; the work is held for reconciliation "
                f"and will not be started again ({type(exc).__name__})"
            ) from exc
        try:
            return self._remote_record_running(task_id=task_id, machine_id=machine_id, repository_id=repository_id, attempt_id=attempt_id, dispatch_id=dispatch_id,
                                               worker_id=worker_id, worktree_id=worktree_id, lease_id=lease_id, runner_id=runner_id, receipt=receipt)
        except sqlite3.IntegrityError as exc:
            if not is_session_reuse(exc):
                raise
            # FUN-01: the machine answered with a session id it already used for another run.  The run is not trusted, but its runner may be running on
            # the machine, so the work is held for reconciliation (never restarted) and the run keeps the named cause instead of the database's words.
            with self.db.transaction() as connection:
                connection.execute(
                    "UPDATE runtime_runs SET evidence_json=? WHERE runner_id=?",
                    (json.dumps({"remote": True, "provenance": "machine-adapter", "failure_kind": RUNTIME_SESSION_REUSED, "next_step": SESSION_REUSED_NEXT_STEP}, sort_keys=True), runner_id),
                )
            self._suspend_remote_lease(
                {"lease_id": lease_id, "task_id": task_id, "attempt_id": attempt_id, "machine_id": machine_id},
                reason=f"{SESSION_REUSED_WORDS} The work is held for reconciliation.",
            )
            refused = ConductorError(f"{SESSION_REUSED_WORDS} The work on machine {machine_id!r} is held for reconciliation and will not be started again. {SESSION_REUSED_NEXT_STEP}")
            refused.runtime_cause = RUNTIME_SESSION_REUSED
            raise refused from exc

    def _remote_record_running(self, *, task_id: str, machine_id: str, repository_id: str, attempt_id: str, dispatch_id: str, worker_id: str, worktree_id: str,
                               lease_id: str, runner_id: str, receipt: Any) -> dict[str, Any]:
        """The launched run, recorded as RUNNING in one transaction (a session id already used on this machine fails the whole transaction)."""
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE runtime_runs SET state='RUNNING',session_id=?,pid=?,evidence_json=? WHERE runner_id=?",
                (str(receipt.session_id), receipt.remote_pid,
                 json.dumps({"remote": True, "provenance": "machine-adapter", "launch_idempotent": bool(receipt.idempotent)}, sort_keys=True), runner_id),
            )
            connection.execute("UPDATE workers SET state='RUNNING',last_seen=? WHERE worker_id=?", (utc_now(), worker_id))
            connection.execute("UPDATE attempts SET status='RUNNING' WHERE attempt_id=?", (attempt_id,))
            current = connection.execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if current is not None and current["state"] == TaskState.LEASED:
                validate_transition(TaskState.LEASED, TaskState.RUNNING)
                connection.execute("UPDATE tasks SET state=?,updated_at=? WHERE task_id=?", (TaskState.RUNNING, utc_now(), task_id))
            self.db.audit(
                connection, actor="controller", event_type="WORKER_STARTED", reason="remote runner launched through the machine adapter",
                controller_version=__version__, policy_version=self.policy.version, repository_id=repository_id,
                task_id=task_id, attempt_id=attempt_id,
                details={"machine_id": machine_id, "runner_id": runner_id, "session_id": str(receipt.session_id)},
                correlation=self._correlation(connection, attempt_id, dispatch_id=dispatch_id, lease_id=lease_id, runner_id=runner_id, machine_id=machine_id, outcome_class="SUCCEEDED"),
            )
        return {
            "task_id": task_id, "attempt_id": attempt_id, "dispatch_id": dispatch_id, "worker_id": worker_id,
            "worktree_id": worktree_id, "worktree_path": f"remote://{machine_id}/{attempt_id}", "branch_name": None,
            "lease_id": lease_id, "herdr_pane_id": None, "machine_id": machine_id, "runner_id": runner_id,
            "state": TaskState.RUNNING,
        }
