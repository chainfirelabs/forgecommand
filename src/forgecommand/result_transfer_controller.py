"""Controller behavior for remote result transfer and quarantine (Stage 9A).

The controller never trusts the remote machine's description of its own work.
It asks the installed adapter for a manifest, authorizes the transfer from its
own durable rows, streams the artifacts into a controller-owned directory,
imports a verified bundle into a create-only quarantine ref, proves ancestry,
scope and tree identity, and only then lets the existing result, finalization,
verification, review and integration path continue.  Nothing here pushes,
publishes, merges, or releases the remote copy.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shlex
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .database import utc_now
from .errors import ConductorError, PacketValidationError, ValidationFailure
from .machines import LOCAL_MACHINE_ID, MachineContactError, _recording_text, load_machine_snapshot
from .packets import validate_result_packet
from .result_transfer import (
    MAX_BUNDLE_BYTES, MAX_PACKET_BYTES, QuarantineImporter, ResultManifest, TransferRejected,
    discard_partials, normalize_result_manifest, open_transfer_dir, parse_bundle_header, read_transfer_rows,
    safe_quarantine_ref, stream_artifact, transfer_directory, verified_artifact_path,
)
from .gitops import GitCoordinator
from .states import TaskState

NO_ADAPTER_MESSAGE = (
    "No remote runtime adapter is installed on this controller, so nothing can be transferred from a remote machine. "
    "Install a supported remote runtime adapter for that machine, then run this command again."
)
_TERMINAL_OR_OPEN = ("REQUESTED", "RECEIVED", "QUARANTINED")
TRANSIENT_REJECTIONS = ("GIT_TIMEOUT", "LOCAL_IO")      # not the worker's fault: the controller's own disk or a Git timeout; tried again after a pause, a bounded number of times
TRANSFER_ALERT_EVENT = "RESULT_TRANSFER_NEEDS_PERSON"


class TransferBlocked(ConductorError):
    """A leftover branch or directory on the controller blocks the local re-creation of a transferred result; only a person can clear it."""


class _AdapterUnavailable(Exception):
    """The adapter could not deliver; this is missing evidence, never a verdict."""


class ResultTransferMixin:
    MAX_RESULT_BUNDLE_BYTES = MAX_BUNDLE_BYTES
    MAX_RESULT_PACKET_BYTES = MAX_PACKET_BYTES

    # ----------------------------------------------------------------- helpers
    def _result_transfer_runtime_dir(self) -> Path:
        return Path(self.settings.runtime_dir)

    def _result_transfer_lock(self, attempt_id: str) -> int:
        directory = self._result_transfer_runtime_dir() / "result-transfers" / "locks"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        path = directory / f"{hashlib.sha256(attempt_id.encode('utf-8')).hexdigest()}.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise ConductorError("a result transfer is already in progress for this attempt; wait for it to finish") from exc
        return fd

    @staticmethod
    def _transfer_id(attempt_id: str, artifact_sha256: str) -> str:
        return "transfer-" + hashlib.sha256(f"{attempt_id}\0{artifact_sha256}".encode("utf-8")).hexdigest()[:32]

    @staticmethod
    def _transfer_event(connection: Any, transfer_id: str, event_type: str, state: str, detail: dict[str, Any], actor: str) -> None:
        body = json.dumps(detail, sort_keys=True)[:4000]
        if not body.endswith("}"):
            body = json.dumps({"truncated": True})
        connection.execute(
            "INSERT INTO result_transfer_events(transfer_id,event_type,state,detail_json,actor,recorded_at) VALUES(?,?,?,?,?,?)",
            (transfer_id, event_type, state, body, actor, utc_now()),
        )

    def _transfer_context(self, attempt_id: str) -> Any:
        rows = self.db.query(
            """SELECT a.attempt_id,a.task_id,a.attempt_number,a.dispatch_id,a.base_sha,a.result_packet_json,a.task_packet_json,
                      a.result_path,t.state task_state,t.repository_id,t.allowed_write_scope_json,
                      l.lease_id,l.state lease_state,l.machine_id lease_machine,l.worker_id,l.worktree_id,
                      r.runner_id,r.state runtime_state,r.evidence_json runtime_evidence,r.machine_id runtime_machine,
                      w.branch_name,w.worktree_path
                 FROM attempts a JOIN tasks t ON t.task_id=a.task_id
                 JOIN leases l ON l.attempt_id=a.attempt_id
                 JOIN worktrees w ON w.attempt_id=a.attempt_id
                 LEFT JOIN runtime_runs r ON r.attempt_id=a.attempt_id AND r.runtime_kind='omp-acp'
                WHERE a.attempt_id=?""",
            (attempt_id,),
        )
        if len(rows) != 1:
            raise ConductorError(f"attempt {attempt_id!r} is not a controller-owned attempt with a lease; nothing was transferred")
        return rows[0]

    #: transient rejections (counted from the durable transfer events, so a restart does not reset it) after which the controller stops retrying and asks a person
    MAX_TRANSIENT_TRANSFER_REJECTIONS = 5

    @staticmethod
    def transfer_command(attempt_id: str) -> str:
        return f"forgecommand result transfer --attempt-id {shlex.quote(attempt_id)} --actor YOU --reason retry"

    def transient_rejection_count(self, attempt_id: str) -> int:
        return int(self.db.query(
            "SELECT COUNT(*) n FROM result_transfer_events e JOIN result_transfers t ON t.transfer_id=e.transfer_id WHERE t.attempt_id=? AND e.event_type='REJECTED' "
            f"AND json_extract(e.detail_json,'$.code') IN ({','.join('?' for _ in TRANSIENT_REJECTIONS)})", (attempt_id, *TRANSIENT_REJECTIONS))[0]["n"])

    def alert_transfer_needs_person(self, attempt_id: str, why: str, *, code: str | None = None) -> bool:
        """One visible alert per attempt (audit event the Status/attention classification reads) naming the exact command; True when it was recorded now.

        The sentence a person reads holds no rejection code; ``code`` is kept in the alert's details."""
        if self.db.query("SELECT 1 FROM audit_events WHERE event_type=? AND attempt_id=?", (TRANSFER_ALERT_EVENT, attempt_id)):
            return False
        context = self._transfer_context(attempt_id)
        command = self.transfer_command(attempt_id)
        message = f"The controller could not fetch this step's result from the other machine. {why[:300]} Once that is fixed, run `{command}`."
        with self.db.transaction() as connection:
            self.db.audit(
                connection, actor="controller", event_type=TRANSFER_ALERT_EVENT, reason=message[:500], controller_version=__version__, policy_version=self.policy.version,
                repository_id=context["repository_id"], task_id=context["task_id"], attempt_id=attempt_id,
                details={"command": command, "message": message[:500], **({"rejection_code": code} if code else {})})
        return True

    def settle_transfer_outcome(self, attempt_id: str, result: dict[str, Any]) -> None:
        """A transfer the controller rejected for a reason that is the result's own goes through the normal result-rejection path (rework); a transient one stays for the bounded retry."""
        if result.get("outcome") != "REJECTED" or result.get("rejection_code") in TRANSIENT_REJECTIONS:
            return
        context = self._transfer_context(attempt_id)
        self._reject_result_artifact({
            "runtime_kind": "machine-adapter", "attempt_id": attempt_id, "lease_id": context["lease_id"], "worker_id": context["worker_id"],
            "repository_id": context["repository_id"], "task_id": context["task_id"], "result_path": context["result_path"],
        }, ConductorError(str(result.get("message") or "the remote result was rejected")))

    def _transfer_rows(self, attempt_id: str) -> list[Any]:
        return self.db.query("SELECT * FROM result_transfers WHERE attempt_id=? ORDER BY requested_at,transfer_id", (attempt_id,))

    # ------------------------------------------------------------ public entry
    def transfer_result(self, attempt_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Authorize and perform one remote result transfer through the installed adapter."""
        actor = _recording_text(actor, "actor", limit=128)
        reason = _recording_text(reason, "reason")
        if self.machine_adapter is None:
            raise ConductorError(NO_ADAPTER_MESSAGE)
        lock_fd = self._result_transfer_lock(attempt_id)
        try:
            return self._transfer_result_locked(attempt_id, actor=actor, reason=reason)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    def show_result_transfer(self, attempt_id: str) -> dict[str, Any]:
        with self.db.transaction(immediate=False) as connection:
            return {"attempt_id": attempt_id, "transfers": read_transfer_rows(connection, attempt_id)}

    # ----------------------------------------------------------- authorization
    def _transfer_result_locked(self, attempt_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        adapter = self.machine_adapter
        context = self._transfer_context(attempt_id)
        existing = self._transfer_rows(attempt_id)
        verified = next((row for row in existing if row["state"] == "VERIFIED"), None)
        if verified is not None:
            return self._transfer_summary(verified, outcome="VERIFIED", idempotent=True)
        if context["lease_machine"] == LOCAL_MACHINE_ID or context["runtime_machine"] in {None, LOCAL_MACHINE_ID}:
            raise ConductorError("this attempt ran on the controller host; there is no remote result to transfer")
        if context["task_state"] != TaskState.RESULT_PENDING and not (context["result_packet_json"] is not None and self._sent_back_by_end_check(context)):      # (FC-43b1: a transfer the end check sent back may still be finished)
            raise ConductorError(
                f"the task is {context['task_state']}, not RESULT_PENDING; a remote result is transferred only while the "
                "controller is waiting for it"
            )
        ingested = context["result_packet_json"] is not None
        open_row = next((row for row in existing if row["state"] in _TERMINAL_OR_OPEN), None)
        lease_ok = context["lease_state"] == "ACTIVE" or (
            ingested and open_row is not None and context["lease_state"] == "RELEASED"
        )
        if not lease_ok:
            raise ConductorError(
                f"the remote lease is {context['lease_state']}, not ACTIVE; the controller no longer holds this attempt on the machine"
            )
        if context["runtime_state"] != "EXITED":
            raise ConductorError("the remote runner is not proven EXITED; the controller transfers a result only after the machine reports exit")
        try:
            evidence = json.loads(context["runtime_evidence"] or "{}")
        except (TypeError, json.JSONDecodeError):
            evidence = {}
        exit_digest = evidence.get("remote_exit_evidence_digest") if isinstance(evidence, dict) else None
        if not isinstance(exit_digest, str) or len(exit_digest) != 64:
            raise ConductorError("no exit evidence digest was recorded for the remote runner; reconcile the machine first")
        machine_id = str(context["lease_machine"])
        with self.db.transaction(immediate=False) as connection:
            if load_machine_snapshot(connection, machine_id) is None:
                raise ConductorError(f"machine {machine_id!r} is not in the registry; nothing was transferred")
        try:
            raw = adapter.describe_result(machine_id, runner_id=str(context["runner_id"]), dispatch_id=str(context["dispatch_id"]))
        except MachineContactError as exc:
            raise ConductorError(f"machine {machine_id!r} could not be contacted ({exc}); nothing was transferred, try again later") from exc
        except Exception:
            raw = None
        manifest = normalize_result_manifest(raw)
        if manifest is None:
            raise ConductorError(
                "the remote machine's result description is missing or malformed, so it is treated as unknown; nothing was transferred"
            )
        if (
            manifest.dispatch_id != context["dispatch_id"] or manifest.source_runner_id != context["runner_id"]
            or manifest.base_sha != context["base_sha"]
        ):
            raise ConductorError("the remote result description does not match this attempt's dispatch, runner, or base commit")
        if manifest.digest != exit_digest:
            raise ConductorError(
                "the remote result description does not match the exit evidence the machine reported; nothing was transferred"
            )
        transfer_id = self._transfer_id(attempt_id, manifest.artifact_sha256)
        conflict = False
        with self.db.transaction() as connection:
            task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (context["task_id"],)).fetchone()
            if task is None or (task["state"] != TaskState.RESULT_PENDING and not (context["result_packet_json"] is not None and self._sent_back_by_end_check(context))):
                raise ConductorError("the task changed state while the transfer was being authorized; nothing was transferred")
            rows = connection.execute("SELECT * FROM result_transfers WHERE attempt_id=? ORDER BY requested_at,transfer_id", (attempt_id,)).fetchall()
            mismatched = [row for row in rows if row["manifest_digest"] != manifest.digest]
            if mismatched:
                conflict = True
                row = mismatched[0]
                self._transfer_event(connection, row["transfer_id"], "CONFLICT", row["state"], {
                    "recorded_manifest_digest": row["manifest_digest"], "offered_manifest_digest": manifest.digest,
                }, actor)
                if row["state"] != "REJECTED":
                    connection.execute(
                        "UPDATE result_transfers SET state='REJECTED',rejection_code='CONFLICTING_DIGEST',rejection_reason=?,rejected_at=?,updated_at=? WHERE transfer_id=?",
                        ("remote machine offered a different result manifest", utc_now(), utc_now(), row["transfer_id"]),
                    )
                    self._transfer_event(connection, row["transfer_id"], "REJECTED", "REJECTED", {"code": "CONFLICTING_DIGEST"}, actor)
            else:
                row = rows[0] if rows else None
                if row is None:
                    now = utc_now()
                    connection.execute(
                        """INSERT INTO result_transfers(transfer_id,attempt_id,task_id,machine_id,source_runner_id,source_worktree_id,
                           manifest_digest,base_sha,remote_candidate_sha,remote_tree_sha,artifact_sha256,artifact_bytes,packet_sha256,
                           state,requested_at,requested_by,request_reason,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (transfer_id, attempt_id, context["task_id"], machine_id, manifest.source_runner_id, manifest.source_worktree_id,
                         manifest.digest, manifest.base_sha, manifest.candidate_sha, manifest.tree_sha, manifest.artifact_sha256,
                         manifest.artifact_bytes, manifest.packet_sha256, "REQUESTED", now, actor, reason, now),
                    )
                    self._transfer_event(connection, transfer_id, "REQUESTED", "REQUESTED", {"manifest_digest": manifest.digest, "reason": reason}, actor)
                elif row["state"] == "REJECTED":
                    connection.execute(
                        """UPDATE result_transfers SET state='REQUESTED',rejection_code=NULL,rejection_reason=NULL,rejected_at=NULL,
                           received_at=NULL,quarantined_at=NULL,quarantine_ref=NULL,attempt_count=attempt_count+1,updated_at=? WHERE transfer_id=?""",
                        (utc_now(), row["transfer_id"]),
                    )
                    self._transfer_event(connection, row["transfer_id"], "RETRY_REQUESTED", "REQUESTED", {"reason": reason}, actor)
                    transfer_id = row["transfer_id"]
                else:
                    self._transfer_event(connection, row["transfer_id"], "RESUMED", row["state"], {"reason": reason}, actor)
                    transfer_id = row["transfer_id"]
            self.db.audit(
                connection, actor=actor, event_type="RESULT_TRANSFER_CONFLICT" if conflict else "RESULT_TRANSFER_AUTHORIZED",
                reason=reason, controller_version=__version__, policy_version=self.policy.version,
                repository_id=task["repository_id"], task_id=context["task_id"], attempt_id=attempt_id,
                details={"machine_id": machine_id, "manifest_digest": manifest.digest, "transfer_id": transfer_id, "remote_actions": "none"},
                correlation=self._correlation(connection, attempt_id, machine_id=machine_id, outcome_class="DENIED" if conflict else "PENDING"),
            )
        if conflict:
            exc = ConductorError(
                "remote machine described a different result than the one already recorded for this attempt; "
                "the result is rejected and the attempt goes through the normal result-rejection path"
            )
            self._reject_result_artifact({
                "runtime_kind": "machine-adapter", "attempt_id": attempt_id, "lease_id": context["lease_id"],
                "worker_id": context["worker_id"], "repository_id": context["repository_id"], "task_id": context["task_id"],
                "result_path": context["result_path"],
            }, exc)
            return {"outcome": "CONFLICT", "attempt_id": attempt_id, "transfer_id": rows_first_id(mismatched), "rejection_code": "CONFLICTING_DIGEST",
                    "message": str(exc)}
        return self._run_result_transfer(transfer_id, context, manifest, actor=actor)

    # ---------------------------------------------------------------- pipeline
    def _transfer_row(self, transfer_id: str) -> Any:
        return self.db.query("SELECT * FROM result_transfers WHERE transfer_id=?", (transfer_id,))[0]

    def _transfer_summary(self, row: Any, *, outcome: str, idempotent: bool = False, message: str | None = None) -> dict[str, Any]:
        summary = {
            "outcome": outcome, "attempt_id": row["attempt_id"], "transfer_id": row["transfer_id"], "state": row["state"],
            "machine_id": row["machine_id"], "quarantine_ref": row["quarantine_ref"], "local_candidate_sha": row["local_candidate_sha"],
            "rejection_code": row["rejection_code"], "idempotent": idempotent,
        }
        if message:
            summary["message"] = message
        return summary

    def _set_transfer_state(self, transfer_id: str, *, state: str, event: str, actor: str, detail: dict[str, Any] | None = None, **columns: Any) -> None:
        assignments = ["state=?", "updated_at=?"] + [f"{name}=?" for name in columns]
        with self.db.transaction() as connection:
            current = connection.execute("SELECT state FROM result_transfers WHERE transfer_id=?", (transfer_id,)).fetchone()
            if current is None or current["state"] == "VERIFIED":
                raise ConductorError("result transfer is already verified and cannot change")
            connection.execute(
                f"UPDATE result_transfers SET {','.join(assignments)} WHERE transfer_id=?",
                (state, utc_now(), *columns.values(), transfer_id),
            )
            self._transfer_event(connection, transfer_id, event, state, detail or {}, actor)

    def _reject_transfer(self, transfer_id: str, code: str, detail: str, actor: str) -> dict[str, Any]:
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM result_transfers WHERE transfer_id=?", (transfer_id,)).fetchone()
            if row["state"] != "VERIFIED":
                connection.execute(
                    "UPDATE result_transfers SET state='REJECTED',rejection_code=?,rejection_reason=?,rejected_at=?,updated_at=? WHERE transfer_id=?",
                    (code, detail[:500], utc_now(), utc_now(), transfer_id),
                )
                self._transfer_event(connection, transfer_id, "REJECTED", "REJECTED", {"code": code, "detail": detail[:500]}, actor)
                task = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
                self.db.audit(
                    connection, actor=actor, event_type="RESULT_TRANSFER_REJECTED",
                    reason=f"remote result artifact rejected: {code}", controller_version=__version__,
                    policy_version=self.policy.version, repository_id=task["repository_id"], task_id=row["task_id"],
                    attempt_id=row["attempt_id"], details={"transfer_id": transfer_id, "code": code, "detail": detail[:300], "task_state": "RESULT_PENDING"},
                    correlation=self._correlation(connection, row["attempt_id"], outcome_class="DENIED"),
                )
        return self._transfer_summary(self._transfer_row(transfer_id), outcome="REJECTED", message=str(TransferRejected(code, detail)))

    def _fetch_artifact(self, directory_fd: int, name: str, *, manifest: ResultManifest, context: Any, artifact: str,
                        expected_bytes: int, expected_sha256: str) -> None:
        adapter = self.machine_adapter

        def fetch(sink: Any) -> None:
            try:
                adapter.fetch_result_artifact(
                    str(context["lease_machine"]), runner_id=str(context["runner_id"]), dispatch_id=str(context["dispatch_id"]),
                    artifact=artifact, sink=sink, max_bytes=expected_bytes,
                )
            except TransferRejected:
                raise
            except Exception as exc:
                raise _AdapterUnavailable(str(exc)) from exc

        stream_artifact(directory_fd, name, fetch, expected_bytes=expected_bytes, expected_sha256=expected_sha256)

    def _run_result_transfer(self, transfer_id: str, context: Any, manifest: ResultManifest, *, actor: str) -> dict[str, Any]:
        row = self._transfer_row(transfer_id)
        repo = self.registry.get(context["repository_id"])
        runtime_dir = self._result_transfer_runtime_dir()
        directory = transfer_directory(runtime_dir, transfer_id)
        directory_fd = open_transfer_dir(runtime_dir, transfer_id)
        packet_name, bundle_name = "packet.json", "bundle"
        try:
            packet_path = verified_artifact_path(directory_fd, directory, packet_name, expected_bytes=manifest.packet_bytes, expected_sha256=manifest.packet_sha256)
            bundle_path = None
            if manifest.has_bundle:
                bundle_path = verified_artifact_path(directory_fd, directory, bundle_name, expected_bytes=int(manifest.bundle_bytes), expected_sha256=str(manifest.bundle_sha256))
            have_all = packet_path is not None and (not manifest.has_bundle or bundle_path is not None)
            if row["state"] == "REQUESTED" or not have_all:
                if row["state"] != "REQUESTED":
                    self._set_transfer_state(transfer_id, state="REQUESTED", event="RESUMED", actor=actor,
                                             detail={"reason": "recorded artifact is missing or changed on disk; fetching again"}, received_at=None)
                for stale in (packet_name, bundle_name):
                    try:
                        os.unlink(stale, dir_fd=directory_fd)
                    except FileNotFoundError:
                        pass
                removed = discard_partials(directory_fd)
                if removed:
                    with self.db.transaction() as connection:
                        self._transfer_event(connection, transfer_id, "PARTIAL_DISCARDED", "REQUESTED", {"files": removed}, actor)
                if manifest.has_bundle and int(manifest.bundle_bytes) > self.MAX_RESULT_BUNDLE_BYTES:
                    return self._reject_transfer(transfer_id, "OVERSIZE", f"declared bundle size {manifest.bundle_bytes} exceeds the controller limit", actor)
                if manifest.packet_bytes > self.MAX_RESULT_PACKET_BYTES:
                    return self._reject_transfer(transfer_id, "OVERSIZE", "declared packet size exceeds the controller limit", actor)
                try:
                    self._fetch_artifact(directory_fd, packet_name, manifest=manifest, context=context, artifact="packet",
                                         expected_bytes=manifest.packet_bytes, expected_sha256=manifest.packet_sha256)
                    if manifest.has_bundle:
                        self._fetch_artifact(directory_fd, bundle_name, manifest=manifest, context=context, artifact="bundle",
                                             expected_bytes=int(manifest.bundle_bytes), expected_sha256=str(manifest.bundle_sha256))
                except TransferRejected as exc:
                    return self._reject_transfer(transfer_id, exc.code, exc.detail, actor)
                except _AdapterUnavailable as exc:
                    discard_partials(directory_fd)
                    return self._transfer_summary(
                        self._transfer_row(transfer_id), outcome="INTERRUPTED",
                        message="the remote machine stopped delivering the artifact; partial data was discarded and the transfer stays "
                                "REQUESTED. Run the transfer again when the machine is reachable.",
                    )
                self._set_transfer_state(transfer_id, state="RECEIVED", event="RECEIVED", actor=actor,
                                         detail={"artifact_bytes": manifest.artifact_bytes, "artifact_sha256": manifest.artifact_sha256},
                                         received_at=utc_now())
                packet_path = directory / packet_name
                bundle_path = directory / bundle_name if manifest.has_bundle else None
            try:
                return self._quarantine_and_ingest(transfer_id, context, manifest, repo, packet_path, bundle_path, actor=actor)
            except TransferRejected as exc:
                return self._reject_transfer(transfer_id, exc.code, exc.detail, actor)
            except subprocess.TimeoutExpired as exc:
                # FR-01: a Git step that timed out cannot prove the artifact; reject it deterministically (never accept)
                # instead of letting a non-controller exception escape and stop the maintenance pass.
                return self._reject_transfer(transfer_id, "GIT_TIMEOUT", f"a local Git command exceeded {exc.timeout}s", actor)
            except OSError as exc:
                return self._reject_transfer(transfer_id, "LOCAL_IO", type(exc).__name__, actor)
        finally:
            os.close(directory_fd)

    def _read_transfer_packet(self, packet_path: Path, context: Any, manifest: ResultManifest) -> dict[str, Any]:
        """Read and validate the transferred packet; the returned dict carries a transient ``_normalized`` record the caller must pop."""
        try:
            if packet_path.stat().st_size > self.MAX_RESULT_PACKET_BYTES:
                raise TransferRejected("OVERSIZE", "packet exceeds the controller limit")
            packet = json.loads(packet_path.read_bytes().decode("utf-8"))
            if not isinstance(packet, dict):
                raise PacketValidationError("ResultPacket must be a JSON object")
            validate_result_packet(packet)
            self._require_result_commit_sha_shape(packet)
            for key in ("task_id", "dispatch_id", "base_sha", "attempt_id"):
                if packet[key] != context[key]:
                    raise PacketValidationError(f"result {key} does not match the immutable attempt record")
            with self.db.transaction(immediate=False) as connection:
                attempt = connection.execute("SELECT attempt_id,task_packet_json FROM attempts WHERE attempt_id=?", (context["attempt_id"],)).fetchone()
                replaced = self._validate_result_dispatch_binding(connection, attempt, packet)
            if not all(isinstance(item, str) and item for item in packet["changed_files"]):
                raise PacketValidationError("changed_files must be a list of paths")
        except TransferRejected:
            raise
        except (ConductorError, OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError) as exc:
            raise TransferRejected("PACKET_INVALID", str(exc)[:300]) from exc
        claimed = packet["result_commit_sha"]
        if claimed not in {"", manifest.base_sha, manifest.candidate_sha}:
            raise TransferRejected("PACKET_INVALID", "the packet names a commit that is neither the base nor the transferred candidate")
        changed_work = packet["status"] == "SUCCESS" and bool(packet["changed_files"])
        if changed_work != manifest.has_bundle:
            raise TransferRejected("PACKET_MANIFEST_MISMATCH")
        # The remote commit SHA is provenance only (kept on the transfer row);
        # the controller mints its own candidate and refuses a pre-declared one.
        return {**packet, "result_commit_sha": "", "_normalized": replaced}

    def _quarantine_and_ingest(self, transfer_id: str, context: Any, manifest: ResultManifest, repo: Any,
                               packet_path: Path, bundle_path: Path | None, *, actor: str) -> dict[str, Any]:
        packet = self._read_transfer_packet(packet_path, context, manifest)
        normalized = packet.pop("_normalized", [])
        importer = QuarantineImporter(self.git)
        quarantine_ref = None
        if manifest.has_bundle:
            assert bundle_path is not None
            checkout = Path(repo.local_checkout)
            header = parse_bundle_header(bundle_path)
            if header.object_format != manifest.object_format or importer.object_format(checkout) != manifest.object_format:
                raise TransferRejected("BUNDLE_HEADER", "object format differs between the bundle, the manifest, and the repository")
            if header.prerequisites != (manifest.base_sha,):
                raise TransferRejected("BUNDLE_HEADER", "prerequisites must be exactly the recorded base commit")
            if len(header.refs) != 1 or header.refs[0][0] != manifest.candidate_sha:
                raise TransferRejected("BUNDLE_HEADER", "the bundle must carry exactly one ref equal to the declared candidate")
            importer.verify_bundle(checkout, bundle_path)
            quarantine_ref = safe_quarantine_ref(context["attempt_id"])
            importer.import_to_quarantine(
                checkout, bundle_path, source_ref=header.refs[0][1], quarantine_ref=quarantine_ref, candidate_sha=str(manifest.candidate_sha),
            )
            allowed = json.loads(context["allowed_write_scope_json"])
            evidence = importer.check_candidate(
                checkout, base_sha=manifest.base_sha, candidate_sha=str(manifest.candidate_sha), tree_sha=str(manifest.tree_sha),
                packet_files=list(packet["changed_files"]), allowed_scope=list(allowed), quarantine_ref=quarantine_ref,
            )
            current = self._transfer_row(transfer_id)
            if current["state"] != "QUARANTINED":
                self._set_transfer_state(transfer_id, state="QUARANTINED", event="QUARANTINED", actor=actor,
                                         detail={"quarantine_ref": quarantine_ref, "candidate_sha": manifest.candidate_sha,
                                                 "files": list(evidence.changed_files)[:50]},
                                         quarantined_at=utc_now(), quarantine_ref=quarantine_ref)
        ingested = context["result_packet_json"] is not None
        if ingested:
            if json.loads(context["result_packet_json"]) != packet:
                raise TransferRejected("CONFLICTING_DIGEST", "the attempt already holds a different result packet")
            worktree = Path(context["worktree_path"])
            sent_back = self._sent_back_by_end_check(context)      # (a resumed transfer of a task the end check already sent back mints no candidate either)
        else:
            worktree = self._ensure_transfer_worktree(context, repo, manifest)
            self._materialize_transfer_documents(worktree, context)
            if manifest.has_bundle:
                self._write_quarantined_tree(worktree, context, manifest, packet)
            sent_back = self.ingest_remote_result(transfer_id, context, manifest, packet, worktree, actor=actor, normalized=normalized)
        local_sha = None
        if manifest.has_bundle and not sent_back:      # FC-43b1: a task sent back by the end check keeps the transferred evidence, but no controller candidate is minted from it
            finalized = self.finalize_candidate(context["attempt_id"], expected_paths=list(packet["changed_files"]), actor=actor)
            local_sha = str(finalized["candidate_sha"])
            local_tree = self.git._git(worktree, "rev-parse", "--verify", f"{local_sha}^{{tree}}")
            if local_tree != manifest.tree_sha:
                raise TransferRejected("LOCAL_TREE_MISMATCH", "the controller candidate tree differs from the remote tree")
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE result_transfers SET state='VERIFIED',local_candidate_sha=?,verified_at=?,updated_at=? WHERE transfer_id=? AND state<>'VERIFIED'",
                (local_sha, utc_now(), utc_now(), transfer_id),
            )
            self._transfer_event(connection, transfer_id, "VERIFIED", "VERIFIED", {"local_candidate_sha": local_sha, "remote_candidate_sha": manifest.candidate_sha}, actor)
            self.db.audit(
                connection, actor=actor, event_type="RESULT_TRANSFER_VERIFIED",
                reason="remote result transferred, quarantined, and re-created as a controller-owned candidate",
                controller_version=__version__, policy_version=self.policy.version, repository_id=context["repository_id"],
                task_id=context["task_id"], attempt_id=context["attempt_id"], commit_sha=local_sha,
                details={"transfer_id": transfer_id, "remote_candidate_sha": manifest.candidate_sha, "remote_tree_sha": manifest.tree_sha,
                         "quarantine_ref": quarantine_ref, "accepted": False,
                         "next": "the task was sent back for another attempt (end check)" if sent_back else "verify, review, integrate"},
                correlation=self._correlation(connection, context["attempt_id"], outcome_class="SUCCEEDED"),
            )
        return self._transfer_summary(self._transfer_row(transfer_id), outcome="VERIFIED")

    def _sent_back_by_end_check(self, context: Any) -> bool:
        """Whether this attempt's end check (FC-43b1) settled CHANGED or UNCONFIRMED and the task was sent back for another attempt."""
        rows = self.db.query(
            """SELECT 1 FROM attempt_end_checks e JOIN tasks t ON t.task_id=? WHERE e.attempt_id=? AND e.outcome IN ('CHANGED','UNCONFIRMED') AND t.state=?""",
            (context["task_id"], context["attempt_id"], TaskState.REWORK))
        return bool(rows)

    # -------------------------------------------------- local materialization
    def _ensure_transfer_worktree(self, context: Any, repo: Any, manifest: ResultManifest) -> Path:
        repo_key = "".join(character if character.isalnum() else "-" for character in repo.repository_id)
        worktree = self.settings.worktrees_dir / repo_key / context["task_id"] / f"attempt-{context['attempt_number']}"
        branch = context["branch_name"]
        checkout = Path(repo.local_checkout)
        if worktree.exists():
            try:
                linked = (worktree / ".git").is_file()
                common = self.git._git(worktree, "rev-parse", "--path-format=absolute", "--git-common-dir")
                head = self.git.resolve(worktree, "HEAD")
                owner = self.git._git(checkout, "rev-parse", "--path-format=absolute", "--git-common-dir")
            except (subprocess.CalledProcessError, ConductorError, OSError) as exc:
                raise TransferBlocked(f"A leftover directory blocks the local result worktree at {worktree}. Inspect it and remove it.") from exc
            if not linked or Path(common).resolve() != Path(owner).resolve() or head != manifest.base_sha:
                raise TransferBlocked(f"A leftover directory blocks the local result worktree at {worktree}. Inspect it and remove it.")
            return worktree
        if self.git.branch_exists(checkout, branch):
            raise TransferBlocked(f"Branch {branch!r} already exists without its worktree. Inspect it in the repository and delete it if it holds nothing you need.")
        self.git.create_worktree(checkout, worktree, branch, manifest.base_sha)
        return worktree

    def _materialize_transfer_documents(self, worktree: Path, context: Any) -> None:
        """A step that was given the request's documents (a managed machine) is verified against them like a local step: they are placed, read-only and ignored by version
        control, in the controller's re-created working copy, exactly as the packet lists them.  A step that was not given any lists none.  The same goes for the skills the packet
        lists (FC-20.4a): the controller places them from its own store, so the transferred result is checked against exactly what a local step is checked against."""
        from . import assessment_runs, skill_loading
        from .documents import Documents
        from .skill_store import SkillStore
        try:
            packet = json.loads(context["task_packet_json"])
            listing = ((packet.get("request_context") or {}).get("documents")) or []
            capabilities = packet.get("capabilities")
        except (TypeError, ValueError, AttributeError):
            packet, listing, capabilities = {}, [], None
        skill_files = skill_loading.verification_listing(capabilities)
        summary_files = assessment_runs.verification_listing(packet)      # (FC-27.2: a step on another machine is given none, so its stored packet lists none; kept for exactness)
        if (not listing and not skill_files and not summary_files) or Documents.verify_reference_files(worktree, listing, skill_files, summary_files) is None:
            return
        placed = skill_loading.placement(SkillStore(self.settings.runtime_dir), capabilities) if skill_files else []
        Documents(self.db, lambda: self.settings).materialize(worktree, self.git.info_exclude_path(worktree), listing, placed, assessment_runs.packet_files(self.db, packet))

    def _write_quarantined_tree(self, worktree: Path, context: Any, manifest: ResultManifest, packet: dict[str, Any]) -> None:
        """Write exactly the quarantined tree into the base worktree and prove the staged tree matches."""
        try:
            # FR-17: refuse executable repository configuration (filters, hooks, fsmonitor, attributes) before the
            # untrusted tree is checked out, because the checkout itself can run those helpers.
            self.git._assert_finalization_configuration(worktree)
            self.git._git(worktree, "read-tree", "--reset", "-u", str(manifest.tree_sha))
            staged = self.git.prepare_controller_candidate(
                worktree, base_sha=manifest.base_sha, expected_paths=list(packet["changed_files"]),
                allowed_scope=list(json.loads(context["allowed_write_scope_json"])),
            )
        except (subprocess.CalledProcessError, ConductorError) as exc:
            raise TransferRejected("LOCAL_TREE_MISMATCH", str(exc)[:300]) from exc
        if staged != manifest.tree_sha:
            raise TransferRejected("LOCAL_TREE_MISMATCH", "staged tree differs from the remote tree")

    def ingest_remote_result(self, transfer_id: str, context: Any, manifest: ResultManifest, packet: dict[str, Any], worktree: Path, *, actor: str,
                             normalized: list[dict[str, str]] | None = None) -> bool:
        """Record a transferred remote ResultPacket (the remote counterpart of ``ingest_result``).

        Packet, dispatch-binding and SHA-shape validation already ran on the
        quarantined artifact.  One transaction: the placeholder worktree becomes
        a real local worktree at the base (plus a branches row), the packet is
        stored with the remote SHA kept only as provenance, and the remote
        lease and capacity claim are released.  The task stays RESULT_PENDING, unless the attempt's end check (FC-43b1) found the model changed or could not be confirmed: then the
        row is settled in this same transaction and the task is sent back for another attempt (``True``).
        """
        attempt_id = context["attempt_id"]
        checked = self._observe_end_check(attempt_id)      # the endpoint is read before, and outside, the ingestion transaction
        with self.db.transaction() as connection:
            task = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (context["task_id"],)).fetchone()
            attempt = connection.execute("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
            if task is None or task["state"] != TaskState.RESULT_PENDING:
                raise ConductorError("the task left RESULT_PENDING during the transfer; nothing was ingested")
            if attempt["result_packet_json"] is not None:
                raise ConductorError("a result packet was recorded concurrently; nothing was ingested again")
            updated = connection.execute(
                "UPDATE worktrees SET worktree_path=?,state='ACTIVE' WHERE attempt_id=? AND state='REMOTE' AND worktree_path LIKE 'remote://%'",
                (str(worktree), attempt_id),
            )
            if updated.rowcount != 1:
                raise ConductorError("the placeholder worktree is not in its remote state; nothing was ingested")
            connection.execute(
                "INSERT OR IGNORE INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,state) VALUES(?,?,?,?,?,?)",
                (context["repository_id"], context["branch_name"], context["task_id"], attempt_id, manifest.base_sha, "CANDIDATE"),
            )
            connection.execute(
                "UPDATE attempts SET result_packet_json=?,result_commit_sha=?,status=?,completed_at=? WHERE attempt_id=?",
                (json.dumps(packet, sort_keys=True), "", packet["status"], packet["completed_at"], attempt_id),
            )
            connection.execute("UPDATE workers SET state='RESULT_PENDING',last_seen=? WHERE worker_id=?", (utc_now(), context["worker_id"]))
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (attempt_id,))
            connection.execute(
                "UPDATE capability_claims SET state='RELEASED',released_at=? WHERE attempt_id=? AND state='ACTIVE'", (utc_now(), attempt_id),
            )
            self._audit_result_normalization(connection, packet, normalized or [], repository_id=context["repository_id"])
            self.db.audit(
                connection, actor=actor, event_type="RESULT_INGESTED",
                reason="remote result packet accepted for verification after quarantined transfer",
                controller_version=__version__, policy_version=self.policy.version, repository_id=context["repository_id"],
                task_id=context["task_id"], attempt_id=attempt_id,
                details={"status": packet["status"], "provenance": "remote-transfer", "transfer_id": transfer_id,
                         "machine_id": context["lease_machine"], "remote_candidate_sha": manifest.candidate_sha,
                         "remote_candidate_is_provenance_only": True, "remote_retention_released": False},
                correlation=self._correlation(connection, attempt_id, machine_id=context["lease_machine"], outcome_class="SUCCEEDED"),
            )
            return self._settle_end_check(connection, checked, task_id=context["task_id"], repository_id=context["repository_id"])

    # ---------------------------------------------------------------- recovery
    def reconcile_result_transfers(self) -> list[str]:
        """Resume interrupted transfers after a restart; partial files are discarded, never trusted."""
        rows = self.db.query("SELECT transfer_id,attempt_id,state FROM result_transfers WHERE state IN ('REQUESTED','RECEIVED','QUARANTINED') ORDER BY requested_at")
        resumed: list[str] = []
        if self.machine_adapter is None:
            return resumed
        for row in rows:
            try:
                outcome = self.transfer_result(
                    str(row["attempt_id"]), actor="controller", reason="restart reconciliation resumed an interrupted result transfer",
                )
            except TransferBlocked as exc:
                self.alert_transfer_needs_person(str(row["attempt_id"]), str(exc))
                continue
            except ConductorError:
                continue  # unreachable machine, changed task, or in-progress lock: left for the next pass
            except Exception as exc:
                self.record_row_fault("reconcile_result_transfers.row", row, exc)
                continue
            self.settle_transfer_outcome(str(row["attempt_id"]), outcome)
            resumed.append(f"{row['attempt_id']}:{outcome.get('outcome')}")
        return resumed


def rows_first_id(rows: list[Any]) -> str:
    return str(rows[0]["transfer_id"]) if rows else ""
