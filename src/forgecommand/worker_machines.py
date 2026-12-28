"""The controller's side of enrolled machines (Stage 18a): approving, refusing and revoking them, the machine test job, readiness evidence and recovered work.

A mixin of ``Controller``.  The decisions are a person's (an administrator or an operator approves or refuses; only an administrator creates codes or revokes); this module
carries them out and keeps the evidence a machine reports in step with the controller's own records.  A machine's report is evidence: it never changes a task's state, and only the
maintenance pass (``reconcile_worker_machines``) turns evidence into a change.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import __version__, remote_identity
from .database import utc_now
from .enrollment import Enrollment, EnrollmentError
from .environment_contracts import payload_sha256
from .errors import ConductorError
from .machine_ca import MachineAuthority, database_has_issued
from .machine_test import OFFER_PATIENCE_SECONDS, RUN_PATIENCE_SECONDS, MachineTest, MachineTestError
from .machines import MachineManifest
from .result_transfer import QuarantineImporter, TransferRejected, parse_bundle_header, safe_quarantine_ref
from .runtime.acp import RUNTIME_ADAPTER_ID
from .worker_protocol import READINESS_REFRESH_SECONDS, READINESS_VALID_SECONDS

CAPABILITY_VALID_SECONDS = 900
WORKER_MACHINE_PASS_SECONDS = 20.0
_DISPLAY_NAME = re.compile(r"[^A-Za-z0-9 ._()-]")


class WorkerMachineMixin:
    _enrollment: Enrollment | None = None

    @property
    def enrollment(self) -> Enrollment:
        """Codes, identities and certificates for this controller's state directory (cheap to build; the authority itself is made on first use)."""
        if self._enrollment is None:
            self._enrollment = Enrollment(self.db, MachineAuthority(Path(self.settings.database).parent, has_issued=database_has_issued(self.db)))
        return self._enrollment

    def _repository_known(self, repository_id: str) -> bool:
        try:
            self.registry.get(repository_id)
            return True
        except ConductorError:
            return False

    # ---- decisions
    def create_enrollment_code(self, machine_id: str, *, actor: str, ttl_seconds: int = 3600) -> dict[str, Any]:
        return self.enrollment.create_code(machine_id, actor=actor, ttl_seconds=ttl_seconds)

    def approve_machine(self, machine_id: str, *, actor: str, admin: bool, trust_zone: str, repositories: list[str], concurrency: int, network_zone: str = "private-lan") -> dict[str, Any]:
        """Record an approval; the machine is approved for real when its test job has passed (see ``machine_test``).

        A machine none of whose models is one this controller has qualified could never run anything, so it is told so before anything is recorded."""
        detail = self.enrollment.machine(machine_id)    # (a plain error for a machine that never enrolled)
        extra = self._cluster_approval_extra(machine_id, admin=admin, trust_zone=trust_zone) if detail.get("kind") == "KUBERNETES" and detail["state"] == "QUARANTINED" else None
        if detail.get("kind") == "SSH" and detail["state"] == "QUARANTINED":
            extra = self._ssh_approval_extra(machine_id)       # (an SSH machine is approved only for a configuration that passed its check)
        if detail["state"] == "QUARANTINED" and self.machine_adapter is not None and hasattr(self.machine_adapter, "create_job"):
            usable = [item for item in MachineTest(self).qualified_endpoints(machine_id) if item["qualified"] and item["healthy"]]
            if not usable:
                raise EnrollmentError(
                    f"None of the model endpoints {machine_id} reported is one this controller has qualified (or it is not healthy), so no work could run there. Nothing was recorded. "
                    "Qualify the model here first (forgecommand qualification run), or have the machine serve a qualified model, then approve it.")
        outcome = self.enrollment.approve(machine_id, actor=actor, admin=admin, trust_zone=trust_zone, repositories=list(repositories), concurrency=concurrency,
                                          network_zone=network_zone, known_repositories=self._repository_known, extra=extra)
        try:
            outcome["test_job"] = self._begin_machine_test(machine_id)
            # The approval remembers which job is ITS test: an older approval's job (a failed or stopped one) must never judge a newer approval.
            with self.db.transaction() as connection:
                connection.execute("UPDATE machine_identities SET qualification_json=? WHERE machine_id=? AND state='QUARANTINED' AND qualification='PENDING'",
                                   (json.dumps({"test_job": outcome["test_job"], "summary": "waiting for the machine to run its test job"}, sort_keys=True), machine_id))
        except MachineTestError as exc:
            self._machine_test_failed(machine_id, {"passed": False, "checks": [{"name": "test job made", "ok": False, "detail": str(exc)[:300]}]}, actor="controller")
            raise
        return outcome

    def refuse_machine(self, machine_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        return self.enrollment.refuse(machine_id, actor=actor, reason=reason)

    def revoke_machine(self, machine_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Revoke a machine: its certificate is refused from now on, no new work is offered, and the steps it was running are asked to stop as a cancel does.

        A revoked machine cannot answer, so a running step stays "stopping" until its work is declared lost (``machine abandon``) or the machine is known to have stopped it."""
        outcome = self.enrollment.revoke(machine_id, actor=actor, reason=reason)
        manager = getattr(self, "ssh_sessions_manager", None)
        if manager is not None:
            manager.sync()           # (the session of a revoked SSH machine is closed now and never reconnected; a running service learns it from the next sync too)
        stopping: list[str] = []
        tasks = [str(job["task_id"]) for job in outcome["running"] if job.get("task_id")]
        for item in outcome["withdrawn"]:
            found = self.db.query("SELECT task_id FROM worker_jobs WHERE job_id=?", (item,))
            if found and found[0]["task_id"]:
                tasks.append(str(found[0]["task_id"]))
        for task_id in dict.fromkeys(tasks):
            try:
                self.cancel_task(task_id, actor=actor, reason=reason)       # (the revoking actor and their reason go on the cancel rows)
                stopping.append(task_id)
            except ConductorError:
                continue   # a task that already ended or cannot be canceled now is left as it is; the audit trail says it was running
        outcome["stopping"] = stopping
        if self.db.query("SELECT 1 FROM machine_identities WHERE machine_id=? AND kind='SSH'", (machine_id,)):
            outcome["session"] = "closed"
            outcome["authorized_keys"] = (f"The controller will not connect to {machine_id} again. Also remove the controller's key from that account's authorized_keys on the machine "
                                          "(the line that starts with restrict,command=\"forgecommand-worker ...), so the key opens nothing there either.")
        outcome["next"] = ([f"{len(stopping)} running step(s) were asked to stop. The machine can no longer answer, so once you know it has stopped (or is gone) say so: "
                            f"forgecommand machine abandon --machine-id {machine_id} --actor operator --reason 'revoked'"] if stopping else [])
        return outcome

    # ---- the machine test job (D-044)
    def _begin_machine_test(self, machine_id: str) -> str | None:
        return MachineTest(self).begin(machine_id)

    def _machine_manifest(self, machine_id: str, *, enabled: bool) -> MachineManifest:
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows or not rows[0]["approval_json"]:
            raise ConductorError(f"{machine_id} has no recorded approval")
        approval, facts = json.loads(rows[0]["approval_json"]), json.loads(rows[0]["facts_json"])
        label = _DISPLAY_NAME.sub("", " ".join(part.capitalize() for part in machine_id.split("-")))[:100] or machine_id
        payload = {
            "kind": "MachineManifest", "machine_id": machine_id, "display_name": label, "runtime_profile": {"transport": "remote-adapter", "endpoint_ref": None}, "enabled": enabled,
            "os": facts["os"], "arch": facts["arch"], "trust_zone": approval["trust_zone"], "network_zone": approval["network_zone"], "egress_policy": "allowlist",
            "runtime_adapter_ids": [RUNTIME_ADAPTER_ID], "repository_ids": list(approval["repositories"]), "toolchains": list(facts.get("toolchains") or []), "cpu_cores": int(facts["cpu_cores"]),
            "memory_mib": int(facts["memory_mib"]), "gpu_count": int(facts["gpu_count"]), "configured_concurrency": int(approval["concurrency"]), "credential_profiles": [],
            "capability_tags": ["worker"] + (["kubernetes"] if rows[0]["kind"] == "KUBERNETES" else []) + (["ssh"] if rows[0]["kind"] == "SSH" else []) + (["lower-trust"] if approval["trust_zone"] == "untrusted" else []),
        }
        return MachineManifest.from_object({"schema_version": "1.0", "object_id": machine_id, "payload": payload, "payload_sha256": payload_sha256(payload)})

    def _machine_test_failed(self, machine_id: str, verdict: dict[str, Any], *, actor: str = "controller") -> None:
        stamp = utc_now()
        with self.db.transaction() as connection:
            row = connection.execute("SELECT state,qualification FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone()
            if row is None or row["state"] != "QUARANTINED" or row["qualification"] != "PENDING":
                return
            reasons = "; ".join(item["detail"] for item in verdict.get("checks", []) if not item.get("ok"))[:500] or "the test job did not pass"
            connection.execute("UPDATE machine_identities SET qualification='FAILED',qualification_json=?,state_changed_at=? WHERE machine_id=?",
                               (json.dumps({**verdict, "summary": f"did not pass: {reasons}", "checked_at": stamp}, sort_keys=True)[:15000], stamp, machine_id))
            connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES(?,?,?,?,?,?)",
                               (machine_id, "TEST_FAILED", actor, reasons, json.dumps({"job_id": verdict.get("job_id")}), stamp))
            self.db.audit(connection, actor=actor, event_type="MACHINE_TEST_FAILED", reason=reasons, controller_version=__version__, policy_version=self.policy.version,
                          details={"machine_id": machine_id, "job_id": verdict.get("job_id")}, correlation={"machine_id": machine_id, "outcome_class": "FAILED"})
        self._record_cluster_test(machine_id, verdict.get("job_id"), "FAILED", {**verdict, "summary": f"did not pass: {reasons}"})
        self._record_ssh_test(machine_id, verdict.get("job_id"), "FAILED", {**verdict, "summary": f"did not pass: {reasons}"})

    def complete_machine_approval(self, machine_id: str, verdict: dict[str, Any]) -> None:
        """The test job passed: import the machine's manifest, make it APPROVED, and register what it can run (the endpoints that match a qualified endpoint of this controller)."""
        current = self.db.query("SELECT state,qualification FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not current or current[0]["state"] != "QUARANTINED" or current[0]["qualification"] != "PENDING":
            return    # (the machine was refused, revoked or approved again while the test ran: nothing is imported for a decision that no longer stands)
        manifest = self._machine_manifest(machine_id, enabled=True)
        self.machines.import_manifest(manifest, actor="controller", reason="the machine's test job passed")
        stamp = utc_now()
        with self.db.transaction() as connection:
            row = connection.execute("SELECT state,qualification,approval_json FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone()
            if row is None or row["state"] != "QUARANTINED" or row["qualification"] != "PENDING":
                return
            checks = [item for item in verdict.get("checks", []) if isinstance(item, dict)]
            summary = f"passed ({len([item for item in checks if item.get('ok')])} of {len(checks)} checks): the machine ran a small change in its sandbox and the controller checked the result"
            connection.execute("UPDATE machine_identities SET state='APPROVED',qualification='PASSED',qualification_json=?,state_changed_at=? WHERE machine_id=?",
                               (json.dumps({**verdict, "summary": summary, "checked_at": stamp}, sort_keys=True)[:15000], stamp, machine_id))
            remote_identity.record_baseline(connection, self.settings, machine_id=machine_id, job_id=str(verdict.get("job_id") or ""), at=stamp)      # FC-43g2: what the machine showed when its test ended, in the same transaction
            for kind, words in (("TEST_PASSED", "the controller-checked test job passed"), ("APPROVED", "the machine is approved and may be given work")):
                connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES(?,?,?,?,?,?)",
                                   (machine_id, kind, "controller", words, json.dumps({"job_id": verdict.get("job_id")}), stamp))
            self.db.audit(connection, actor="controller", event_type="MACHINE_APPROVED", reason="the machine's test job passed, so it is approved", controller_version=__version__,
                          policy_version=self.policy.version, details={"machine_id": machine_id, "job_id": verdict.get("job_id"), "manifest_digest": manifest.digest},
                          correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        self._record_cluster_test(machine_id, verdict.get("job_id"), "PASSED", {**verdict, "summary": summary})
        self._record_ssh_test(machine_id, verdict.get("job_id"), "PASSED", {**verdict, "summary": summary})
        self._refresh_machine_capabilities(machine_id, force=True)
        self._refresh_machine_readiness_evidence(machine_id, force=True)

    def _refresh_machine_capabilities(self, machine_id: str, *, force: bool = False) -> list[str]:
        """Register (or keep fresh) one capability for each reported, healthy endpoint that matches a qualified endpoint of this controller."""
        registered: list[str] = []
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows or rows[0]["state"] != "APPROVED":
            return registered
        approval = json.loads(rows[0]["approval_json"])
        if rows[0]["kind"] == "KUBERNETES" and not self.clusters.standing(machine_id)["ready"]:
            with self.db.transaction() as connection:
                connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE machine_id=? AND (availability<>'UNAVAILABLE' OR dispatchable<>0)", (machine_id,))
            return registered
        if rows[0]["kind"] == "SSH" and not self.ssh_machines.standing(machine_id)["ready"]:
            with self.db.transaction() as connection:
                connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE machine_id=? AND (availability<>'UNAVAILABLE' OR dispatchable<>0)", (machine_id,))
            return registered
        held = self.held_endpoints(machine_id)      # (a model service being restarted is given no new work until it is back and has passed its test)
        for item in MachineTest(self).qualified_endpoints(machine_id):
            if not (item["qualified"] and item["healthy"]):
                continue
            if item["name"] in held:
                with self.db.transaction() as connection:
                    connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE capability_id=? AND (availability<>'UNAVAILABLE' OR dispatchable<>0)",
                                       (f"{RUNTIME_ADAPTER_ID}:{item['controller_endpoint_id']}@{machine_id}",))
                continue
            capability_id = f"{RUNTIME_ADAPTER_ID}:{item['controller_endpoint_id']}@{machine_id}"
            current = self.db.query("SELECT stale_after,dispatchable FROM worker_capabilities WHERE capability_id=?", (capability_id,))
            soon = (datetime.now(UTC) + timedelta(seconds=CAPABILITY_VALID_SECONDS // 2)).isoformat(timespec="seconds")
            if current and not force and current[0]["stale_after"] > soon and current[0]["dispatchable"]:
                registered.append(capability_id)
                continue
            endpoint = self.settings.endpoint(str(item["controller_endpoint_id"]))
            self.register_machine_capability(
                machine_id=machine_id, capability_id=capability_id, endpoint_id=endpoint.endpoint_id, runtime_adapter=RUNTIME_ADAPTER_ID, cost_rank=endpoint.cost_rank, max_risk=endpoint.max_risk,
                context_capacity=endpoint.context_capacity, model_roles=tuple(endpoint.model_roles), ttl_seconds=CAPABILITY_VALID_SECONDS, slot_count=int(approval["concurrency"]),
                evidence_extra={"machine_endpoint": item["name"]})
            registered.append(capability_id)
        return registered

    def _refresh_machine_readiness_evidence(self, machine_id: str, *, force: bool = False) -> bool:
        """Write the machine's readiness as evidence: at most every 150 seconds while nothing changes, at once when something does."""
        adapter = self.machine_adapter
        if adapter is None or not hasattr(adapter, "readiness"):
            return False
        observations = adapter.readiness(machine_id)
        manifest_rows = self.db.query("SELECT payload_sha256 FROM machine_manifest_imports WHERE machine_id=? ORDER BY sequence_id DESC LIMIT 1", (machine_id,))
        if not manifest_rows:
            return False
        digest = manifest_rows[0]["payload_sha256"]
        oldest_allowed = (datetime.now(UTC) - timedelta(seconds=READINESS_REFRESH_SECONDS)).isoformat(timespec="seconds")
        wrote = False
        observed = datetime.now(UTC)
        for item in observations:
            latest = self.db.query(
                "SELECT outcome,observed_at FROM machine_readiness_observations WHERE machine_id=? AND manifest_digest=? AND category=? ORDER BY sequence_id DESC LIMIT 1",
                (machine_id, digest, item.category))
            if not force and latest and latest[0]["outcome"] == item.outcome and latest[0]["observed_at"] > oldest_allowed:
                continue
            self.machines.record_observation(machine_id, item.category, item.outcome, observed_at=observed, stale_after=observed + timedelta(seconds=READINESS_VALID_SECONDS),
                                             evidence=dict(item.evidence), actor="controller")
            wrote = True
        return wrote

    def reconcile_worker_machines(self) -> dict[str, list[str]]:
        """The maintenance pass for enrolled machines: finish test jobs, keep readiness and capabilities current, and bring recovered work home.  Cheap when there is nothing to do."""
        outcome: dict[str, list[str]] = {"approved": [], "test_failed": [], "recovered": [], "released": [], "readiness": []}
        for job in self.db.query("SELECT * FROM worker_jobs WHERE kind='MACHINE_TEST' AND state IN ('OFFERED','GRANTED','ACCEPTED','FINISHED','STOPPED','SILENT','WITHDRAWN') "
                                 "AND job_id IN (SELECT json_extract(qualification_json,'$.test_job') FROM machine_identities WHERE machine_id=worker_jobs.machine_id "
                                 "AND state='QUARANTINED' AND qualification='PENDING' AND json_valid(qualification_json))"):
            try:
                self._advance_machine_test(job, outcome)
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("reconcile_worker_machines.test", job, exc)
        pause = getattr(self, "_worker_machine_pass_after", 0.0)
        if time.monotonic() >= pause:
            self._worker_machine_pass_after = time.monotonic() + WORKER_MACHINE_PASS_SECONDS
            for identity in self.db.query("SELECT machine_id FROM machine_identities WHERE state='APPROVED'"):
                try:
                    self._refresh_machine_capabilities(identity["machine_id"])
                    if self._refresh_machine_readiness_evidence(identity["machine_id"]):
                        outcome["readiness"].append(identity["machine_id"])
                except Exception as exc:  # noqa: BLE001
                    self.record_row_fault("reconcile_worker_machines.readiness", identity, exc)
        outcome["clusters"] = self.reconcile_clusters()       # Stage 18b: the pods of offered test jobs, the Jobs of ended steps, the re-test of a changed cluster
        outcome["ssh"] = self.reconcile_ssh_machines()        # Stage 18c: the re-test of an SSH machine whose configuration changed
        outcome["restarts"] = self.reconcile_service_restarts()   # Stage 18c: a model service restart waits, commands, verifies and tests, one step at a time
        outcome["continued"] = self._continue_transferred_results()
        for item in self.db.query("SELECT * FROM recovered_work WHERE state='RECEIVED' ORDER BY received_at"):
            try:
                if self._import_recovered_work(item):
                    outcome["recovered"].append(str(item["recovery_id"]))
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("reconcile_worker_machines.recovered", item, exc)
        return outcome

    def _advance_machine_test(self, job: Any, outcome: dict[str, list[str]]) -> None:
        machine_id, now = str(job["machine_id"]), datetime.now(UTC)

        def old(stamp: str | None, seconds: int) -> bool:
            return stamp is not None and datetime.fromisoformat(stamp) < now - timedelta(seconds=seconds)

        if job["state"] == "FINISHED":
            refusal = getattr(self, "cluster_test_image_refusal", lambda _job: None)(job)       # (a test job that ran in a pod: the image digest is verified for it too)
            if refusal is not None:
                if refusal[0] == "wait" and job["finished_at"] > (datetime.now(UTC) - timedelta(seconds=300)).isoformat(timespec="seconds"):
                    return
                self._machine_test_failed(machine_id, {"job_id": job["job_id"], "passed": False, "checks": [{"name": "image", "ok": False, "detail": refusal[1] if refusal[0] == "refuse" else
                                                                                                            "the cluster never named the image the pod ran, so the test job is not trusted"}]})
                outcome["test_failed"].append(machine_id)
                return
            verdict = MachineTest(self).judge(job)
            if verdict["passed"]:
                self.complete_machine_approval(machine_id, verdict)
                outcome["approved"].append(machine_id)
            else:
                self._machine_test_failed(machine_id, verdict)
                outcome["test_failed"].append(machine_id)
            return
        failure: str | None = None
        patience = getattr(self, "_cluster_offer_patience", lambda _machine: None)(machine_id) or OFFER_PATIENCE_SECONDS
        if job["state"] == "OFFERED" and old(job["offered_at"], patience):
            failure = "the machine did not ask for its test job in time" if patience == OFFER_PATIENCE_SECONDS else self._cluster_never_started(machine_id, job)
            with self.db.transaction() as connection:
                connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='OFFERED'",
                                   (utc_now(), "the test job was withdrawn because the machine never took it", job["job_id"]))
        elif job["state"] in ("GRANTED", "ACCEPTED") and old(job["lease_expires_at"], RUN_PATIENCE_SECONDS):
            failure = "the machine stopped answering while it ran its test job"
            with self.db.transaction() as connection:
                connection.execute("UPDATE worker_jobs SET state='SILENT',silent_at=? WHERE job_id=? AND state IN ('GRANTED','ACCEPTED')", (utc_now(), job["job_id"]))
        elif job["state"] in ("STOPPED", "SILENT", "WITHDRAWN"):
            failure = job["stop_proof"] or "the test job ended without a result"
        if failure is not None:
            self._machine_test_failed(machine_id, {"job_id": job["job_id"], "passed": False, "checks": [{"name": "test job finished", "ok": False, "detail": failure}]})
            outcome["test_failed"].append(machine_id)

    # ---- recovered work (D-037): partial work that came back after the controller had moved on, kept as quarantined evidence and never applied
    def _import_recovered_work(self, item: Any) -> bool:
        job_id, stamp = str(item["job_id"]), utc_now()
        rows = self.db.query("SELECT t.repository_id,t.allowed_write_scope_json FROM tasks t JOIN attempts a ON a.task_id=t.task_id WHERE a.attempt_id=?", (item["attempt_id"],))
        path = Path(self.settings.runtime_dir) / "worker-staging" / job_id / "artifacts" / "partial"
        if not rows or not path.is_file():
            return False   # (the evidence is not here yet; try again at the next pass)
        repository = self.registry.get(str(rows[0]["repository_id"]))
        checkout = Path(repository.local_checkout)
        importer = QuarantineImporter(self.git)
        detail, state, candidate, reference, changed = "", "IMPORTED", None, None, []
        try:
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            if digest.hexdigest() != str(item["artifact_sha256"]):
                raise TransferRejected("ARTIFACT_CHANGED", "the staged partial work is not the file the machine delivered")
            header = parse_bundle_header(path)
            if header.prerequisites != (str(item["base_sha"]),) or len(header.refs) != 1:
                raise TransferRejected("BUNDLE_HEADER", "the partial work is not one commit on the step's base commit")
            candidate = header.refs[0][0]
            importer.verify_bundle(checkout, path)
            reference = safe_quarantine_ref(f"recovered-{job_id}")
            importer.import_to_quarantine(checkout, path, source_ref=header.refs[0][1], quarantine_ref=reference, candidate_sha=candidate)
            tree = self.git._git(checkout, "rev-parse", "--verify", f"{candidate}^{{tree}}")
            names = self.git._finalization_git(checkout, "diff", "--no-renames", "--no-ext-diff", "--name-only", "-z", f"{item['base_sha']}..{candidate}", raw=True)
            changed = [part.decode("utf-8", "replace") for part in names.split(b"\0") if part]
            importer.check_candidate(checkout, base_sha=str(item["base_sha"]), candidate_sha=candidate, tree_sha=tree, packet_files=changed,
                                     allowed_scope=json.loads(rows[0]["allowed_write_scope_json"]), quarantine_ref=reference)
        except (TransferRejected, ConductorError) as exc:
            state, detail = "REJECTED", str(exc)[:480]
        except (subprocess.SubprocessError, OSError) as exc:
            # a timeout or a full disk is not a verdict on the work: it is tried again at the next passes, and only decided after several failures
            tries = getattr(self, "_recovery_tries", None)
            if tries is None:
                tries = self._recovery_tries = {}
            tries[job_id] = tries.get(job_id, 0) + 1
            if tries[job_id] < 5:
                return False
            state, detail = "REJECTED", f"the partial work could not be imported after several tries ({type(exc).__name__})"
        with self.db.transaction() as connection:
            connection.execute("UPDATE recovered_work SET state=?,candidate_sha=?,quarantine_ref=?,changed_files_json=?,detail=?,decided_at=? WHERE recovery_id=? AND state='RECEIVED'",
                               (state, candidate if state == "IMPORTED" else None, reference if state == "IMPORTED" else None, json.dumps(changed[:200]), detail, stamp, item["recovery_id"]))
            attempt = connection.execute("SELECT t.task_id,t.repository_id FROM tasks t JOIN attempts a ON a.task_id=t.task_id WHERE a.attempt_id=?", (item["attempt_id"],)).fetchone()
            if state == "IMPORTED":
                # only after the import is confirmed may the machine let go of its copy
                connection.execute("INSERT OR IGNORE INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES(?,?,?,?,?)",
                                   (job_id, "release", stamp, "controller", "the partial work is safely imported; you may remove your copy"))
            self.db.audit(connection, actor="controller", event_type="REMOTE_RECOVERED_WORK_IMPORTED" if state == "IMPORTED" else "REMOTE_RECOVERED_WORK_REJECTED",
                          reason=("partial work from a machine was kept as quarantined evidence; it is never applied" if state == "IMPORTED" else f"partial work from a machine was not imported: {detail}"),
                          controller_version=__version__, policy_version=self.policy.version, repository_id=None if attempt is None else attempt["repository_id"],
                          task_id=None if attempt is None else attempt["task_id"], attempt_id=item["attempt_id"],
                          details={"machine_id": item["machine_id"], "job_id": job_id, "quarantine_ref": reference if state == "IMPORTED" else None, "files": changed[:20], "applied": False},
                          correlation={"machine_id": item["machine_id"], "outcome_class": "RECOVERED" if state == "IMPORTED" else "DENIED"})
        return state == "IMPORTED"
