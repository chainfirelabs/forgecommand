"""What the worker listener does for a request, without any HTTP (Stage 18a).

Every method takes the machine the listener authenticated (from its certificate, judged by the controller on this request) and a body the protocol has described.  Handlers write
**evidence rows in short transactions** and never take the controller's execution lock: a worker's words (a heartbeat, a result manifest, a stop proof, activity) are stored as the
worker's claims, and only the controller's maintenance turns them into a change of a task's state.

The controller's clock is the only clock.  Each heartbeat sets the lease to the controller's time plus 120 seconds; a worker never sends a time.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from . import __version__, agent_configurations, folders_flag, remote_identity, skills_flag
from .access_fence import AccessCause, AccessRemoved, PreconditionChanged
from .database import Database
from .runtime_questions import RuntimeQuestions
from .enrollment import Enrollment
from .errors import ConductorError
from .machine_ca import RequestRefusal, literal_address
from .pod_tokens import PodTokens, TokenRefused
from .project_cache import ACCESS_RELEASE_PREFIX, SPACE_PREFIX, UNCHARGED_PREFIX, Refusal as ProjectCacheRefusal
from .pull_adapter import file_sha256, job_directory
from .result_transfer import ResultManifest, normalize_result_manifest
from .service_restart import ServiceCommands
from .security import redact_text
from .kube_config import ClusterConfigError, from_stored, image_digest_of
from .worker_protocol import (ACCEPT_WINDOW_SECONDS, ARTIFACT_NAMES, FEATURE_NAMES, HEARTBEAT_SECONDS, INPUT_NAMES, LEASE_SECONDS, MAX_ARTIFACT_BYTES, validate)

LOG = logging.getLogger("forgecommand")

STOP_NOTICE_EVENT = "WORKER_STOP_NOTICE_ACCEPTED"      # (PX-R9 S8: the audit row that stores the accepted stop notice itself, cause and all; no schema change)
STOP_NOTICE_POLICY = "worker-stop-notice"
_WORKER_STOP_KINDS = frozenset({"cancel", "interrupt", "failed", "recovered"})      # (the kinds a worker's stop notice can carry; any other stop_kind was written by the controller itself)


class WorkerRefusal(ConductorError):
    """A request the listener answers with a plain refusal: ``status`` is the HTTP status, ``code`` a short stable word."""

    def __init__(self, status: int, code: str, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status, self.code, self.extra = status, code, extra


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


class _ConnectionReads:
    """The ``query`` of a ``Database`` on one open connection, so a reader that takes a database reads inside the caller's transaction."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def query(self, sql: str, parameters: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        return list(self._connection.execute(sql, parameters).fetchall())


class WorkerService:
    def __init__(self, database: Database, enrollment: Enrollment, runtime_dir: str | Path, *, clock: Callable[[], datetime] | None = None, activity: Any = None,
                 pod_verifier: Callable[[sqlite3.Row], Any] | None = None, commands: Any = None, settings: Any = None, project_cache: Any = None) -> None:
        self.db = database
        self.project_cache = project_cache      # FC-PX-11: the controller's ProjectCache (None: no cache is ever offered)
        self._settings_source = settings      # FC-43g3: the controller's settings, so a report can be compared with the Fleet (None: reports are recorded and not compared); a zero-argument provider is read at every use, so a reloaded configuration reaches the next report
        self.enrollment = enrollment
        self.runtime_dir = Path(runtime_dir)
        self._clock = clock or enrollment.now
        self.activity = activity      # the controller's ActivityStore (accept_remote_chunk); None until the feed is installed
        self.pod_tokens = PodTokens(database, enrollment.authority, clock=self._clock)      # Stage 18b: a Kubernetes pod redeems its one-use job token (nothing exists until a cluster is added)
        self.pod_tokens.folder_copy = self.record_folder_copy                                # RC-F1: the pod's grant writes the same copy rows and runs the same second recheck
        self.pod_verifier = pod_verifier                                                    # asks the cluster which pod is a Job's pod (None: no cluster is configured)
        self.commands = commands or ServiceCommands(database, clock=self._clock)            # Stage 18c: the commands a person's request for a model service restart left for a machine
        # RC-P0: called as (connection, machine_id, job_id, entry) for each snapshot tombstone a heartbeat, finish or stopped notice carries, inside that route's transaction.
        # RC-F2b: the copy's audit row is written in the route's own transaction, once for each (grant_id, job_id, manifest_digest).  Set to None, a tombstone is only echoed in snapshot_acked.
        self.tombstone_recorder: Callable[[sqlite3.Connection, str, str, dict[str, Any]], None] | None = self.record_tombstone
        if project_cache is not None:      # FC-PX-11: a removal names a job's repository from the packet and makes the cache forget what a machine reported
            enrollment.access.job_repository = project_cache.repository_of
            enrollment.access.listeners.append(lambda machine_id, repositories: project_cache.forget_inventory(machine_id))
            enrollment.access.listeners.append(self._forget_after_access_removal)
            if hasattr(self.commands, "forgets"):
                self.commands.forgets.project_cache = project_cache

    def _forget_after_access_removal(self, machine_id: str, repositories: Sequence[str] | None) -> None:
        """PX-11 W3 (D9 r1): when a machine loses access to named repositories, it is asked to forget their project copies (an audited request by the controller itself).  A removal of the whole
        machine's access sends nothing: a machine that is no longer approved is not sent commands.  Never fails the removal (the access fence logs a listener's failure)."""
        forgets = getattr(self.commands, "forgets", None)
        if forgets is None or not repositories:
            return
        forgets.request(machine_id, list(repositories), requested_by="controller", reason="the machine's access to the repository was removed")

    def remove_access(self, cause: AccessCause | str, machine_id: str, repositories: list[str] | None = None, *, actor: str = "controller", reason: str = "") -> dict[str, Any]:
        """FC-PX-11 F5: the only call that removes a machine's access, for all six causes (a repository's access removed, the machine leaves APPROVED, quarantine, refusal, re-enrollment, withdrawal
        of its identity).  It takes the machine gate and the pair fences, drops the machine's cache rows, raises the authority epoch, releases the jobs offered or granted (not charged here:
        they never ran) and commits before it lets go; from that commit the controller releases no further project bytes for the affected pairs (ECO-D-105)."""
        return self.enrollment.access.remove(AccessCause(cause), machine_id, repositories, actor=actor, reason=reason)

    def grant_repository(self, machine_id: str, repository_id: str, *, precondition: tuple[str | None, int] | None = None, actor: str = "controller") -> bool:
        """FC-PX-11 F3, G2: give an approved machine one more repository.  Decided on ``precondition`` (the machine's state and authority epoch, read before; default: read now) and refused
        (``PreconditionChanged``) when a removal has happened since."""
        return self.enrollment.access.grant_repository(machine_id, repository_id, precondition=precondition, actor=actor)

    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def stamp(self, offset: float = 0.0) -> str:
        return _iso(self.now() + timedelta(seconds=offset))

    # ---- before a certificate exists
    def authority(self) -> dict[str, Any]:
        if not self.enrollment.authority.exists():
            raise WorkerRefusal(404, "no_authority", "This controller has no machine authority yet; an administrator creates one with the first enrollment code.")
        return {"schema_version": "1.0", "authority_pem": self.enrollment.authority.certificate_pem(), "fingerprint_sha256": self.enrollment.authority.fingerprint()}

    def enroll(self, body: Mapping[str, Any], source: str) -> dict[str, Any]:
        validate("enrollRequest", body)
        return {"schema_version": "1.0", **self.enrollment.enroll(body["code"], body["certificate_request"], body["report"], source=source, role=body.get("role"))}

    # ---- a Kubernetes pod (Stage 18b, D-045)
    def redeem(self, body: Mapping[str, Any], source: str) -> dict[str, Any]:
        """A pod's first act: its one-use job token for a job certificate (before it has a certificate, so like enrollment it needs none).  The answer carries the job's grant, the
        cluster's model endpoints and the addresses the pod must find unreachable."""
        validate("podRedeemRequest", body)
        if self.pod_verifier is None:
            # fail closed: without a way to ask the cluster which pod is the Job's pod, a token cannot be redeemed safely
            raise WorkerRefusal(503, "pods_unavailable", "This controller is not set up to confirm pods with a cluster, so a pod's credential cannot be redeemed.")
        try:
            issued = self.pod_tokens.redeem(body["token"], body["certificate_request"], pod_name=body["pod_name"], pod_uid=body["pod_uid"], source=source, verify_pod=self.pod_verifier)
        except TokenRefused as exc:
            raise WorkerRefusal(exc.status, exc.code, str(exc)) from exc
        config = issued["config"]
        job = self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (issued["job_id"],))[0]
        grant = self.grant(job)
        grant["isolation"] = config.isolation
        return {"schema_version": "1.0", "certificate_pem": issued["certificate_pem"], "not_after": issued["not_after"], "grant": grant,
                "endpoints": [item.public() | {"url": item.url} for item in config.endpoints], "inference_network_policy": config.inference_policy(),
                "inference_trust": config.trust_material(),
                "required_isolation": config.isolation, "tripwire": {"canaries": [[item["address"], item["port"]] for item in config.canaries]}, "job_kind": issued["job_kind"],
                "stop_after_seconds": issued["stop_after_seconds"]}

    @staticmethod
    def _scope(machine: Mapping[str, Any], job_id: str) -> None:
        """A job certificate is good for its one job: every job route checks that the job in the address is the job the certificate was made for."""
        scoped = machine.get("job_id")
        if scoped is not None and scoped != job_id:
            raise WorkerRefusal(403, "job_credential_scope", "This credential is good for one step only, and this is a different one.")

    @property
    def settings(self) -> Any:
        source = self._settings_source
        return source() if callable(source) else source

    @settings.setter
    def settings(self, value: Any) -> None:
        self._settings_source = value

    def _require_pod_report(self, job: sqlite3.Row) -> None:
        """A pod is given nothing and starts nothing until it has reported that it is cut off from the network and how it is isolated, and the report was good enough."""
        token = self.db.query("SELECT reported_at FROM pod_job_tokens WHERE job_id=?", (job["job_id"],))
        if token and token[0]["reported_at"] is None:
            raise WorkerRefusal(409, "report_required", "A pod reports that the network is cut off and how it is isolated before it is given any input. Send that report first.")

    def job_report(self, machine: Mapping[str, Any], job_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """What a pod measured before it runs anything: the network tripwire and the isolation.  Evidence, but the controller decides from it: a pod that is not cut off, or whose
        isolation is weaker than the cluster was approved for, is stopped and the step says so."""
        self._scope(machine, job_id)
        validate("podReport", body)
        job = self._job(machine, job_id)
        token = self.db.query("SELECT t.*,c.config_json FROM pod_job_tokens t JOIN cluster_configs c ON c.cluster_id=t.cluster_id AND c.version=t.config_version WHERE t.job_id=?", (job_id,))
        if not token:
            raise WorkerRefusal(404, "no_report", "This job takes no report.")
        row = token[0]
        required = json.loads(row["config_json"]).get("isolation")
        if job["state"] not in ("GRANTED", "ACCEPTED"):
            raise WorkerRefusal(409, "lease_gone", "This job is not being run by this pod any more.")
        if row["reported_at"] is not None:
            return {"schema_version": "1.0", "accepted": True, "idempotent": True}
        tripwire, isolation = body["tripwire"], body["isolation"]
        refusal = None
        if not tripwire["ok"]:
            refusal = f"the pod could not show that it is cut off from the network ({tripwire['detail'] or 'it reached an address it must not reach'}), so the step was not run"
        elif isolation["running"] != required:
            refusal = (f"the pod measured weaker isolation ({isolation['running']}) than this cluster was approved for ({required}), so the step was not run"
                       if required == "sandbox" else f"the pod's isolation ({isolation['running']}) is not the isolation this cluster was approved for ({required}), so the step was not run")
        elif required == "sandbox" and not isolation["user_namespace"]:
            refusal = "the pod has no user namespace of its own, which this cluster was approved to have, so the step was not run"
        elif not isinstance(body["self_test"].get("model_runtime"), Mapping) or not body["self_test"]["model_runtime"].get("ok"):
            refusal = (f"the agent program in the pod is not the qualified version ({str((body['self_test'].get('model_runtime') or {}).get('detail') or 'the pod did not say')[:160]}), "
                       "so the step was not run")
        if refusal is not None:
            self.pod_tokens.fail_step(job_id, refusal, event="POD_REPORT_REFUSED")
            raise WorkerRefusal(409, "report_refused", refusal[0].upper() + refusal[1:] + ".")
        stamp = self.stamp()
        with self.db.transaction() as connection:
            connection.execute("UPDATE pod_job_tokens SET reported_at=?,report_json=? WHERE job_id=? AND reported_at IS NULL", (stamp, json.dumps(dict(body), sort_keys=True), job_id))
            connection.execute("UPDATE worker_jobs SET isolation=? WHERE job_id=? AND isolation IS NULL", (isolation["running"], job_id))
        return {"schema_version": "1.0", "accepted": True, "idempotent": False}

    # ---- RC-P0: features and snapshot tombstones (vocabulary only: nothing is placed, sent or recorded here)
    @staticmethod
    def _feature_words(value: Any) -> frozenset[str]:
        return frozenset(item for item in value if item in FEATURE_NAMES) if isinstance(value, list) else frozenset()

    def reported_features(self, machine_id: str, job_id: str | None = None) -> frozenset[str]:
        """The features the accepted report lists: a pod's own report for its job, or the machine's latest report.  A pod job whose pod has not reported yet (a step is judged before its
        pod exists) uses the newest accepted pod report of the same cluster and config version instead.  A cluster asked about with no pod job, whose machine report lists nothing, is
        judged the same way by its current config version.  A pod's list counts only while the image it was verified to run has the digest its cluster was approved with; a report from any other image, or one
        whose image was never recorded, lists nothing.  Compatibility evidence, never authorization."""
        own = self.db.query("SELECT t.cluster_id,t.config_version,t.report_json,t.image_id,c.config_json FROM pod_job_tokens t "
                            "JOIN cluster_configs c ON c.cluster_id=t.cluster_id AND c.version=t.config_version WHERE t.job_id=?", (job_id,)) if job_id is not None else []
        if own:
            return self._pod_report_features(own[0] if own[0]["report_json"] is not None else self._earlier_pod_report(own[0]["cluster_id"], own[0]["config_version"]))
        rows = self.db.query("SELECT facts_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        found: frozenset[str] = frozenset()
        if rows and rows[0]["facts_json"]:
            try:
                facts = json.loads(rows[0]["facts_json"])
                found = self._feature_words(facts.get("features")) if isinstance(facts, Mapping) else frozenset()
            except (TypeError, ValueError):
                found = frozenset()
        if found:
            return found
        current = self.db.query("SELECT version FROM cluster_configs WHERE cluster_id=? ORDER BY version DESC LIMIT 1", (machine_id,))
        return self._pod_report_features(self._earlier_pod_report(machine_id, current[0]["version"])) if current else frozenset()

    def _earlier_pod_report(self, cluster_id: str, config_version: int) -> sqlite3.Row | None:
        """The newest accepted pod report of this cluster under this config version, with its config, or ``None``."""
        rows = self.db.query("SELECT t.report_json,t.image_id,c.config_json FROM pod_job_tokens t JOIN cluster_configs c ON c.cluster_id=t.cluster_id AND c.version=t.config_version "
                             "WHERE t.cluster_id=? AND t.config_version=? AND t.report_json IS NOT NULL ORDER BY t.reported_at DESC,t.rowid DESC LIMIT 1", (cluster_id, config_version))
        return rows[0] if rows else None

    def _pod_report_features(self, row: sqlite3.Row | None) -> frozenset[str]:
        """The features of one pod report, judged by the image digest its cluster was approved with."""
        if row is None or row["report_json"] is None:
            return frozenset()
        try:
            approved = from_stored(row["config_json"]).image_digest
        except (ClusterConfigError, ValueError, KeyError, TypeError, AttributeError):
            return frozenset()
        shown = image_digest_of(row["image_id"])
        if shown is None or shown != approved:
            return frozenset()
        return self._feature_words(json.loads(row["report_json"]).get("features"))

    def usable_features(self, machine_id: str, consented: frozenset[str] | set[str], job_id: str | None = None) -> frozenset[str]:
        """The features a later slice may use for this machine: only for a machine approved as managed, only the ones the caller holds consent for, and only the ones the accepted
        report lists.  A report that lists every feature gives nothing on its own."""
        rows = self.db.query("SELECT approval_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        try:
            approval = json.loads(rows[0]["approval_json"]) if rows and rows[0]["approval_json"] else None
        except (TypeError, ValueError):
            approval = None
        if not isinstance(approval, Mapping) or approval.get("trust_zone") != "managed":
            return frozenset()
        allowed = frozenset(consented) & frozenset(FEATURE_NAMES)
        if not allowed:
            return frozenset()
        return allowed & self.reported_features(machine_id, job_id)

    def _take_tombstones(self, connection: sqlite3.Connection, machine_id: str, job_id: str, body: Mapping[str, Any]) -> list[dict[str, Any]] | None:
        """Hand each tombstone to the recorder (none yet) and return the ``snapshot_acked`` echo, or ``None`` when the request carried no tombstones (the answer then has no such member)."""
        entries = body.get("snapshot_tombstones")
        if not entries:
            return None
        acked: list[dict[str, Any]] = []
        for entry in entries:
            if self.tombstone_recorder is not None:
                self.tombstone_recorder(connection, machine_id, job_id, dict(entry))
            key = {"grant_id": entry["grant_id"], "manifest_digest": entry["manifest_digest"]}
            if key not in acked:
                acked.append(key)
        return acked

    def _take_removed(self, machine_id: str, body: Mapping[str, Any]) -> list[dict[str, Any]] | None:
        """RC-F2b: the tombstones a machine report carries for jobs the worker does not resume.  All of them are recorded in one transaction with their ack, so a crash cannot ack
        what was not recorded; a resend writes nothing and is acked all the same.  ``None`` when the report carried none (the answer then has no ``snapshot_acked``)."""
        entries = body.get("snapshot_removed")
        if not entries:
            return None
        acked: list[dict[str, Any]] = []
        with self.db.transaction() as connection:
            for entry in entries:
                if self.tombstone_recorder is not None:
                    self.tombstone_recorder(connection, machine_id, str(entry["job_id"]), dict(entry))
                key = {"job_id": entry["job_id"], "grant_id": entry["grant_id"], "manifest_digest": entry["manifest_digest"]}
                if key not in acked:
                    acked.append(key)
        return acked

    def _take_reported(self, machine_id: str, body: Mapping[str, Any]) -> None:
        """RC-F2e: note the copies a machine report lists, all in one transaction.  The list was checked against the schema's bound before this runs.  Entries that name no copy sent to
        this machine are dropped and counted; the log carries the machine and the count, never the entries.  A report with no ``snapshots`` changes nothing."""
        entries = body.get("snapshots")
        if not entries:
            return
        from . import folder_snapshot
        with self.db.transaction() as connection:
            _written, dropped = folder_snapshot.record_reported(self.db, connection, machine_id, entries)
        if dropped:
            LOG.info("A report from machine %s listed %d copies the controller did not send to it.", machine_id, dropped)

    # ---- a machine's own business
    def renew(self, machine: Mapping[str, Any], body: Mapping[str, Any]) -> dict[str, Any]:
        validate("renewRequest", body)
        if machine["state"] not in ("QUARANTINED", "APPROVED"):
            raise WorkerRefusal(403, "not_allowed", "This machine can no longer renew its certificate.")
        return {"schema_version": "1.0", **self.enrollment.renew(machine["machine_id"], body["certificate_request"], machine.get("serial"))}

    def report(self, machine: Mapping[str, Any], body: Mapping[str, Any]) -> dict[str, Any]:
        self.enrollment.record_report(machine["machine_id"], body)
        removed = self._take_removed(str(machine["machine_id"]), body)
        self._take_reported(str(machine["machine_id"]), body)
        self.commands.accept_results(machine["machine_id"], list(body.get("command_results") or []))      # (after the report: a result is always older than the report that must follow it)
        settings = self.settings      # one snapshot for this whole report, so the front certificate, grant facts and identity watch never mix two configurations
        self._watch_identity(machine["machine_id"], settings)
        answer: dict[str, Any] = {"schema_version": "1.0", "state": machine["state"], "recorded": True}
        if removed is not None:
            answer["snapshot_acked"] = removed
        challenge = self.enrollment.issue_telemetry_challenge(machine["machine_id"])      # (FC-46a2a: only while the machine has an active telemetry grant)
        if challenge is not None:
            answer["telemetry_challenge"] = challenge
        facts = self._grant_facts(machine["machine_id"], settings)
        if facts is not None:
            answer["grants"] = [facts]
        self._reconcile_activation(machine["machine_id"])      # (S3: before any new activation, a journal left by an earlier one is settled; the journal is per host and overwritten)
        self._activate_acknowledged(machine["machine_id"], body.get("front_client_serials"))
        serial = self._client_serial(machine["machine_id"])
        if serial is not None:
            answer["inference_client_serial"] = serial
            staged = self._staged_client_serial(machine["machine_id"])
            if staged is not None:
                answer["inference_client_staged_serial"] = staged
        if body.get("front_certificate_request") is not None:
            front, refused = self._front_certificate(machine["machine_id"], body["front_certificate_request"], settings)
            if front is not None:
                answer["front_certificate"] = front
            else:
                answer["front_certificate_refused"] = refused
        accepted = self._front_accepted(machine["machine_id"])      # (after any certificate issued above, so one just signed is listed)
        if accepted is not None:
            answer["front_certificate_accepted"] = accepted
        commands = self.commands.pending_for(machine["machine_id"])
        if commands:
            answer["commands"] = commands
        if self.project_cache is not None:      # (P12-S4-R4: kept BEFORE the opt-in is read, so the answer to the report that announces guard-off already carries no grant)
            try:
                self.project_cache.remember_space_report(machine["machine_id"], body.get("space_guard"))      # (P3, ECO-D-138: shown on the machine page; never fails a report)
            except (ConductorError, ValueError, KeyError, TypeError, AttributeError):
                LOG.warning("The space guard report of machine %s could not be kept.", machine.get("machine_id"))
        answer["process_group_optin"] = self._optin_wire(machine)
        self._project_cache_answer(machine, body, answer)
        return answer

    def _project_cache_answer(self, machine: Mapping[str, Any], body: Mapping[str, Any], answer: dict[str, Any]) -> None:
        """FC-PX-11 H1, controller first: the capability is offered, and the inventory kept, only when the authenticated session is mutual TLS (judged from the session, never from the request, and
        whatever the worker advertises).  On any other session the inventory is dropped and nothing is offered.  This never fails a report."""
        cache = self.project_cache
        if cache is None:
            return
        try:
            cache.remember_inventory(machine, body.get("project_cache"))
            offered = cache.capability(machine)
            if offered is not None:
                answer["capabilities"] = validate("reportCapabilities", {"project_cache": offered})
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
            LOG.warning("The project cache offer for machine %s could not be made; the report is recorded and the machine ships full bundles.", machine.get("machine_id"))

    def _client_serial(self, machine_id: str) -> str | None:
        """SOL-MAX H-05 h05d2b1: the serial (lower-case hex) of the controller's client certificate now stored for THIS model host, so its TLS front knows which one is current.  Told only
        while the machine has an active telemetry grant; never another machine's serial; ``None`` (the key is then absent) when there is no grant or no certificate, and this never fails a report."""
        try:
            if self.enrollment.active_telemetry_grant(machine_id) is None:
                return None
            return self.enrollment.authority.inference_client_serial(machine_id)
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
            return None

    def _front_accepted(self, machine_id: str) -> list[str] | None:
        """P5-02: the sha256 digests (sorted, lower-case hex) of the front certificates this controller would accept from THIS model host under its CURRENT grant, so the worker can tell
        that the one it keeps was signed under an earlier grant and fetch a new one.  Told only while the machine has an active telemetry grant; ``[]`` when nothing is recorded or the
        record belongs to another grant; never another machine's digests; ``None`` (the key is then absent) when there is no grant or on any error, and this never fails a report."""
        try:
            grant = self.enrollment.active_telemetry_grant(machine_id)
            if grant is None:
                return None
            recorded = self.enrollment.authority.front_certificate_digests(machine_id)
            if recorded is None or recorded[0] != grant["grant_id"]:
                return []
            return sorted(recorded[3])
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
            return None

    def _staged_client_serial(self, machine_id: str) -> str | None:
        """SOL-MAX H-05 R2c: the serial of the good staged renewal waiting for THIS model host, under the same conditions as ``_client_serial`` (a grant, this machine only); never fails a report."""
        try:
            if self.enrollment.active_telemetry_grant(machine_id) is None:
                return None
            return self.enrollment.authority.inference_client_staged_serial(machine_id)
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
            return None

    def _reconcile_activation(self, machine_id: str) -> None:
        """SOL-MAX H-05 R2c (S3): settle the activation journal of this host.  A journal whose rename happened becomes one ``INFERENCE_CLIENT_ACTIVATED`` event (only when no event for this machine
        and new serial exists), then the journal is removed; one whose rename never happened is removed with no event.  Safe to repeat; a failure leaves the journal for the next report and never
        fails this one."""
        try:
            authority = self.enrollment.authority
            pending = authority.pending_activation(machine_id)
            if pending is None:
                return
            if pending.applied:
                self.enrollment.record_inference_client_activation(
                    machine_id, old_serial=pending.old_serial, old_sha256=pending.old_sha256, new_serial=pending.new_serial, new_sha256=pending.new_sha256, reason=pending.reason)
            authority.finish_activation(machine_id, pending.new_serial)
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
            return

    def _activate_acknowledged(self, machine_id: str, acknowledged: Any) -> None:
        """SOL-MAX H-05 R2c (D5): when the front names the serial of the staged renewal (an untrusted hint that only chooses the moment), and this machine has an active telemetry grant, the staged
        certificate becomes the active one and the event is recorded in this same request.  Any other serial, no grant or no staged file changes nothing; this never fails a report."""
        if not isinstance(acknowledged, (list, tuple)) or not acknowledged:
            return
        try:
            if self.enrollment.active_telemetry_grant(machine_id) is None:
                return
            staged = self.enrollment.authority.inference_client_staged_serial(machine_id)
            if staged is None or staged not in acknowledged:
                return
            self.enrollment.authority.activate_inference_client(machine_id, staged)
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
            return
        self._reconcile_activation(machine_id)

    def _front_certificate(self, machine_id: str, request: Mapping[str, Any], settings: Any = None) -> tuple[dict[str, Any] | None, str]:
        """SOL-MAX H-05 h05d1a: the server certificate for this model host's TLS front, or one plain reason it was not signed.  It is signed only for this machine's own active
        telemetry grant, for the address the controller's configuration gives that grant's endpoint (an https:// URL with a literal IP) and that its network policy lists as a
        machine-mode TLS entry for this machine; the request only proves a key and may name nothing else.  The reasons never carry a URL or a host other than the requested
        address, and this never fails a report."""
        settings = self.settings if settings is None else settings
        try:
            grant = self.enrollment.active_telemetry_grant(machine_id)
            if grant is None:
                return None, ("This machine's telemetry grant has ended or was never given, so no front certificate was signed. An administrator can grant it again "
                              "(forgecommand machine telemetry-grant).")
            if settings is None:
                return None, "This controller has no model server configuration to check the request against, so no front certificate was signed."
            url = urlsplit(settings.endpoint(grant["endpoint_id"]).url)
            address, port, wanted = literal_address(url.hostname), url.port, literal_address(request["address"])
            if url.scheme != "https" or address is None or port is None:
                return None, ("The model server this machine's grant covers is not set up in this controller with a secure (TLS) address that is a literal IP with a port, "
                              "so no front certificate was signed. An administrator can correct the endpoint's URL.")
            if wanted != address:
                return None, "The address in the request is not the address this controller has configured for this machine's model server, so no front certificate was signed."
            policy = getattr(settings, "inference_network_policy", None)
            entry = None if policy is None else policy.tls_entry(address, port)
            if entry is None or entry.mode != "machine" or entry.machine_id != machine_id:
                return None, ("This controller's network policy does not list a machine-mode TLS entry for this machine at that address and port, so no front certificate "
                              "was signed. An administrator can add it to inference_network_policy.tls.")
            issued = self.enrollment.authority.issue_front(request["certificate_request"], machine_id, address, port, grant["grant_id"])
            item = {"certificate_pem": issued.certificate_pem, "authority_pem": issued.authority_pem, "serial": issued.serial, "sha256": issued.sha256, "not_after": issued.not_after}
            return validate("frontCertificate", item), ""
        except RequestRefusal as exc:
            return None, str(exc)
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
            return None, "This controller could not sign a front certificate right now, so none was sent. Try again later; if it repeats, tell an administrator."

    def _grant_facts(self, machine_id: str, settings: Any = None) -> dict[str, Any] | None:
        """FC-44f: the facts of this machine's own active telemetry grant, read from the controller's configured endpoint the grant names, so a model-host setup need not make a person type
        them.  Exactly ``telemetryGrantFacts`` (a name, the model identity, the served model id, the two limits, the port and the grant's end), never a URL or a host, and never another
        machine's grant.  ``None`` (the report's answer then has no ``grants``) when there is no active grant or the endpoint's facts cannot be resolved: this never fails a report."""
        settings = self.settings if settings is None else settings
        if settings is None:
            return None
        try:
            grant = self.enrollment.active_telemetry_grant(machine_id)
            if grant is None:
                return None
            endpoint = settings.endpoint(grant["endpoint_id"])
            facts = {"name": endpoint.endpoint_id, "model_identity": endpoint.model_identity, "served_model_id": endpoint.served_model_id,
                     "context_capacity": endpoint.context_capacity, "max_output_tokens": endpoint.max_output_tokens, "port": urlsplit(endpoint.url).port,
                     "expires_at": grant["expires_at"]}
            return validate("telemetryGrantFacts", facts)
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError):
            return None

    def _watch_identity(self, machine_id: str, settings: Any = None) -> None:
        """FC-43g3: compare the model identity this report shows with the Fleet for the endpoints running work on the machine uses, and hold that machine's endpoint when it differs.  The report
        is already recorded; a failure here never refuses it (the next report, about a minute later, is compared again, and dispatch compares before sending work), but it is logged
        (FC-HYG2a), naming the machine and the kind of failure only, so a comparison that keeps failing is visible rather than silent."""
        settings = self.settings if settings is None else settings
        if settings is None:
            return
        try:
            remote_identity.watch_report(self.db, settings, machine_id, now=self.now())
        except (ConductorError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            LOG.warning("The model identity in machine %s's report could not be compared with the Fleet (%s). The report is recorded; the next report is compared again "
                        "and dispatch compares before sending work. If this repeats, check the controller database and the Fleet.", machine_id, type(exc).__name__)

    # ---- jobs
    def _job(self, machine: Mapping[str, Any], job_id: str) -> sqlite3.Row:
        self._scope(machine, job_id)
        rows = self.db.query("SELECT * FROM worker_jobs WHERE job_id=? AND machine_id=?", (job_id, machine["machine_id"]))
        if not rows:
            raise WorkerRefusal(404, "unknown_job", "This machine has no such job.")
        return rows[0]

    def grant(self, job: sqlite3.Row, machine: Mapping[str, Any] | None = None, *, cache_asked: bool = False) -> dict[str, Any]:
        inputs = [{"name": row["name"], "sha256": row["sha256"], "bytes": row["bytes"]} for row in self.db.query("SELECT name,sha256,bytes FROM worker_job_inputs WHERE job_id=? ORDER BY name", (job["job_id"],))]
        # RC-S4b: a job staged with skills says its controller takes the skills_mismatch cause, on every session kind (the estimate member only goes to a cache-ready session).
        cause_ok = {"skills_cause_ok": True} if any(item["name"] == "skills" for item in inputs) else {}
        # RC-F3d: a job staged with folders likewise says its controller takes the folders_mismatch cause.  Folders go only to a worker that reports the folders feature.
        cause_ok |= {"folders_cause_ok": True} if any(item["name"] == "folders" for item in inputs) else {}
        return cause_ok | {"job_id": job["job_id"], "kind": job["kind"], "dispatch_id": job["dispatch_id"], "runner_id": job["runner_id"], "attempt_id": job["attempt_id"], "lease_id": job["lease_id"],
                "packet_sha256": job["packet_sha256"], "base_sha": job["base_sha"], "inputs": inputs, "heartbeat_seconds": HEARTBEAT_SECONDS, "lease_seconds": LEASE_SECONDS,
                "endpoint": job["endpoint_name"]} | self._ready_fields(job, machine, asked=cache_asked)

    def _ready_fields(self, job: sqlite3.Row, machine: Mapping[str, Any] | None, *, asked: bool = False) -> dict[str, Any]:
        """The new grant fields, sent together and only to a session that already receives the cache fields (R-S8): the previous release's worker validates a grant with additionalProperties false and
        refuses every job whose grant carries a field it does not know, so the estimate default never goes to a session that is not ready for the new fields."""
        fields = self._cache_fields(job, machine, asked=asked)
        return self._estimate_fields() | fields if fields else {}

    def _estimate_fields(self) -> dict[str, Any]:
        """FC-PX-11 S2b (ECO-D-121(b)): the Admin setting "default workspace estimate", an additive grant field; the previous release's worker REFUSES an unknown grant field (strict schema), so only ``_ready_fields`` sends it; a worker that does not receive it falls back to 2 GiB; absent when the controller has no settings to read."""
        settings = self.settings
        value = getattr(settings, "workspace_estimate_default_bytes", None)
        return {"workspace_estimate_default_bytes": int(value)} if isinstance(value, int) and not isinstance(value, bool) and value >= 1 else {}

    def _cache_fields(self, job: sqlite3.Row, machine: Mapping[str, Any] | None, *, asked: bool = False) -> dict[str, Any]:
        """FC-PX-11: the new grant fields, only for a session judged ready for the cache (TLS, fresh inventory of version 1); an older worker never receives a field its strict grant schema refuses."""
        cache = self.project_cache
        if cache is None or machine is None or job["kind"] != "STEP":
            return {}
        # (a machine that asked for inputs/full on a TLS session has shown it speaks the protocol, so its answer carries the fields whatever the age of its last inventory)
        if not (cache.offers(machine) and asked) and not cache.grant_ready(machine):
            return {}
        return cache.grant_fields(job["job_id"])

    def job_repository(self, job_id: str) -> str | None:
        """The repository a job's packet names, or None for a job that names none.  A machine's test job names none: when the controller's own ``worker_jobs`` row says the job's kind is
        ``MACHINE_TEST`` the answer is None, whatever its packet says (the packet names a synthetic ``machine-test/<machine>`` that no approval lists) and never from anything the worker sends,
        so ``check_pair`` judges it as the machine's own test job.  Every other job (and an unknown job id) is named from its packet through the project cache, or from its task record."""
        rows = self.db.query("SELECT kind FROM worker_jobs WHERE job_id=?", (job_id,))
        if rows and rows[0]["kind"] == "MACHINE_TEST":
            return None
        return self.project_cache.repository_of(job_id) if self.project_cache is not None else self.enrollment.access.repository_of(job_id)

    def _accept_window(self, job: sqlite3.Row, machine: Mapping[str, Any]) -> int:
        fields = self._cache_fields(job, machine)
        return int(fields["accept_seconds"]) if fields else ACCEPT_WINDOW_SECONDS

    def offer(self, machine: Mapping[str, Any], body: Mapping[str, Any]) -> dict[str, Any]:
        """One look for work (see ``_offer``), with the commands a person's request left for this machine the first time it asks after they were made."""
        answer = self._offer(machine, body)
        if machine.get("job_id") is None:
            commands = self.commands.pending_for(machine["machine_id"], fresh_only=True)
            if commands:
                answer["commands"] = commands
            answer["process_group_optin"] = self._optin_wire(machine)
        return answer

    def _optin_wire(self, machine: Mapping[str, Any]) -> dict[str, Any] | None:
        """PX-R9 S1.1 (results/px11-r9-contract.md): the machine's process-group opt-in record (granted or revoked revision) in every answer to /worker/next and /worker/report, or None.
        Never fails an answer: a record that cannot be read is None, which never refreshes an opt-in on the worker (fail closed).  P12-S4-R4: a grant is never sent while the machine's
        latest space guard report is guard-off (a revoke still is); the report of this request is remembered before this is read."""
        try:
            from .process_group_optin import ProcessGroupOptIns
            machine_id = str(machine["machine_id"])
            report = self.project_cache.space_report(machine_id) if self.project_cache is not None else None
            return ProcessGroupOptIns(self.db).wire(machine_id, report=report)
        except Exception:  # noqa: BLE001 - fail closed: no opt-in is sent
            LOG.warning("The process-group opt-in of machine %s could not be read; none is sent.", machine.get("machine_id"))
            return None

    def _offer(self, machine: Mapping[str, Any], body: Mapping[str, Any]) -> dict[str, Any]:
        """One look for work: a quarantined or refused machine always gets nothing; an approved one gets the oldest job offered to it; a machine whose approval waits for its
        test job gets that one job.  (The listener repeats this while a request waits.)"""
        validate("jobsNextRequest", body)
        if self.project_cache is not None:
            self.project_cache.convert_unsafe(machine)      # (FC-PX-11: a session that cannot take the cache never gets an incremental bundle: it gets the full one, uncharged)
        state = machine["state"]
        if state == "APPROVED":
            kinds = ("STEP", "MACHINE_TEST")      # (an approved machine is also offered the test job of a changed configuration or of a restarted model service: only the controller makes one)
        elif state == "QUARANTINED" and machine.get("approval_pending"):
            kinds = ("MACHINE_TEST",)
        else:
            return {"schema_version": "1.0", "job": None, "state": state}
        if int(body["free_slots"]) <= 0:
            return {"schema_version": "1.0", "job": None, "state": state}
        holding = set(body.get("holding") or [])
        marks = ",".join("?" for _ in kinds)
        now = self.stamp()
        with self.db.transaction() as connection:
            # a job handed out but never accepted (the worker stopped between asking and accepting) is handed out again
            again = connection.execute(
                f"SELECT * FROM worker_jobs WHERE machine_id=? AND state='GRANTED' AND kind IN ({marks}) ORDER BY granted_at, job_id", (machine["machine_id"], *kinds)).fetchall()
            for job in again:
                if job["job_id"] not in holding:
                    connection.execute("UPDATE worker_jobs SET granted_at=?,lease_expires_at=? WHERE job_id=?", (now, self.stamp(self._accept_window(job, machine)), job["job_id"]))
                    return {"schema_version": "1.0", "job": self.grant(job, machine), "state": state}
            job = connection.execute(
                f"SELECT * FROM worker_jobs WHERE machine_id=? AND state='OFFERED' AND offered_at>=? AND kind IN ({marks}) ORDER BY offered_at, job_id LIMIT 1",
                (machine["machine_id"], self.stamp(-ACCEPT_WINDOW_SECONDS), *kinds)).fetchone()
            if job is None:
                return {"schema_version": "1.0", "job": None, "state": state}
            moved = connection.execute("UPDATE worker_jobs SET state='GRANTED',granted_at=?,last_heartbeat_at=?,lease_expires_at=? WHERE job_id=? AND state='OFFERED'",
                                       (now, now, self.stamp(self._accept_window(job, machine)), job["job_id"]))
            if moved.rowcount != 1:
                return {"schema_version": "1.0", "job": None, "state": state}
            if not self.record_folder_copy(connection, job, str(machine["machine_id"]), now, "GRANTED"):
                return {"schema_version": "1.0", "job": None, "state": state}      # (RC-F1: a folder revoked or no longer allowed since staging: the job was released, unsent)
            return {"schema_version": "1.0", "job": self.grant(connection.execute("SELECT * FROM worker_jobs WHERE job_id=?", (job["job_id"],)).fetchone(), machine), "state": state}

    def folder_roots(self) -> tuple[str, ...] | None:
        """RC-F1: the configured sharing roots for the second recheck at handover; ``None`` (no settings) fails that recheck closed."""
        settings = self.settings
        return None if settings is None else tuple(getattr(settings, "directory_grant_roots", ()) or ())

    def record_folder_copy(self, connection: sqlite3.Connection, job: Mapping[str, Any], machine_id: str, stamp: str, state: str, *, storage_expected: str | None = None) -> bool:
        """RC-F1 (R2-S1), inside the transaction that sets the job GRANTED: the second recheck, then one ``FOLDER_COPY_SENT`` row per snapshot.  When a grant is revoked, no longer
        allows remote use or is no longer under a root, the job is released through the access-removal stop record and False is returned."""
        from . import folder_snapshot
        if storage_expected is None:
            row = connection.execute("SELECT facts_json FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone()
            try:
                facts = json.loads(row["facts_json"]) if row is not None and row["facts_json"] else {}
            except (TypeError, ValueError):
                facts = {}
            storage_expected = facts.get("snapshot_storage") if isinstance(facts, Mapping) and facts.get("snapshot_storage") in ("memory", "disk") else None
        if folder_snapshot.record_copy_sent(self.db, connection, job, machine_id, roots=self.folder_roots(), storage_expected=storage_expected):
            return True
        folder_snapshot.release_job(connection, str(job["job_id"]), stamp, state)
        return False

    def record_tombstone(self, connection: sqlite3.Connection, machine_id: str, job_id: str, entry: Mapping[str, Any]) -> None:
        """RC-F2b (R2-S4), inside the transaction of a heartbeat, finish or stopped notice: one audit row for the tombstone, once.  A resend writes nothing and is acked all the same."""
        from . import folder_snapshot
        folder_snapshot.record_tombstone(self.db, connection, machine_id, job_id, entry)

    def input_file(self, machine: Mapping[str, Any], job_id: str, name: str) -> tuple[Path, str, int]:
        if name not in INPUT_NAMES:
            raise WorkerRefusal(404, "unknown_input", "That is not one of the job's inputs.")
        job = self._job(machine, job_id)
        if job["state"] not in ("GRANTED", "ACCEPTED"):
            if job["stop_kind"] == "never-accepted" and str(job["stop_proof"] or "").startswith(ACCESS_RELEASE_PREFIX):
                # FC-PX-11 W2c-4: the job was released by an access removal (a download cut mid-stream by it is asked again here): the answer names the removal
                raise AccessRemoved("This machine's access to this job's project was removed, so the job was released and its input is not sent.")
            raise WorkerRefusal(409, "lease_gone", "This job is not being handed to this machine any more.")
        self._require_pod_report(job)
        rows = self.db.query("SELECT sha256,bytes,prerequisites_json,input_generation FROM worker_job_inputs WHERE job_id=? AND name=?", (job_id, name))
        if not rows:
            raise WorkerRefusal(404, "unknown_input", "This job has no such input.")
        file_name = name
        if name == "bundle":
            if json.loads(rows[0]["prerequisites_json"]) and not (self.project_cache is not None and self.project_cache.offers(machine)):
                # FC-PX-11 H1: an incremental bundle is cache-path bytes: refused, with no bytes, on any session that is not mutual TLS (a cached grant from TLS is never served over another transport)
                raise WorkerRefusal(409, "cache_not_offered", "This input is a cache transfer, which the controller serves only on the TLS listener. The machine gets a full bundle instead.")
            file_name = "bundle" if int(rows[0]["input_generation"]) == 1 else "bundle.2"
        path = job_directory(self.runtime_dir, job_id) / "inputs" / file_name
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise WorkerRefusal(503, "input_missing", "The controller no longer has this input on disk.") from exc
        if not stat.S_ISREG(info.st_mode) or info.st_size != int(rows[0]["bytes"]):
            raise WorkerRefusal(503, "input_changed", "The controller's copy of this input is not the file it recorded.")
        return path, str(rows[0]["sha256"]), int(rows[0]["bytes"])

    def accept(self, machine: Mapping[str, Any], job_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        validate("acceptRequest", body)
        self._scope(machine, job_id)
        now = self.stamp()
        cache = self.project_cache
        repository = cache.repository_of(job_id) if cache is not None and cache.offers(machine) and cache.has_inventory(str(machine["machine_id"])) else None
        access = self.enrollment.access
        precondition = access.precondition(str(machine["machine_id"])) if repository is not None else None
        with contextlib.ExitStack() as stack:
            if precondition is not None:      # FC-PX-11 F3, G2: a row that creates an access pair (what this machine holds) is written under the machine gate, on state no older than any removal
                try:
                    stack.enter_context(access.pair_creation(str(machine["machine_id"]), precondition))
                except PreconditionChanged as exc:
                    raise WorkerRefusal(409, "lease_gone", "This machine's standing changed while it was accepting, so the job was not accepted.", lease="gone") from exc
            return self._accept_locked(machine, job_id, now, cache, repository)

    def _accept_locked(self, machine: Mapping[str, Any], job_id: str, now: str, cache: Any, repository: str | None) -> dict[str, Any]:
        with self.db.transaction() as connection:
            job = connection.execute("SELECT * FROM worker_jobs WHERE job_id=? AND machine_id=?", (job_id, machine["machine_id"])).fetchone()
            if job is None:
                raise WorkerRefusal(404, "unknown_job", "This machine has no such job.")
            if job["state"] == "GRANTED" and connection.execute("SELECT 1 FROM pod_job_tokens WHERE job_id=? AND reported_at IS NULL", (job_id,)).fetchone() is not None:
                raise WorkerRefusal(409, "report_required", "A pod reports that the network is cut off and how it is isolated before it starts a step. Send that report first.")
            if job["state"] == "ACCEPTED":
                return self._accepted(job)
            if job["state"] != "GRANTED":
                raise WorkerRefusal(409, "lease_gone", "This job is not waiting to be accepted.", lease="gone")
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED',accepted_at=?,last_heartbeat_at=?,lease_expires_at=? WHERE job_id=? AND state='GRANTED'",
                               (now, now, self.stamp(LEASE_SECONDS), job_id))
            if repository is not None and cache is not None and job["kind"] == "STEP":
                # FC-PX-11: the controller's own record of what this machine verified, written in the accept transaction and only for a mutual-TLS machine that holds a cache
                cache.record_shipped(connection, str(machine["machine_id"]), repository, str(job["base_sha"]), job_id, now)
        return self._accepted(job)

    def inputs_full(self, machine: Mapping[str, Any], job_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """FC-PX-11 (D4, S4): a machine whose cache did not hold what the controller thought it did asks for the job's full bundle, once.  Refused with no work and no bytes on any session that is
        not mutual TLS (judged from the session).  Idempotent on (job, rebase_request_id); a second miss releases the job without charge.  See ``ProjectCache.rebase_full``."""
        cache = self.project_cache
        if cache is None or not cache.offers(machine):
            raise WorkerRefusal(409, "cache_not_offered", "The project cache is offered only on the TLS listener, so there is nothing to rebase here. Use the full bundle this job already lists.")
        validate("inputsFullRequest", body)
        job = self._job(machine, job_id)
        if job["kind"] != "STEP" or job["state"] not in ("GRANTED",):
            raise WorkerRefusal(409, "lease_gone", "This job is not waiting to be accepted by this machine any more.")
        try:
            cache.rebase_full(job_id, generation=int(body["input_generation"]), request_id=str(body["rebase_request_id"]))
        except ProjectCacheRefusal as exc:
            raise WorkerRefusal(exc.status, exc.code, str(exc)) from exc
        fresh = self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,))[0]
        return validate("inputsFullAnswer", {"schema_version": "1.0", "grant": self.grant(fresh, machine, cache_asked=True)})

    def _accepted(self, job: sqlite3.Row) -> dict[str, Any]:
        """The accept answer.  ``agent_configuration`` (FC-34.1) is added only when this job's packet carries one, so the answer of any other job is exactly what it was."""
        answer: dict[str, Any] = {"schema_version": "1.0", "lease": "active", "lease_seconds": LEASE_SECONDS, "live_questions": True}
        if agent_configurations.job_carries_configuration(self.db, job["attempt_id"]):
            answer["agent_configuration"] = True
        return answer

    def heartbeat(self, machine: Mapping[str, Any], job_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """Extend the lease (the controller's clock plus 120 seconds) and hand back what the controller wants done.  A job whose lease is gone is told so, and asked to hand over
        whatever partial work it holds (``recover``)."""
        validate("heartbeatRequest", body)
        self._scope(machine, job_id)
        now = self.stamp()
        with self.db.transaction() as connection:
            job = connection.execute("SELECT * FROM worker_jobs WHERE job_id=? AND machine_id=?", (job_id, machine["machine_id"])).fetchone()
            if job is None:
                raise WorkerRefusal(404, "unknown_job", "This machine has no such job.")
            acked = self._take_tombstones(connection, str(machine["machine_id"]), job_id, body)
            for name in body.get("acknowledged") or []:
                connection.execute("UPDATE worker_job_commands SET acknowledged_at=COALESCE(acknowledged_at,?),delivered_at=COALESCE(delivered_at,?) WHERE job_id=? AND command=?",
                                   (now, now, job_id, name))
                if name == "release" and connection.execute("SELECT 1 FROM worker_job_commands WHERE job_id=? AND command='release'", (job_id,)).fetchone() is not None:
                    connection.execute("UPDATE worker_jobs SET released_at=COALESCE(released_at,?) WHERE job_id=?", (now, job_id))
            state = job["state"]
            if state in ("GRANTED", "ACCEPTED"):
                if body["state"] == "fenced":
                    # the worker stopped the agent itself because it could not reach the controller: that is a stop, with the partial work still on the worker
                    connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at=?,stop_proof=?,stop_kind='fenced',last_heartbeat_at=? WHERE job_id=? AND state IN ('GRANTED','ACCEPTED')",
                                       (now, "the worker stopped the agent itself after it lost contact with the controller", now, job_id))
                    connection.execute("INSERT OR IGNORE INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES(?,?,?,?,?)",
                                       (job_id, "recover", now, "controller", "hand over the partial work"))
                    lease = "gone"
                else:
                    connection.execute("UPDATE worker_jobs SET last_heartbeat_at=?,lease_expires_at=? WHERE job_id=? AND state IN ('GRANTED','ACCEPTED')",
                                       (now, self.stamp(LEASE_SECONDS), job_id))
                    lease = "active"
            elif state == "FINISHED":
                lease = "finished"
            else:
                lease = "gone"
                # (a heartbeat that says "stopping" but is handled after the stop notice was taken was sent before the worker knew the notice had gone through: it is not a worker holding on to work)
                if state in ("SILENT", "STOPPED") and job["kind"] == "STEP" and job["released_at"] is None and not (state == "STOPPED" and body["state"] == "stopping") and connection.execute(
                        "SELECT 1 FROM worker_job_artifacts WHERE job_id=? AND name='partial'", (job_id,)).fetchone() is None:
                    connection.execute("INSERT OR IGNORE INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES(?,?,?,?,?)",
                                       (job_id, "recover", now, "controller", "hand over the partial work"))
            commands = [{"command": row["command"], "reason": row["reason"]} for row in connection.execute(
                "SELECT command,reason FROM worker_job_commands WHERE job_id=? AND acknowledged_at IS NULL ORDER BY command_id", (job_id,)).fetchall()]
            connection.execute("UPDATE worker_job_commands SET delivered_at=COALESCE(delivered_at,?) WHERE job_id=? AND acknowledged_at IS NULL", (now, job_id))
        response = {"schema_version": "1.0", "lease": lease, "lease_seconds": LEASE_SECONDS, "commands": commands, "live_questions": True}   # (FC-29 B-1: tells a worker this controller can relay a live question)
        if acked is not None:
            response["snapshot_acked"] = acked
        if body.get("question") and lease == "active" and state == "ACCEPTED" and body["state"] == "running" and not commands and job["kind"] == "STEP":
            self._require_pod_report(job)
            try:
                reply = RuntimeQuestions(self.db).relay(job, body["question"])
                if reply is not None:
                    response["question_reply"] = reply
            except (ConductorError, ValueError, TypeError):
                # A malformed/stale claim never receives an answer and cannot
                # interfere with the job's independent lease or cancellation.
                response["question_refused"] = True
        return response

    def activity_chunk(self, machine: Mapping[str, Any], job_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        validate("activityChunk", body)
        job = self._job(machine, job_id)
        self._require_pod_report(job)          # (a pod says nothing into the feed before it has reported that it is cut off and how it is isolated)
        if job["kind"] != "STEP" or not job["attempt_id"]:
            raise WorkerRefusal(409, "no_feed", "This job has no activity feed.")
        if job["state"] not in ("GRANTED", "ACCEPTED", "FINISHED", "STOPPED", "SILENT"):
            raise WorkerRefusal(409, "lease_gone", "This job takes no more activity.")
        if self.activity is None:
            raise WorkerRefusal(503, "feed_unavailable", "The activity feed is not available on this controller.")
        try:
            return {"schema_version": "1.0", **self.activity.accept_remote_chunk(str(job["attempt_id"]), int(body["first_seq"]), list(body["events"]))}
        except ConductorError as exc:
            expected = getattr(exc, "expected_seq", None)
            raise WorkerRefusal(409, "sequence_gap", str(exc), expected_seq=expected) from exc

    # ---- artifacts
    def artifact_slot(self, machine: Mapping[str, Any], job_id: str, name: str) -> tuple[Path, int]:
        """Where an upload is written first and the most it may be; refused unless this machine's job may deliver that artifact now."""
        if name not in ARTIFACT_NAMES:
            raise WorkerRefusal(404, "unknown_artifact", "That is not an artifact a job can deliver.")
        job = self._job(machine, job_id)
        allowed = ("ACCEPTED",) if name in ("bundle", "packet") else ("ACCEPTED", "STOPPED", "SILENT")
        if job["state"] not in allowed or job["released_at"]:
            raise WorkerRefusal(409, "lease_gone", "This job takes no such upload now.")
        directory = job_directory(self.runtime_dir, job_id) / "artifacts"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        return directory, MAX_ARTIFACT_BYTES[name]

    def store_artifact(self, machine: Mapping[str, Any], job_id: str, name: str, temporary: Path, sha256: str, size: int) -> dict[str, Any]:
        """Keep an upload whose bytes already matched the sha256 the worker declared (the listener checked while streaming)."""
        directory, cap = self.artifact_slot(machine, job_id, name)
        if size < 1 or size > cap:
            raise WorkerRefusal(413, "too_large", "That upload is larger than the controller accepts.")
        target = directory / name
        with self.db.transaction() as connection:
            existing = connection.execute("SELECT sha256 FROM worker_job_artifacts WHERE job_id=? AND name=?", (job_id, name)).fetchone()
            if existing is not None:
                temporary.unlink(missing_ok=True)
                if existing["sha256"] != sha256:
                    raise WorkerRefusal(409, "already_delivered", "A different file was already delivered under this name; the first one is kept.")
                return {"schema_version": "1.0", "stored": True, "idempotent": True}
            os.replace(temporary, target)
            os.chmod(target, 0o600)
            connection.execute("INSERT INTO worker_job_artifacts(job_id,name,sha256,bytes,received_at) VALUES(?,?,?,?,?)", (job_id, name, sha256, size, self.stamp()))
        return {"schema_version": "1.0", "stored": True, "idempotent": False}

    def finish(self, machine: Mapping[str, Any], job_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """The worker says it is done and describes its result (a ResultManifest).  The bytes it describes must already be delivered, and must be exactly what the manifest says."""
        # (FC-43g2: the end identity is untrusted evidence next to the result.  It never makes a finish invalid; a malformed one is stored as absent, so only the rest of the body is validated here.)
        shown = body.get("end_identity") if isinstance(body, dict) else None
        validate("finishRequest", {key: value for key, value in body.items() if key != "end_identity"} if isinstance(body, dict) else body)
        end_identity = remote_identity.accepted(shown)
        self._scope(machine, job_id)
        now = self.stamp()
        manifest = normalize_result_manifest(ResultManifest(
            dispatch_id=body["dispatch_id"], source_runner_id=body["source_runner_id"], source_worktree_id=body["source_worktree_id"], packet_sha256=body["packet_sha256"],
            packet_bytes=body["packet_bytes"], base_sha=body["base_sha"], object_format=body["object_format"], bundle_sha256=body["bundle_sha256"], bundle_bytes=body["bundle_bytes"],
            candidate_sha=body["candidate_sha"], tree_sha=body["tree_sha"]))
        if manifest is None:
            raise WorkerRefusal(400, "bad_manifest", "The result description is not one the controller accepts.")
        gone = False
        with self.db.transaction() as connection:
            job = connection.execute("SELECT * FROM worker_jobs WHERE job_id=? AND machine_id=?", (job_id, machine["machine_id"])).fetchone()
            if job is None:
                raise WorkerRefusal(404, "unknown_job", "This machine has no such job.")
            acked = self._take_tombstones(connection, str(machine["machine_id"]), job_id, body)
            echo = {} if acked is None else {"snapshot_acked": acked}
            if job["state"] == "FINISHED":
                if job["manifest_digest"] == manifest.digest:
                    return {"schema_version": "1.0", "finished": True, "idempotent": True, **echo}
                raise WorkerRefusal(409, "already_finished", "A different result was already delivered for this job; the first one is kept.")
            if job["state"] == "GRANTED":
                raise WorkerRefusal(409, "not_accepted", "This job was never accepted by this machine, so it cannot have a result. Accept the job first.")
            if job["state"] != "ACCEPTED":
                connection.execute("INSERT OR IGNORE INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES(?,?,?,?,?)",
                                   (job_id, "recover", now, "controller", "the lease is gone; hand over the work as recovered evidence"))
                gone = True
            else:
                self._check_manifest(connection, job, manifest)
                connection.execute("UPDATE worker_jobs SET state='FINISHED',finished_at=?,manifest_json=?,manifest_digest=?,last_heartbeat_at=? WHERE job_id=? AND state='ACCEPTED'",
                                   (now, json.dumps(manifest.canonical(), sort_keys=True), manifest.digest, now, job_id))
                if connection.execute("SELECT 1 FROM worker_job_inputs WHERE job_id=? AND name='skills'", (job_id,)).fetchone() is not None:
                    skills_flag.record_success(connection, str(machine["machine_id"]))      # (RC-S3b: a step that was sent skills finished, so they were placed; the count of mismatches in a row goes back to 0)
                if connection.execute("SELECT 1 FROM worker_job_inputs WHERE job_id=? AND name='folders'", (job_id,)).fetchone() is not None:
                    folders_flag.record_success(connection, str(machine["machine_id"]))      # (RC-F3d: a step that was sent folders finished, so its copies matched; the count goes back to 0)
                if end_identity is not None:      # (FC-43g2: kept with the finish, in this same transaction; a malformed one leaves no row)
                    connection.execute("INSERT INTO worker_job_end_identities(job_id,identity_json,recorded_at) VALUES(?,?,?)", (job_id, remote_identity.canonical(end_identity), now))
                # (a pod's credential ends with its step: it is good for the finish route alone for a short while, so a result whose answer was lost can be sent again)
        if gone:
            raise WorkerRefusal(409, "lease_gone", "The controller no longer holds this job for you, so the result cannot be taken as the step's result. Hand the work over when asked (recover).", lease="gone")
        return {"schema_version": "1.0", "finished": True, "idempotent": False, "manifest_digest": manifest.digest, **echo}

    @staticmethod
    def _check_manifest(connection: sqlite3.Connection, job: sqlite3.Row, manifest: ResultManifest) -> None:
        if manifest.dispatch_id != job["dispatch_id"] or manifest.source_runner_id != job["runner_id"] or manifest.base_sha != job["base_sha"]:
            raise WorkerRefusal(400, "wrong_job", "The result description does not belong to this job.")
        wanted = {"packet": (manifest.packet_sha256, manifest.packet_bytes)}
        if manifest.has_bundle:
            wanted["bundle"] = (str(manifest.bundle_sha256), int(manifest.bundle_bytes))
        for artifact, (digest, size) in wanted.items():
            row = connection.execute("SELECT sha256,bytes FROM worker_job_artifacts WHERE job_id=? AND name=?", (job["job_id"], artifact)).fetchone()
            if row is None or row["sha256"] != digest or int(row["bytes"]) != int(size):
                raise WorkerRefusal(409, "artifact_missing", f"The {artifact} the result describes has not been delivered intact.")
        if not manifest.has_bundle and connection.execute("SELECT 1 FROM worker_job_artifacts WHERE job_id=? AND name='bundle'", (job["job_id"],)).fetchone() is not None:
            raise WorkerRefusal(409, "bundle_not_described", "A bundle was delivered but the result description does not mention it.")

    @staticmethod
    def _notice_digest(proof: str) -> str:
        return hashlib.sha256(proof.encode("utf-8")).hexdigest()

    @classmethod
    def _record_accepted_notice(cls, db: Database, connection: sqlite3.Connection, machine_id: str, job_id: str, body: Mapping[str, Any], proof: str) -> None:
        """PX-R9 S8: keep the accepted stop notice as the worker sent it (its kind, cause, the digest of its words and its partial-work digest), in the audit trail, in the transaction that stops the job."""
        db.audit(connection, actor=f"machine:{machine_id}"[:128], event_type=STOP_NOTICE_EVENT, controller_version=__version__, policy_version=STOP_NOTICE_POLICY,
                 reason="the machine's stop notice for a job was accepted",
                 details={"job_id": job_id, "machine_id": machine_id, "kind": body["kind"], "cause": body.get("cause"), "proof_sha256": cls._notice_digest(proof),
                          "partial_sha256": body.get("partial_sha256")},
                 correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})

    @staticmethod
    def _accepted_notice(connection: sqlite3.Connection, machine_id: str, job_id: str) -> dict[str, Any] | None:
        """The stored notice that stopped this job, or ``None`` for a stop accepted before notices were stored (those are judged the old way)."""
        row = connection.execute("SELECT details_json FROM audit_events WHERE event_type=? AND machine_id=? AND json_extract(details_json,'$.job_id')=? ORDER BY audit_id LIMIT 1",
                                 (STOP_NOTICE_EVENT, machine_id, job_id)).fetchone()
        return None if row is None else json.loads(row["details_json"])

    @classmethod
    def _refuse_unless_same_stop(cls, connection: sqlite3.Connection, job: sqlite3.Row, body: Mapping[str, Any], proof: str) -> None:
        """Raise 409 ``conflicting_stop`` unless ``body`` is the stop notice already accepted for ``job``.  The notice is compared with the STORED one: the same kind, the same words, the same cause
        (a notice with a cause and one without are different notices, whichever came first) and the same partial work.  A stop accepted before notices were stored has only the stop record, which
        is compared the old way (the marker the controller writes for a cause is the only trace of it)."""
        stored = cls._accepted_notice(connection, str(job["machine_id"]), str(job["job_id"]))
        if stored is not None:
            same = (stored.get("kind") == body["kind"] and stored.get("proof_sha256") == cls._notice_digest(proof) and stored.get("cause") == body.get("cause")
                    and stored.get("partial_sha256") == body.get("partial_sha256"))
        else:
            recorded = str(job["stop_proof"] or "")
            sent = {proof}
            if job["kind"] == "STEP" and body["kind"] == "failed":
                if body.get("cause") == "prerequisite":
                    sent.add((UNCHARGED_PREFIX + proof)[:512])
                elif body.get("cause") == "insufficient_space":
                    sent = {(SPACE_PREFIX + proof)[:512]}
            partial = body.get("partial_sha256")
            held = None
            if job["kind"] == "STEP":
                row = connection.execute("SELECT artifact_sha256 FROM recovered_work WHERE job_id=?", (job["job_id"],)).fetchone()
                held = None if row is None else row["artifact_sha256"]
            same = body["kind"] == job["stop_kind"] and recorded in sent and (job["kind"] != "STEP" or partial == held)
        if not same:
            raise WorkerRefusal(409, "conflicting_stop", "The controller already holds a different stop notice for this job (another kind, proof, cause or partial work), so this one is not taken. Nothing was changed.")

    @staticmethod
    def _is_recovered_handover(connection: sqlite3.Connection, job: sqlite3.Row, body: Mapping[str, Any]) -> bool:
        """The hand-over of a guard-stopped job's partial work as ``kind: recovered`` is the accepted second step after a worker stop, not a conflicting notice (ECO-D-146 S8, ruling D1):
        the job's stop was not itself a ``recovered`` one and the notice names the partial work already delivered intact.  A wrong or missing digest is not this, so S8 still judges it."""
        partial = body.get("partial_sha256")
        if body["kind"] != "recovered" or partial is None or job["stop_kind"] == "recovered":
            return False
        row = connection.execute("SELECT sha256 FROM worker_job_artifacts WHERE job_id=? AND name='partial'", (job["job_id"],)).fetchone()
        return row is not None and row["sha256"] == partial

    def _prerequisite_cause_held(self, connection: sqlite3.Connection, machine_id: str, job_id: str) -> bool:
        """RC-prereq: cause ``prerequisite`` is honoured only when the job's bundle was staged with prerequisites, or for the PX-R9 S1 identity refusal (the machine's latest
        report shows a cgroup fallback and no process-group opt-in is in effect).  Anything unreadable is not held (fail closed).  The second case rests on the machine's own report."""
        try:
            row = connection.execute("SELECT prerequisites_json FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job_id,)).fetchone()
            staged = json.loads(row["prerequisites_json"]) if row is not None and row["prerequisites_json"] else []
            if isinstance(staged, list) and staged:
                return True
            from .process_group_optin import FALLBACK_REASONS, ProcessGroupOptIns
            report = self.project_cache.space_report(machine_id) if self.project_cache is not None else None
            bound = report.get("signal_bound") if isinstance(report, Mapping) else None
            if not isinstance(bound, Mapping) or bound.get("reason") not in FALLBACK_REASONS:
                return False
            return ProcessGroupOptIns(_ConnectionReads(connection)).shown(machine_id, report)["in_effect"] is False
        except Exception:  # noqa: BLE001 - fail closed: the stop is charged like any failure
            return False

    def stopped(self, machine: Mapping[str, Any], job_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """The worker says the agent is stopped (a cancel, an interrupt, a failure, or the hand-over of partial work).  The proof is its own word, kept as evidence."""
        validate("stoppedRequest", body)
        self._scope(machine, job_id)
        proof = " ".join(redact_text(str(body["proof"])).split())[:400] or "the machine reports the agent stopped"
        now = self.stamp()
        restage = False      # (a skills or folders mismatch: this job's staged inputs go after the stop, so the next dispatch stages afresh)
        with self.db.transaction() as connection:
            job = connection.execute("SELECT * FROM worker_jobs WHERE job_id=? AND machine_id=?", (job_id, machine["machine_id"])).fetchone()
            if job is None:
                raise WorkerRefusal(404, "unknown_job", "This machine has no such job.")
            if job["state"] in ("FINISHED", "WITHDRAWN"):
                raise WorkerRefusal(409, "not_stoppable", "This job is already over.")
            if job["state"] == "STOPPED" and job["stop_kind"] in _WORKER_STOP_KINDS and not self._is_recovered_handover(connection, job, body):
                # ECO-D-146 S8: the worker already told us this stop.  The SAME notice again is answered 200 with duplicate true (the worker may then stop re-sending it); any other
                # notice for the job is refused 409 with a reason, so the worker keeps it pending and shows it rather than counting a conflicting notice as delivered.
                self._refuse_unless_same_stop(connection, job, body, proof)
                acked = self._take_tombstones(connection, str(machine["machine_id"]), job_id, body)
                return {"schema_version": "1.0", "stopped": True, "duplicate": True, **({} if acked is None else {"snapshot_acked": acked})}
            acked = self._take_tombstones(connection, str(machine["machine_id"]), job_id, body)
            partial = body.get("partial_sha256")
            if partial is not None:
                row = connection.execute("SELECT sha256,bytes FROM worker_job_artifacts WHERE job_id=? AND name='partial'", (job_id,)).fetchone()
                if row is None or row["sha256"] != partial:
                    raise WorkerRefusal(409, "artifact_missing", "The partial work you describe has not been delivered intact.")
                if job["kind"] == "STEP" and connection.execute("SELECT 1 FROM recovered_work WHERE job_id=?", (job_id,)).fetchone() is None:
                    connection.execute(
                        "INSERT INTO recovered_work(recovery_id,job_id,attempt_id,machine_id,state,artifact_sha256,artifact_bytes,base_sha,received_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        (f"recovered-{job_id}", job_id, job["attempt_id"], machine["machine_id"], "RECEIVED", row["sha256"], int(row["bytes"]), job["base_sha"], now))
            stored_proof = proof
            if (body.get("cause") == "prerequisite" and body["kind"] == "failed" and job["state"] == "ACCEPTED" and job["kind"] == "STEP"
                    and self.project_cache is not None and self.project_cache.offers(machine) and self._prerequisite_cause_held(connection, str(machine["machine_id"]), job_id)):
                # FC-PX-11 (a): a prerequisite that failed AFTER accept stops the job without charging the attempt.  The controller writes the marker itself (the stop record); a job that
                # was only granted, or a stop that gives no such cause, is judged as before.
                stored_proof = (UNCHARGED_PREFIX + proof)[:512]
            elif body.get("cause") == "insufficient_space" and body["kind"] == "failed" and job["state"] in ("GRANTED", "ACCEPTED") and job["kind"] == "STEP":
                # ECO-D-121(a): the worker refused the step for want of disk space before it made the working copy, so the step never ran: the controller writes its own marker and the
                # attempt is not charged.  Any session may send it (space is not a cache matter); the scheduler bounds it with the prerequisite release's UNCHARGED_LIMIT.
                stored_proof = (SPACE_PREFIX + proof)[:512]
            if job["state"] != "STOPPED":
                moved = connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at=?,stop_proof=?,stop_kind=? WHERE job_id=? AND state IN ('GRANTED','ACCEPTED','SILENT')",
                                           (now, stored_proof, body["kind"], job_id)).rowcount
                if moved:
                    self._record_accepted_notice(self.db, connection, str(machine["machine_id"]), job_id, body, proof)
                    cause = body.get("cause") if body["kind"] == "failed" and job["kind"] == "STEP" else None
                    if cause in (skills_flag.CAUSE, folders_flag.CAUSE):
                        # (RC-F3e: a cause counts only when this job was sent that input; otherwise it is ignored here)
                        staged = connection.execute("SELECT 1 FROM worker_job_inputs WHERE job_id=? AND name=?",
                                                    (job_id, "skills" if cause == skills_flag.CAUSE else "folders")).fetchone()
                        if staged is None:
                            cause = None
                    if cause == skills_flag.CAUSE:
                        # RC-S3b: skills that could not be placed.  Counted in the transaction that stops the job; two in a row set the flag that keeps skill steps off the machine.
                        restage = True
                        skills_flag.record_mismatch(connection, str(machine["machine_id"]), now, proof)
                    elif cause == folders_flag.CAUSE:
                        # RC-F3d: a folder copy whose bytes did not match its manifest.  Counted in the same transaction; two in a row keep folder copies off the machine.
                        restage = True      # (the staged inputs go below as well, so the retry stages the copy again)
                        folders_flag.record_mismatch(connection, str(machine["machine_id"]), now, proof)
            connection.execute("UPDATE worker_job_commands SET acknowledged_at=COALESCE(acknowledged_at,?),delivered_at=COALESCE(delivered_at,?) WHERE job_id=? AND command IN ('cancel','interrupt')", (now, now, job_id))      # (the stop notice answers a stop command)
            self.pod_tokens.revoke_job_certificates(connection, job_id)
        if restage:
            # RC-S3b and RC-F3d: the staged inputs of this job go, so the next dispatch stages afresh (a staged inputs.json is otherwise reused, and a damaged skills file with it).
            # RC-S4: only the inputs and their list.  The artifacts folder stays, because it may hold partial work the worker already delivered.  This job's own folder only.
            folder = job_directory(self.runtime_dir, job_id)
            shutil.rmtree(folder / "inputs", ignore_errors=True)
            (folder / "inputs.json").unlink(missing_ok=True)
        return {"schema_version": "1.0", "stopped": True, **({} if acked is None else {"snapshot_acked": acked})}
