"""The one-use job token of a Kubernetes pod (Stage 18b, D-045).

A pod holds no Kubernetes credential and no Secret exists for it.  The controller mints, when it launches a step's Job, a random token that is valid for that one step: only its
sha256 is kept.  The token travels in the pod's environment.  The pod's first act is to redeem it once, over TLS and with the controller's authority checked by fingerprint, for a
**job certificate**:

* the controller moves the token ISSUED -> REDEEMED and the step OFFERED -> GRANTED in one transaction, so the token works once;
* the certificate is signed by the machine authority from the public key of a request whose key was made in the pod, is recorded beside the one job it is good for, is refused for
  every other job and for every machine route, and ends with the job's lease (it is revoked when the step finishes, stops or loses its lease);
* a token redeemed twice, redeemed by a pod that is not the Job's pod, or presented after its time, fails the step: the certificate is revoked, the Job is removed by the controller's
  next pass, and the step says "this step's one-time pod credential was used by someone else".

Whatever the pod says is evidence: the pod's name and uid are compared with what the cluster says about the Job's pod, and a pod that cannot be matched is refused.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__
from .database import Database
from .errors import ConductorError
from .machine_ca import MachineAuthority, MachineAuthorityError, SignedCertificate
from .kube_config import ClusterConfig, ClusterConfigError, from_stored, image_digest_of, read_pinned_certificate
from .worker_protocol import ACCEPT_WINDOW_SECONDS

POLICY_VERSION = "pod-job-token"
#: The controller asks a pod to stop its agent this long before the Job's deadline, so the work done so far is handed over before the cluster kills the pod (the termination grace period
#: of the pod plus a minute).
DEADLINE_MARGIN_SECONDS = 180
TOKEN_BYTES = 32
USED_BY_SOMEONE_ELSE = "this step's one-time pod credential was used by someone else"
#: The certificate of a pod is not valid longer than the step's longest possible run plus this much.
CERTIFICATE_SLACK_SECONDS = 600


class TokenRefused(ConductorError):
    """A redeem the controller will not honour.  ``status`` and ``code`` are what the pod is told; nothing about the real token is ever in the words."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code = status, code


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


@dataclass(frozen=True)
class PodIdentity:
    """What the cluster says about the pod of a Job (untrusted evidence, compared with what the pod claimed)."""

    name: str
    uid: str
    job_uid: str | None
    image_id: str | None
    pod_ip: str | None = None
    #: Plain words when the pod is not the pod the controller made (an extra container, a changed specification): it can never be given a certificate.
    problem: str | None = None
    #: False while the pod exists but its container is not yet running with its image named: the pod can be told apart from an impostor, but is not given its credential yet.
    started: bool = True


PodVerifier = Callable[[sqlite3.Row], "PodIdentity | None"]


class PodTokens:
    def __init__(self, database: Database, authority: MachineAuthority, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self.authority = authority
        self._clock = clock or (lambda: datetime.now(UTC))
        # RC-F1: called as (connection, job, cluster_id, stamp, state, storage_expected=...) inside the grant transaction; False releases the job (WorkerService.record_folder_copy)
        self.folder_copy: Callable[..., bool] | None = None

    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _audit(self, connection: sqlite3.Connection, *, event_type: str, reason: str, machine_id: str, job_id: str, details: Mapping[str, Any] | None = None,
               outcome: str = "SUCCEEDED") -> None:
        self.db.audit(connection, actor="controller", event_type=event_type, reason=reason, controller_version=__version__, policy_version=POLICY_VERSION,
                      details={"job_id": job_id, **dict(details or {})}, correlation={"machine_id": machine_id, "dispatch_id": job_id, "outcome_class": outcome})

    # ---- minting (inside the launch transaction)
    def mint(self, connection: sqlite3.Connection, *, job_id: str, cluster_id: str, config_version: int, config_digest: str, job_name: str, window_seconds: int) -> str:
        """Make the token of one step and keep its digest.  The token is returned once, to be put into the Job; it is not stored."""
        token = new_token()
        now = self.now()
        connection.execute(
            "INSERT INTO pod_job_tokens(token_sha256,job_id,cluster_id,config_version,config_digest,state,issued_at,expires_at,job_name) VALUES(?,?,?,?,?,?,?,?,?)",
            (token_digest(token), job_id, cluster_id, config_version, config_digest, "ISSUED", _iso(now), _iso(now + timedelta(seconds=window_seconds)), job_name))
        return token

    def row_for_job(self, job_id: str) -> sqlite3.Row | None:
        rows = self.db.query("SELECT * FROM pod_job_tokens WHERE job_id=?", (job_id,))
        return rows[0] if rows else None

    # ---- ending a step's credential
    def revoke_job_certificates(self, connection: sqlite3.Connection, job_id: str) -> int:
        return connection.execute("UPDATE machine_certificates SET state='REVOKED' WHERE job_id=? AND state IN ('CURRENT','SUPERSEDED')", (job_id,)).rowcount

    def void(self, connection: sqlite3.Connection, job_id: str, reason: str) -> bool:
        """The token can never be used again (and its certificate, if it was redeemed, stops working)."""
        stamp = _iso(self.now())
        moved = connection.execute("UPDATE pod_job_tokens SET state='VOID',voided_at=?,void_reason=? WHERE job_id=? AND state IN ('ISSUED','REDEEMED')", (stamp, reason[:400], job_id)).rowcount
        self.revoke_job_certificates(connection, job_id)
        return moved == 1

    def fail_step(self, job_id: str, reason: str, *, event: str = "POD_CREDENTIAL_REFUSED") -> None:
        """The step cannot be trusted any more: its credential is void, its certificate revoked, and the step is recorded as stopped with the reason (the controller's next pass removes
        the Job and confirms it is gone, and the step is retried within its attempt limit)."""
        stamp = _iso(self.now())
        with self.db.transaction() as connection:
            job = connection.execute("SELECT job_id,machine_id,state FROM worker_jobs WHERE job_id=?", (job_id,)).fetchone()
            if job is None:
                return
            self.void(connection, job_id, reason)
            if job["state"] in ("OFFERED", "GRANTED", "ACCEPTED", "SILENT"):
                connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at=?,stop_proof=?,stop_kind='failed' WHERE job_id=? AND state IN ('OFFERED','GRANTED','ACCEPTED','SILENT')",
                                   (stamp, reason[:400], job_id))
            self._audit(connection, event_type=event, reason=reason[:500], machine_id=str(job["machine_id"]), job_id=job_id, outcome="DENIED")

    # ---- redeeming
    def redeem(self, token: str, request_pem: str, *, pod_name: str, pod_uid: str, source: str, verify_pod: PodVerifier | None) -> dict[str, Any]:
        """Exchange a token for a job certificate.  Raises ``TokenRefused`` (the words the pod is told); a duplicate or mismatched redeem also fails the step."""
        digest = token_digest(token)
        rows = self.db.query(
            "SELECT t.*,j.state job_state,j.kind job_kind,j.machine_id job_machine FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE t.token_sha256=?", (digest,))
        if not rows:
            raise TokenRefused(401, "token_unknown", "This credential is not one the controller issued.")
        row = rows[0]
        job_id, cluster_id = str(row["job_id"]), str(row["cluster_id"])
        if row["state"] == "REDEEMED":
            # Someone redeems a token that was already redeemed: either the pod was run twice or somebody else holds the token.  The step cannot be trusted either way.
            self.fail_step(job_id, USED_BY_SOMEONE_ELSE)
            raise TokenRefused(409, "token_used", "This credential was already used, so the step was stopped.")
        if row["state"] == "VOID":
            raise TokenRefused(410, "token_void", "This credential is no longer valid.")
        now = self.now()
        if str(row["expires_at"]) <= _iso(now):
            with self.db.transaction() as connection:
                self.void(connection, job_id, "the pod did not redeem its credential in time")
            raise TokenRefused(410, "token_expired", "This credential's time has passed, so the step was not started.")
        if row["job_state"] != "OFFERED":
            raise TokenRefused(409, "step_not_waiting", "The controller is no longer waiting for a pod for this step.")
        identity = self.db.query("SELECT state,qualification,approval_json,kind FROM machine_identities WHERE machine_id=?", (cluster_id,))
        if not identity or identity[0]["kind"] != "KUBERNETES":
            raise TokenRefused(403, "cluster_unknown", "This credential belongs to no cluster the controller knows.")
        standing = identity[0]
        if not (standing["state"] == "APPROVED" or (standing["state"] == "QUARANTINED" and standing["approval_json"] is not None and row["job_kind"] == "MACHINE_TEST")):
            raise TokenRefused(403, "cluster_not_approved", "This cluster is not approved to run steps, so the step was not started.")
        if not pod_name or not pod_uid:
            raise TokenRefused(400, "pod_unnamed", "The pod did not say which pod it is.")
        # What the cluster says the Job's pod is must be the pod that presents the token (the pod's name and uid are untrusted; the cluster's are evidence).  And the pod must be *running*:
        # its container started, its image named.  A credential is never handed to a pod that has only been made - anyone who can read the Job's specification knows its name and uid.
        observed: PodIdentity | None = None
        config = self._config(cluster_id, int(row["config_version"]))
        if verify_pod is not None:
            observed = verify_pod(row)
            if observed is None:
                raise TokenRefused(503, "pod_unverified", "The controller could not yet confirm that this pod is running with the cluster. Try again in a moment.")
            if observed.problem:
                self.fail_step(job_id, f"{observed.problem}, so the step was stopped")
                raise TokenRefused(409, "wrong_pod", "This pod is not the pod the controller made for this step, so the step was stopped.")
            if observed.name != pod_name or observed.uid != pod_uid:
                self.fail_step(job_id, USED_BY_SOMEONE_ELSE + " (a pod that is not this step's pod presented its credential)")
                raise TokenRefused(409, "wrong_pod", "This credential belongs to a different pod, so the step was stopped.")
            if not observed.started or not observed.image_id:
                raise TokenRefused(503, "pod_unverified", "The cluster has not yet said that this pod's container is running its image. Try again in a moment.")
            if image_digest_of(observed.image_id) != config.image_digest:
                shown = image_digest_of(observed.image_id)
                self.fail_step(job_id, f"the pod runs the image {'sha256:' + shown if shown else 'with no digest'}, not the configured sha256:{config.image_digest}, so the step was stopped",
                               event="POD_IMAGE_REFUSED")
                raise TokenRefused(409, "image_mismatch", "This pod is not running the image the cluster is configured for, so the step was stopped.")
            if config.pods_reach_listener_unchanged and observed.pod_ip and source != observed.pod_ip:
                self.fail_step(job_id, f"the credential was presented from {source[:80]}, not from the address the cluster gave the pod ({observed.pod_ip[:80]}), so the step was stopped")
                raise TokenRefused(409, "wrong_address", "This credential was presented from an address that is not this pod's, so the step was stopped.")
        signed = self._sign(request_pem, cluster_id, job_id, config)
        stamp = _iso(now)
        try:
            with self.db.transaction() as connection:
                moved = connection.execute("UPDATE pod_job_tokens SET state='REDEEMED',redeemed_at=?,pod_name=?,pod_uid=?,source_address=?,cert_serial=? WHERE token_sha256=? AND state='ISSUED'",
                                           (stamp, pod_name[:253], pod_uid[:128], source[:80], signed.serial, digest))
                if moved.rowcount != 1:
                    raise _Raced()
                granted = connection.execute(
                    "UPDATE worker_jobs SET state='GRANTED',granted_at=?,last_heartbeat_at=?,lease_expires_at=? WHERE job_id=? AND state='OFFERED'",
                    (stamp, stamp, _iso(now + timedelta(seconds=ACCEPT_WINDOW_SECONDS)), job_id))
                if granted.rowcount != 1:
                    raise _Raced()
                if self.folder_copy is not None:      # RC-F1 (R2-S1): the second recheck and one FOLDER_COPY_SENT row per snapshot, in this transaction; a pod keeps its copy in memory
                    job = connection.execute("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,)).fetchone()
                    if not self.folder_copy(connection, job, cluster_id, stamp, "GRANTED", storage_expected="memory"):
                        raise _FolderReleased()
                connection.execute(
                    "INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by,job_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (signed.serial, cluster_id, signed.sha256, signed.public_key_sha256, signed.not_before, self._not_after(signed, now, config), "CURRENT", stamp, "pod-redeem", job_id))
                if observed is not None and observed.image_id:
                    connection.execute("UPDATE pod_job_tokens SET image_id=? WHERE token_sha256=? AND image_id IS NULL", (str(observed.image_id)[:400], digest))
                self._audit(connection, event_type="POD_CREDENTIAL_REDEEMED", reason="a pod redeemed its step's one-time credential for a job certificate", machine_id=cluster_id, job_id=job_id,
                            details={"pod_name": pod_name[:253], "pod_uid": pod_uid[:128], "serial": signed.serial})
        except _Raced:
            self._lost_race(job_id)
            raise
        except _FolderReleased:
            # (the grant rolled back, so the job is still OFFERED: it is released here through the access-removal stop record, and the pod gets no credential)
            from . import folder_snapshot
            with self.db.transaction() as connection:
                folder_snapshot.release_job(connection, job_id, stamp, "OFFERED")
            raise TokenRefused(409, "access_removed", "A shared folder of this step was revoked or may no longer leave the controller's machine, so the step was released.") from None
        return {"certificate_pem": signed.pem, "serial": signed.serial, "not_after": self._not_after(signed, now, config), "job_id": job_id, "cluster_id": cluster_id,
                "config": config, "config_version": int(row["config_version"]), "job_kind": row["job_kind"], "stop_after_seconds": self._stop_after(row, now, config)}

    def _lost_race(self, job_id: str) -> None:
        """Two things happened to the token or the step at the same moment.  If the step has since been given up for another reason (it was withdrawn, stopped or went silent) that reason
        stands and nothing else is claimed; if the token itself was used by someone else, the step is failed in those words.  Either way the credential is void."""
        rows = self.db.query("SELECT t.state token_state,j.state job_state,j.stop_proof FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE t.job_id=?", (job_id,))
        if rows and rows[0]["token_state"] != "REDEEMED" and rows[0]["job_state"] != "OFFERED":
            with self.db.transaction() as connection:
                self.void(connection, job_id, "the step was given up before the pod redeemed its credential: " + str(rows[0]["stop_proof"] or rows[0]["job_state"])[:200])
            return
        self.fail_step(job_id, USED_BY_SOMEONE_ELSE)

    def _config(self, cluster_id: str, version: int) -> ClusterConfig:
        rows = self.db.query("SELECT config_json FROM cluster_configs WHERE cluster_id=? AND version=?", (cluster_id, version))
        if not rows:
            raise TokenRefused(409, "config_gone", "The cluster's configuration for this step is not known.")
        try:
            config = from_stored(rows[0]["config_json"])
        except (ClusterConfigError, ValueError) as exc:
            # like a configuration that is gone: nothing is issued and the pod's agent never starts; the credential is left as it was and lapses with its window
            raise TokenRefused(409, "config_invalid", "The cluster's stored configuration for this step no longer reads correctly, so the step was not started. Resubmit the cluster's configuration.") from exc
        self._require_pins_current(config)
        return config

    def _require_pins_current(self, config: ClusterConfig) -> None:
        """A pinned model-server certificate that has expired (or is not yet valid) by this controller's clock would give the pod a trust anchor it can never verify: refuse before any
        state changes, so the token stays issued and the step stays offered.  Stored configurations still read back digest-stable; this is judged only here, at redeem."""
        now = self.now()
        for endpoint in config.endpoints:
            if not endpoint.tls:
                continue
            try:
                _text, starts, expires = read_pinned_certificate(ssl.PEM_cert_to_DER_cert(endpoint.tls["certificate_pem"].strip()))
            except (ClusterConfigError, ValueError):
                starts = expires = None
            if starts is None or expires is None:
                span = "its dates could not be read"
            elif starts <= now < expires:
                continue
            else:
                span = f"it is valid from {starts.date().isoformat()} to {expires.date().isoformat()}, and this controller's clock says {now.date().isoformat()}"
            raise TokenRefused(409, "config_invalid", f"The certificate pinned for the model server {endpoint.name[:80]!r} is not valid now ({span}), so the step was not started. "
                               "Pin the server's current certificate and resubmit the cluster's configuration (and check this machine's clock if the dates look wrong).")

    def _sign(self, request_pem: str, cluster_id: str, job_id: str, config: ClusterConfig) -> SignedCertificate:
        try:
            return self.authority.sign_job(request_pem, cluster_id, job_id)
        except MachineAuthorityError as exc:
            raise TokenRefused(400, "bad_request", str(exc)) from None

    @staticmethod
    def _stop_after(row: sqlite3.Row, now: datetime, config: ClusterConfig) -> int:
        """How long the pod may run before it stops its own agent: the cluster kills the pod when the Job's deadline passes (counted from when the controller made the Job), and the pod must have
        handed over its work by then."""
        try:
            made = datetime.fromisoformat(str(row["issued_at"]))
        except ValueError:
            return 0
        left = config.active_deadline_seconds - int((now - made).total_seconds()) - DEADLINE_MARGIN_SECONDS
        return max(0, left)

    @staticmethod
    def _not_after(signed: SignedCertificate, now: datetime, config: ClusterConfig) -> str:
        """The controller's own limit on the certificate: the step's longest possible run plus a little, never longer than the certificate itself."""
        limit = _iso(now + timedelta(seconds=config.active_deadline_seconds + CERTIFICATE_SLACK_SECONDS))
        return min(limit, signed.not_after)


class _FolderReleased(Exception):
    """RC-F1: the second recheck at the grant failed; the grant transaction rolls back and the job is released after it."""


class _Raced(TokenRefused):
    def __init__(self) -> None:
        super().__init__(409, "token_used", "This credential was used by another request at the same moment, so the step was stopped.")
