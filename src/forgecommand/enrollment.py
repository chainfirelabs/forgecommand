"""Enrolling a machine: one-time codes, certificates, quarantine, approval and revocation (Stage 18a, D-037, D-043, D-044).

The flow, in order:

1. An administrator creates a one-time **enrollment code** for an intended machine id (``machine code create``).  The code holds a token id, a secret and the fingerprint of the
   controller's machine authority.  Only the hash of the secret is stored; the code is valid for one hour by default and can be used once.
2. The worker fetches the authority certificate, checks its fingerprint against the code, makes its own key (the key never leaves it), and sends a certificate request with the
   code, its self-test results and its facts.  The controller checks the code, refuses a machine that cannot provide the sandbox, signs only the public key, and records the
   machine as **QUARANTINED**: visible, given no work.
3. An administrator or an operator **approves** it (choosing its trust zone, the repositories it may work on and its concurrency) or **refuses** it.  Approval completes only
   after one controller-checked test job has run through the machine (see ``machine_test``).
4. An administrator may **revoke** a machine at any time: new work stops at once and its certificate is refused on its next request.

Nothing here contacts a machine and nothing here trusts what a machine says: a machine's report is stored as bounded, redacted evidence.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping, Sequence

from . import __version__, time_words
from .access_fence import AccessAuthority, AccessCause
from .database import Database
from .errors import ConductorError
from .evidence import bounded_redacted
from .machine_ca import MachineAuthority, SignedCertificate, check_machine_id
from .project_cache import ACCESS_RELEASE_PREFIX
from .worker_protocol import validate

CODE_PREFIX = "fcw1"
DEFAULT_CODE_SECONDS = 3600
MIN_CODE_SECONDS = 60
MAX_CODE_SECONDS = 7 * 86_400
TRUST_ZONES = ("managed", "restricted")
CLUSTER_LOWER_TRUST_ZONE = "untrusted"   # a Kubernetes cluster that cannot give a pod its own user namespace (D-045): approved by an administrator only, and given no documents
JOB_CERT_FINISH_GRACE_SECONDS = 120
JOB_CERT_GRACE_SECONDS = 60           # a pod's job certificate stops working this long after its job's lease ends
MAX_CONCURRENCY = 64
MAX_CURRENT_CERTIFICATES = 3
MAX_QUARANTINE_DAYS = 30            # a quarantined machine that no administrator has ever given a telemetry grant is refused after this long (it cannot keep renewing for ever); one that has held a grant is never refused for waiting (P5-01)
MIN_TELEMETRY_GRANT_DAYS, DEFAULT_TELEMETRY_GRANT_DAYS, MAX_TELEMETRY_GRANT_DAYS = 1, 30, 365   # how long a telemetry grant lasts (FC-46c)
TELEMETRY_CHALLENGES_KEPT = 16   # the newest challenges kept per machine (FC-46a2a); about sixteen minutes of reports, older ones are deleted when a new one is issued
NOT_BEFORE_TOLERANCE_SECONDS = 300   # a clock that was set back a little must not lock a machine out
POLICY_VERSION = "machine-enrollment"
_CODE = re.compile(r"^fcw1\.([a-z0-9]{6})\.([a-z0-9]{16})\.([0-9a-f]{64})$")
_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
INVALID_CODE = "That enrollment code is not valid. It may be mistyped, already used, revoked or past its time. Ask an administrator for a new one (forgecommand machine code create)."
SANDBOX_CHECKS = (
    ("sandbox", "the sandbox that keeps an agent inside its own working copy cannot start"),
    ("network", "the network restriction that lets an agent reach only its declared model endpoints does not hold"),
    ("read_only_root", "the sandbox cannot keep the system folders read-only"),
)


_AGENT_TOOL_SHA = re.compile(r"[0-9a-f]{64}")


def reported_agent_tool(facts_json: str | None) -> dict[str, str] | None:
    """The agent tool identity a worker reported in its stored facts, or None.  The stored text is untrusted: only exactly the three keys, each of the right type and shape, are returned."""
    if not isinstance(facts_json, str):
        return None
    try:
        facts = json.loads(facts_json)
    except ValueError:
        return None
    tool = facts.get("agent_tool") if isinstance(facts, dict) else None
    if not isinstance(tool, dict) or set(tool) != {"adapter_id", "version", "sha256"}:
        return None
    adapter, version, digest = tool["adapter_id"], tool["version"], tool["sha256"]
    if not (isinstance(adapter, str) and 1 <= len(adapter) <= 64 and isinstance(version, str) and 1 <= len(version) <= 256
            and isinstance(digest, str) and _AGENT_TOOL_SHA.fullmatch(digest)):
        return None
    return {"adapter_id": adapter, "version": version, "sha256": digest}


class EnrollmentError(ConductorError):
    """A plain refusal about a code, a machine or its certificate.  Nothing was changed."""


class MachineRefused(EnrollmentError):
    """A request from a certificate the controller does not accept; ``reason`` is a short stable code (unknown, expired, revoked, refused)."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def parse_code(text: object) -> tuple[str, str, str]:
    """(token id, secret, authority fingerprint) of a well-formed code; an `EnrollmentError` otherwise (never says which part was wrong)."""
    match = _CODE.fullmatch(text.strip()) if isinstance(text, str) else None
    if match is None:
        raise EnrollmentError(INVALID_CODE)
    return match.group(1), match.group(2), match.group(3)


def code_text(token_id: str, secret: str, fingerprint: str) -> str:
    return f"{CODE_PREFIX}.{token_id}.{secret}.{fingerprint}"


ROLES = ("model-host", "work-machine")
ROLE_MODEL_HOST, ROLE_WORK_MACHINE = ROLES
NOT_NEEDED_ON_MODEL_HOST = {"ok": False, "detail": "not needed on a model host"}   # (the exact shape worker/selftest.py sends for a check a model host does not run; never a pass)


def _is_not_needed(check: Any) -> bool:
    """Exactly ``{"ok": false, "detail": "not needed on a model host"}`` (``ok`` the boolean false, not 0; no other keys)."""
    return (isinstance(check, Mapping) and set(check) == {"ok", "detail"} and check["ok"] is False and isinstance(check["detail"], str)
            and check["detail"] == NOT_NEEDED_ON_MODEL_HOST["detail"])


_ENROLLED_ROLE_SQL = "SELECT details_json FROM machine_identity_events WHERE machine_id=? AND event_type='ENROLLED' ORDER BY event_id LIMIT 1"


def enrolled_role(events: Sequence[Mapping[str, Any]]) -> str:
    """The role a machine said it had when it enrolled (FC-44g3), from its first ENROLLED event: absent means a work machine (enrolled before roles existed, or never said).

    An unreadable record or an unknown role counts as a model host, which is the side that proves less: a model host is never approved without a passing sandbox."""
    if not events:
        return ROLE_WORK_MACHINE
    try:
        role = json.loads(events[0]["details_json"] or "{}").get("role")
    except (ValueError, AttributeError):
        return ROLE_MODEL_HOST
    if role is None:
        return ROLE_WORK_MACHINE
    return role if role in ROLES else ROLE_MODEL_HOST


def self_test_refusal(self_test: Mapping[str, Any], *, role: str = ROLE_WORK_MACHINE) -> str | None:
    """The plain reason a machine cannot be enrolled, from its own self-test (the controller's sandbox and network probes run on the worker), or ``None``.

    A machine that enrolled as a model host (it runs no agent) may send a sandbox check as exactly the not-needed shape; that is allowed to *enroll* only, it is never a pass (see ``Enrollment.approve``)."""
    if role not in ROLES:
        return f"This machine cannot be enrolled: its role {str(role)[:40]!r} is not known (a model host or a work machine). Nothing was changed."
    for name, words in SANDBOX_CHECKS:
        check = self_test.get(name)
        if role == ROLE_MODEL_HOST and _is_not_needed(check):
            continue
        if not isinstance(check, Mapping) or check.get("ok") is not True:
            detail = " ".join(str(check.get("detail") or "").split())[:160] if isinstance(check, Mapping) else ""
            return (f"This machine cannot be enrolled: {words}" + (f" ({detail})" if detail else "")
                    + ". An agent never runs without its sandbox. Fix that on the machine (run `forgecommand-worker self-test` there to see what is missing), then enroll again with the same code.")
    return None


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _without_controls(value: Any) -> Any:
    """A machine's words are shown on screens and terminals, so control characters (escape sequences and the like) are replaced by spaces when its report is stored."""
    if isinstance(value, str):
        return _CONTROL.sub(" ", value)
    if isinstance(value, Mapping):
        return {_CONTROL.sub(" ", str(key)): _without_controls(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_without_controls(item) for item in value]
    return value


def _bounded(value: Any, limit: int = 16000) -> str:
    text = json.dumps(bounded_redacted(_without_controls(value), maximum_items=64, maximum_string=400), sort_keys=True, separators=(",", ":"))
    if len(text.encode("utf-8")) > limit:
        raise EnrollmentError("The machine's report is larger than the controller keeps. Nothing was changed.")
    return text


def contact_words(seconds: float | None) -> str:
    if seconds is None:
        return "never"
    seconds = max(0, int(seconds))
    if seconds == 1:
        return "1 second ago"
    if seconds < 90:
        return f"{seconds} seconds ago"
    if seconds < 5400:
        return f"{seconds // 60} minutes ago"
    if seconds < 172800:
        return f"{seconds // 3600} hours ago"
    return f"{seconds // 86400} days ago"


class Enrollment:
    """Codes, identities and certificates in the controller's database."""

    def __init__(self, database: Database, authority: MachineAuthority, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self.authority = authority
        self._clock = clock or (lambda: datetime.now(UTC))
        self.access = AccessAuthority(self)      # (FC-PX-11: the one fenced path that removes access, and the one that creates an access pair)

    # ---- helpers
    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def stamp(self) -> str:
        return _iso(self.now())

    def audit(self, connection: sqlite3.Connection, *, actor: str, event_type: str, reason: str, machine_id: str, details: Mapping[str, Any] | None = None, outcome: str = "SUCCEEDED") -> None:
        self.db.audit(connection, actor=actor, event_type=event_type, reason=reason, controller_version=__version__, policy_version=POLICY_VERSION,
                      details=dict(details or {}), correlation={"machine_id": machine_id, "outcome_class": outcome})

    @staticmethod
    def _event(connection: sqlite3.Connection, machine_id: str, event_type: str, actor: str, reason: str, details: Mapping[str, Any], when: str) -> None:
        connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES(?,?,?,?,?,?)",
                           (machine_id, event_type, actor[:128], reason[:1000], json.dumps(dict(details), sort_keys=True), when))

    # ---- the controller's client certificate for a model host (SOL-MAX H-05 R2c)
    # The immutable ``machine_identity_events`` table limits ``event_type`` to the nine kinds of schema 56, and this slice adds no migration, so the activation is recorded as a
    # CERTIFICATE_RENEWED event whose details say ``"event": "INFERENCE_CLIENT_ACTIVATED"``.  Moving it to a type of its own is a schema change (a later, separate decision).
    ACTIVATION_EVENT = "INFERENCE_CLIENT_ACTIVATED"

    def record_inference_client_activation(self, machine_id: str, *, old_serial: str | None, old_sha256: str | None, new_serial: str, new_sha256: str, reason: str) -> bool:
        """Record that the controller's client certificate for this model host changed to ``new_serial``: one event, actor ``controller``, in its own transaction, and only when no such event
        exists for this machine and new serial (so a repeat after a crash adds nothing).  Returns whether an event was inserted."""
        machine_id = check_machine_id(machine_id)
        with self.db.transaction() as connection:
            seen = connection.execute(
                "SELECT 1 FROM machine_identity_events WHERE machine_id=? AND event_type='CERTIFICATE_RENEWED' AND json_extract(details_json,'$.event')=? AND json_extract(details_json,'$.new_serial')=?",
                (machine_id, self.ACTIVATION_EVENT, new_serial)).fetchone()
            if seen is not None:
                return False
            self._event(connection, machine_id, "CERTIFICATE_RENEWED", "controller", reason,
                        {"event": self.ACTIVATION_EVENT, "old_serial": old_serial, "old_sha256": old_sha256, "new_serial": new_serial, "new_sha256": new_sha256}, _iso(self.now()))
            return True

    # ---- codes
    def create_code(self, machine_id: str, *, actor: str, ttl_seconds: int = DEFAULT_CODE_SECONDS) -> dict[str, Any]:
        """Create a one-time code for ``machine_id`` (admin-only; the caller checks).  The code is returned once and never stored."""
        machine_id = check_machine_id(machine_id)
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not MIN_CODE_SECONDS <= ttl_seconds <= MAX_CODE_SECONDS:
            raise EnrollmentError(f"A code stays valid for between {MIN_CODE_SECONDS // 60} minute and {MAX_CODE_SECONDS // 86400} days (for example 1h). Nothing was created.")
        fingerprint = self.authority.ensure()
        now = self.now()
        with self.db.transaction() as connection:
            if connection.execute("SELECT 1 FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone() is not None:
                raise EnrollmentError(f"A machine called {machine_id} is already enrolled. Choose another ID for a new machine (for example {machine_id}-2); to take the existing one away, revoke it "
                                      f"(forgecommand machine revoke --machine-id {machine_id} --actor operator --reason 'retired'). Nothing was created.")
            waiting = connection.execute("SELECT token_id FROM enrollment_codes WHERE machine_id=? AND state='ACTIVE' AND expires_at>?", (machine_id, _iso(now))).fetchone()
            if waiting is not None:
                raise EnrollmentError(f"There is already an unused code for {machine_id} (token {waiting['token_id']}). Use it, or revoke it first "
                                      f"(forgecommand machine code revoke --token {waiting['token_id']}). Nothing was created.")
            for _ in range(20):
                token_id = "".join(secrets.choice(_ALPHABET) for _ in range(6))
                if connection.execute("SELECT 1 FROM enrollment_codes WHERE token_id=?", (token_id,)).fetchone() is None:
                    break
            else:  # pragma: no cover - 36^6 ids
                raise EnrollmentError("A code could not be made. Try again.")
            secret = "".join(secrets.choice(_ALPHABET) for _ in range(16))
            expires = now + timedelta(seconds=ttl_seconds)
            connection.execute(
                "INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                (token_id, machine_id, hashlib.sha256(secret.encode()).hexdigest(), fingerprint, "ACTIVE", _iso(now), actor[:128], _iso(expires)))
            self.audit(connection, actor=actor, event_type="MACHINE_CODE_CREATED", reason="an enrollment code was created", machine_id=machine_id,
                        details={"token_id": token_id, "expires_at": _iso(expires)})
        return {"code": code_text(token_id, secret, fingerprint), "token_id": token_id, "machine_id": machine_id, "expires_at": _iso(expires), "valid_for_seconds": ttl_seconds,
                "authority_fingerprint": fingerprint}

    def list_codes(self) -> list[dict[str, Any]]:
        now = _iso(self.now())
        rows = self.db.query("SELECT * FROM enrollment_codes ORDER BY created_at DESC, token_id LIMIT 200")
        return [{"token_id": row["token_id"], "machine_id": row["machine_id"], "created_at": row["created_at"], "created_by": row["created_by"], "expires_at": row["expires_at"],
                 "state": "EXPIRED" if row["state"] == "ACTIVE" and row["expires_at"] <= now else row["state"], "used_at": row["used_at"], "revoked_at": row["revoked_at"]}
                for row in rows]

    def revoke_code(self, token_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        if not isinstance(token_id, str) or re.fullmatch(r"[a-z0-9]{6}", token_id) is None:
            raise EnrollmentError("A token is six lower-case letters or digits (see forgecommand machine code list). Nothing was changed.")
        now = _iso(self.now())
        with self.db.transaction() as connection:
            row = connection.execute("SELECT machine_id,state FROM enrollment_codes WHERE token_id=?", (token_id,)).fetchone()
            if row is None:
                raise EnrollmentError(f"No enrollment code has the token {token_id}. Nothing was changed.")
            if row["state"] != "ACTIVE":
                raise EnrollmentError(f"The code {token_id} is already {row['state'].lower()}, so there is nothing to revoke.")
            connection.execute("UPDATE enrollment_codes SET state='REVOKED',revoked_at=?,revoked_by=? WHERE token_id=? AND state='ACTIVE'", (now, actor[:128], token_id))
            self.audit(connection, actor=actor, event_type="MACHINE_CODE_REVOKED", reason=reason[:500] or "an enrollment code was revoked", machine_id=row["machine_id"], details={"token_id": token_id})
        return {"token_id": token_id, "machine_id": row["machine_id"], "state": "REVOKED"}

    # ---- enrolling
    def enroll(self, code: str, request_pem: str, report: Mapping[str, Any], *, source: str = "", role: str | None = None) -> dict[str, Any]:
        """Check a code and a machine's report, sign the machine's public key, and record it QUARANTINED.  ``role`` is what the machine says it is (absent: a work machine)."""
        role = ROLE_WORK_MACHINE if role is None else role
        if role not in ROLES:
            raise EnrollmentError("That enrollment request names a role this controller does not know (a model host or a work machine). Nothing was changed.")
        token_id, secret, fingerprint = parse_code(code)
        now = self.now()
        rows = self.db.query("SELECT * FROM enrollment_codes WHERE token_id=?", (token_id,))
        row = rows[0] if rows else None
        # The same plain answer for an unknown token and a wrong secret, and the comparison does not stop at the first different byte.
        expected = row["secret_sha256"] if row is not None else "0" * 64
        if not hmac.compare_digest(hashlib.sha256(secret.encode()).hexdigest(), expected) or row is None:
            raise EnrollmentError(INVALID_CODE)
        machine_id = str(row["machine_id"])
        if row["state"] == "USED":
            raise EnrollmentError("That enrollment code has already been used. A code works once; ask an administrator for a new one (forgecommand machine code create).")
        if row["state"] == "REVOKED":
            raise EnrollmentError("That enrollment code was revoked. Ask an administrator for a new one (forgecommand machine code create).")
        if row["expires_at"] <= _iso(now):
            raise EnrollmentError("That enrollment code has expired. Ask an administrator for a new one (forgecommand machine code create).")
        if not hmac.compare_digest(fingerprint, self.authority.fingerprint() if self.authority.exists() else ""):
            raise EnrollmentError("That enrollment code was made for a different machine authority than this controller now has. Ask an administrator for a new code (forgecommand machine code create).")
        validate("report", report)
        refusal = self_test_refusal(report["self_test"], role=role)
        if refusal is not None:
            with self.db.transaction() as connection:
                self.audit(connection, actor=f"machine:{machine_id}", event_type="MACHINE_ENROLLMENT_REFUSED", reason="the machine cannot provide the sandbox", machine_id=machine_id,
                            details={"token_id": token_id, "source": source[:80]}, outcome="DENIED")
            raise EnrollmentError(refusal)
        signed = self.authority.sign_client(request_pem, machine_id)
        facts, self_test, endpoints = _bounded(report["facts"]), _bounded(report["self_test"]), _bounded(report["endpoints"])
        stamp = _iso(now)
        with self.db.transaction() as connection:
            used = connection.execute("UPDATE enrollment_codes SET state='USED',used_at=? WHERE token_id=? AND state='ACTIVE' AND expires_at>?", (stamp, token_id, stamp))
            if used.rowcount != 1:
                raise EnrollmentError("That enrollment code was used by someone else a moment ago. Ask an administrator for a new one (forgecommand machine code create).")
            if connection.execute("SELECT 1 FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone() is not None:
                raise EnrollmentError(f"A machine called {machine_id} is already enrolled. Ask an administrator for a code with another ID.")
            connection.execute(
                "INSERT INTO machine_identities(machine_id,state,qualification,token_id,enrolled_at,state_changed_at,facts_json,self_test_json,endpoints_json,worker_version,last_contact_at,last_report_at,"
                "enrollment_uuid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (machine_id, "QUARANTINED", "NONE", token_id, stamp, stamp, facts, self_test, endpoints, str(report["facts"].get("worker_version", ""))[:64], stamp, stamp,
                 secrets.token_hex(16)))      # (FC-PX-11: a random 128-bit enrollment uuid, never reused: the project cache epoch derives from it)
            self._insert_certificate(connection, machine_id, signed, issued_by="enrollment", when=stamp)
            self._event(connection, machine_id, "ENROLLED", f"machine:{machine_id}", "the machine enrolled with a one-time code", {"token_id": token_id, "source": source[:80], "serial": signed.serial, "role": role}, stamp)
            self.audit(connection, actor=f"machine:{machine_id}", event_type="MACHINE_ENROLLED", reason="a machine enrolled and is quarantined until it is approved", machine_id=machine_id,
                        details={"token_id": token_id, "serial": signed.serial, "not_after": signed.not_after, "role": role})
        return {"machine_id": machine_id, "state": "QUARANTINED", "certificate_pem": signed.pem, "authority_pem": self.authority.certificate_pem(), "not_after": signed.not_after,
                "message": "This machine is enrolled and quarantined: it is visible but gets no work until an administrator or an operator approves it."}

    @staticmethod
    def _insert_certificate(connection: sqlite3.Connection, machine_id: str, signed: SignedCertificate, *, issued_by: str, when: str) -> None:
        connection.execute(
            "INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES(?,?,?,?,?,?,?,?,?)",
            (signed.serial, machine_id, signed.sha256, signed.public_key_sha256, signed.not_before, signed.not_after, "CURRENT", when, issued_by))

    # ---- the certificate a machine presents
    def _judge(self, certificate_sha256: str | None, *, revoke: bool) -> tuple[sqlite3.Row, str | None, str]:
        """The one judgement of a presented certificate, shared by ``authenticate`` and ``standing`` so their refusal reasons cannot drift.  It reads only; ``revoke`` says whether a job
        certificate whose lease ended is also recorded as revoked (``authenticate`` does, ``standing`` never writes).  Returns the row, the job's state (if a job certificate) and the stamp."""
        if not certificate_sha256:
            raise MachineRefused("no_certificate", "A client certificate is needed for this request.")
        rows = self.db.query(
            "SELECT c.serial,c.state cert_state,c.not_before,c.not_after,c.issued_at,c.job_id,i.machine_id,i.kind,i.state,i.qualification,i.approval_json,i.last_contact_at "
            "FROM machine_certificates c JOIN machine_identities i ON i.machine_id=c.machine_id WHERE c.cert_sha256=?", (certificate_sha256,))
        if not rows:
            raise MachineRefused("unknown_certificate", "This certificate is not one the controller issued.")
        row = rows[0]
        stamp = _iso(self.now())
        if row["state"] == "REFUSED":
            raise MachineRefused("machine_refused", "This machine was refused by the controller.")
        if row["state"] == "REVOKED" or row["cert_state"] == "REVOKED":
            raise MachineRefused("revoked", "This machine's access was revoked.")
        if row["cert_state"] != "CURRENT":
            raise MachineRefused("superseded", "This certificate was replaced by a newer one.")
        if row["not_after"] <= stamp:
            raise MachineRefused("expired", "This machine's certificate has expired. An administrator revokes the machine (forgecommand machine revoke) and makes a code for it under a new machine name (forgecommand machine code create); then it enrolls again.")
        if row["not_before"] > _iso(self.now() + timedelta(seconds=NOT_BEFORE_TOLERANCE_SECONDS)):
            raise MachineRefused("not_yet_valid", "This machine's certificate is not valid yet.")
        job_state = None
        if row["job_id"] is None and row["kind"] == "KUBERNETES":
            raise MachineRefused("job_credential_only", "A cluster has no credential of its own: only the one-use credential of a pod's step, which is good for that step only.")
        if row["job_id"] is not None:
            job_state = self._check_job_certificate(row, revoke=revoke)       # a pod's job certificate is good for its one job, and only while that job's lease lasts
        return row, job_state, stamp

    def standing(self, certificate_sha256: str | None) -> dict[str, Any]:
        """Whether a presented certificate would be accepted, judged exactly as ``authenticate`` judges it but with **no write** (no contact stamp, no superseding, no revocation): the
        vetting of a listener candidate (FC-37.7c).  ``MachineRefused`` otherwise.  Passing authenticates nothing."""
        row, _, _ = self._judge(certificate_sha256, revoke=False)
        return {"machine_id": row["machine_id"], "kind": row["kind"], "job_id": row["job_id"]}

    def authenticate(self, certificate_sha256: str | None) -> dict[str, Any]:
        """The machine behind a presented certificate, judged on the controller's clock and its database on every request; ``MachineRefused`` otherwise."""
        row, job_state, stamp = self._judge(certificate_sha256, revoke=True)
        if row["job_id"] is None and (row["last_contact_at"] is None or row["last_contact_at"] < _iso(self.now() - timedelta(seconds=5))):
            try:
                with self.db.transaction() as connection:
                    connection.execute("UPDATE machine_identities SET last_contact_at=? WHERE machine_id=?", (stamp, row["machine_id"]))
                    # Using a renewed certificate retires the older ones of the same machine (a pod's job certificates are never touched by this).
                    connection.execute("UPDATE machine_certificates SET state='SUPERSEDED' WHERE machine_id=? AND state='CURRENT' AND serial<>? AND issued_at<=? AND job_id IS NULL",
                                       (row["machine_id"], row["serial"], row["issued_at"]))
            except sqlite3.Error:
                pass   # evidence of contact is best effort; the request itself was judged above
        try:
            concurrency = int(json.loads(row["approval_json"] or "{}").get("concurrency") or 1)
        except (TypeError, ValueError, AttributeError):
            concurrency = 1
        return {"machine_id": row["machine_id"], "kind": row["kind"], "job_id": row["job_id"], "job_state": job_state, "state": row["state"], "qualification": row["qualification"],
                "approval_pending": row["state"] == "QUARANTINED" and bool(row["approval_json"]),
                "serial": row["serial"], "not_after": row["not_after"], "concurrency": max(1, min(concurrency, MAX_CONCURRENCY)),
                "transport": "tls"}      # (FC-PX-11 H1: the controller's own judgement of the session; a mutual-TLS listener authenticated this machine from its certificate)

    def session_machine(self, machine_id: str) -> dict[str, Any]:
        """The SSH machine behind a session, judged on the controller's clock and its database on every request (Stage 18c, D-046).

        An SSH machine has no certificate: the session the controller itself opened to the machine's pinned host with the machine's own stored key is its identity, and the controller's session
        thread states which machine it is (a worker can say nothing about that).  The same state refusals as ``authenticate``: a refused or revoked machine is refused on its next request,
        and a machine that is not of kind SSH is never one a session can speak for."""
        rows = self.db.query("SELECT machine_id,kind,state,qualification,approval_json,last_contact_at FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows or rows[0]["kind"] != "SSH":
            raise MachineRefused("unknown_certificate", "This session does not belong to an SSH machine this controller knows.")
        row = rows[0]
        if row["state"] == "REFUSED":
            raise MachineRefused("machine_refused", "This machine was refused by the controller.")
        if row["state"] == "REVOKED":
            raise MachineRefused("revoked", "This machine's access was revoked.")
        stamp = _iso(self.now())
        if row["last_contact_at"] is None or row["last_contact_at"] < _iso(self.now() - timedelta(seconds=5)):
            try:
                with self.db.transaction() as connection:
                    connection.execute("UPDATE machine_identities SET last_contact_at=? WHERE machine_id=?", (stamp, machine_id))
            except sqlite3.Error:
                pass     # (evidence of contact is best effort; the request itself was judged above)
        try:
            concurrency = int(json.loads(row["approval_json"] or "{}").get("concurrency") or 1)
        except (TypeError, ValueError, AttributeError):
            concurrency = 1
        return {"machine_id": machine_id, "kind": "SSH", "job_id": None, "job_state": None, "state": row["state"], "qualification": row["qualification"],
                "approval_pending": row["state"] == "QUARANTINED" and bool(row["approval_json"]), "serial": None, "not_after": None, "concurrency": max(1, min(concurrency, MAX_CONCURRENCY)),
                "transport": "ssh"}      # (FC-PX-11 H1: an SSH or stdio session is never offered the project cache)

    def _check_job_certificate(self, row: sqlite3.Row, *, revoke: bool = True) -> str:
        """A job certificate dies with its job's lease: it is refused unless the job is still granted or accepted and its lease has not run out by more than a minute.  For two minutes after
        the result is delivered it is still good for one thing, sending that same result again (the answer to the first send may have been lost); the listener allows nothing else then.
        Returns the job's state."""
        job = self.db.query("SELECT state,lease_expires_at,finished_at FROM worker_jobs WHERE job_id=? AND machine_id=?", (row["job_id"], row["machine_id"]))
        if job and job[0]["state"] == "FINISHED" and job[0]["finished_at"] and job[0]["finished_at"] > _iso(self.now() - timedelta(seconds=JOB_CERT_FINISH_GRACE_SECONDS)):
            return "FINISHED"
        gone = not job or job[0]["state"] not in ("GRANTED", "ACCEPTED")
        lapsed = not gone and (job[0]["lease_expires_at"] is None or job[0]["lease_expires_at"] <= _iso(self.now() - timedelta(seconds=JOB_CERT_GRACE_SECONDS)))
        if gone or lapsed:
            if revoke:
                try:    # (tidy: the certificate is recorded as revoked; refusing it does not depend on this write)
                    with self.db.transaction() as connection:
                        connection.execute("UPDATE machine_certificates SET state='REVOKED' WHERE serial=? AND state IN ('CURRENT','SUPERSEDED')", (row["serial"],))
                except sqlite3.Error:
                    pass
            raise MachineRefused("revoked" if gone else "expired", "This step's credential ended with the step's lease. A pod whose lease has run out stops by itself.")
        return str(job[0]["state"])

    def _supersede_unused_newer(self, connection: sqlite3.Connection, machine_id: str, presented_serial: str | None, when: str) -> list[str]:
        """P5-05: a renewal arriving on certificate S proves the machine still holds S.  If S is still CURRENT, the newer CURRENT non-job certificates were never used (using one supersedes
        the older ones in ``authenticate``), so their answers were lost; they are superseded before counting, so lost answers cannot lock a machine out.  A presented certificate that is
        itself superseded (or unknown) supersedes nothing.  Not subject to ``authenticate``'s 5 s contact-stamp throttle: this read-and-write is part of the renewal transaction."""
        if not presented_serial:
            return []
        own = connection.execute("SELECT state,issued_at FROM machine_certificates WHERE serial=? AND machine_id=? AND job_id IS NULL", (presented_serial, machine_id)).fetchone()
        if own is None or own["state"] != "CURRENT":
            return []
        newer = [row["serial"] for row in connection.execute(
            "SELECT serial FROM machine_certificates WHERE machine_id=? AND state='CURRENT' AND job_id IS NULL AND serial<>? AND issued_at>=?", (machine_id, presented_serial, own["issued_at"]))]
        for serial in newer:
            connection.execute("UPDATE machine_certificates SET state='SUPERSEDED' WHERE serial=? AND state='CURRENT'", (serial,))
        if newer:
            # (audited only: the immutable identity-event table limits its event types and this slice adds no migration)
            self.audit(connection, actor=f"machine:{machine_id}", event_type="MACHINE_CERTIFICATES_SUPERSEDED_UNUSED", reason="unused newer certificates retired at renewal", machine_id=machine_id,
                        details={"presented": presented_serial, "superseded": newer})
        return newer

    def renew(self, machine_id: str, request_pem: str, presented_serial: str | None = None) -> dict[str, Any]:
        """A new certificate for a machine that still holds a valid one (called over mutual TLS).  The older certificate keeps working until the new one is first used."""
        now = _iso(self.now())
        stale = False
        with self.db.transaction() as connection:
            identity = self._identity(connection, machine_id)
            if identity["state"] not in ("QUARANTINED", "APPROVED"):
                raise EnrollmentError(f"{machine_id} is {identity['state'].lower()}, so its certificate is not renewed.")
            stale = self._waited_too_long(connection, identity)
            self._supersede_unused_newer(connection, machine_id, presented_serial, now)
            count = connection.execute("SELECT COUNT(*) FROM machine_certificates WHERE machine_id=? AND state='CURRENT'", (machine_id,)).fetchone()[0]
        if stale:
            self._refuse_stale(machine_id)
        if count >= MAX_CURRENT_CERTIFICATES:
            raise EnrollmentError("This machine already has newer certificates waiting to be used. Use the latest one, then renew again.")
        signed = self.authority.sign_client(request_pem, machine_id)
        with self.db.transaction() as connection:
            identity = self._identity(connection, machine_id)
            if identity["state"] not in ("QUARANTINED", "APPROVED") or connection.execute(
                    "SELECT COUNT(*) FROM machine_certificates WHERE machine_id=? AND state='CURRENT'", (machine_id,)).fetchone()[0] >= MAX_CURRENT_CERTIFICATES:
                raise EnrollmentError(f"{machine_id} changed while its certificate was being renewed, so nothing was issued. Ask again.")
            # FC-46c S5: the waiting limit and the telemetry grant are judged again here, where the certificate is issued: a grant that was revoked or ran out while the
            # certificate was being signed must not keep a machine past the limit.
            stale = self._waited_too_long(connection, identity)
            if not stale:
                self._insert_certificate(connection, machine_id, signed, issued_by="renewal", when=now)
                self._event(connection, machine_id, "CERTIFICATE_RENEWED", f"machine:{machine_id}", "the machine renewed its certificate over mutual TLS", {"serial": signed.serial}, now)
                self.audit(connection, actor=f"machine:{machine_id}", event_type="MACHINE_CERTIFICATE_RENEWED", reason="a machine renewed its certificate", machine_id=machine_id,
                            details={"serial": signed.serial, "not_after": signed.not_after})
        if stale:      # (nothing was written above; the machine is refused in its own transaction)
            self._refuse_stale(machine_id)
        return {"machine_id": machine_id, "certificate_pem": signed.pem, "not_after": signed.not_after}

    def _waited_too_long(self, connection: sqlite3.Connection, identity: sqlite3.Row) -> bool:
        """A quarantined machine nobody approved within ``MAX_QUARANTINE_DAYS`` is past its limit, unless an administrator has ever given it a telemetry grant (P5-01): a grant, ended or not,
        means a person checked its key and granted it, so it stays QUARANTINED (no work, and no telemetry without an active grant), keeps renewing, and is never refused automatically.
        An administrator can still refuse or revoke it by hand."""
        if identity["state"] != "QUARANTINED" or identity["enrolled_at"] > _iso(self.now() - timedelta(days=MAX_QUARANTINE_DAYS)):
            return False
        return connection.execute("SELECT 1 FROM machine_telemetry_grants WHERE machine_id=? LIMIT 1", (str(identity["machine_id"]),)).fetchone() is None

    def _refuse_stale(self, machine_id: str) -> None:
        self.refuse(machine_id, actor="controller", reason=f"nobody approved this machine within {MAX_QUARANTINE_DAYS} days of its enrolling")
        raise EnrollmentError(f"{machine_id} waited {MAX_QUARANTINE_DAYS} days for approval without getting it, so it was refused and its certificate is no longer renewed. "
                              "If you still want that machine, make a new enrollment code for it under a new machine name.")

    def record_report(self, machine_id: str, report: Mapping[str, Any]) -> None:
        """Store a machine's latest report as untrusted evidence (the maintenance pass turns it into readiness)."""
        validate("report", report)
        stamp = _iso(self.now())
        services = _bounded(report["services"], 8000) if report.get("services") else "[]"       # (the unit state of the model services this machine's own list allows to be restarted)
        facts = dict(report["facts"])
        # RC-F2h and RC-F2i: facts is rebuilt from each report, so a value the latest report leaves out is not kept.  A missing swap_encrypted reads as unknown, and a missing
        # snapshot_storage (the schema allows memory or disk) means no memory-only folder step goes to the machine.
        for key in ("swap_encrypted", "snapshot_storage"):
            if key in report:
                facts[key] = report[key]
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE machine_identities SET facts_json=?,self_test_json=?,endpoints_json=?,worker_version=?,last_report_at=?,services_json=? WHERE machine_id=?",
                (_bounded(facts), _bounded(report["self_test"]), _bounded(report["endpoints"]), str(report["facts"].get("worker_version", ""))[:64], stamp, services, machine_id))

    # ---- deciding
    def _identity(self, connection: sqlite3.Connection, machine_id: str) -> sqlite3.Row:
        row = connection.execute("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone()
        if row is None:
            raise EnrollmentError(f"No machine called {machine_id!r} has enrolled. See the machines that have: forgecommand machine list")
        return row

    def approve(self, machine_id: str, *, actor: str, admin: bool, trust_zone: str, repositories: list[str], concurrency: int, network_zone: str = "private-lan",
                known_repositories: Callable[[str], bool] | None = None, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Record an approval (admin or operator).  The machine becomes APPROVED only after its test job passes; until then it gets nothing but that one job."""
        machine_id = check_machine_id(machine_id)
        if trust_zone not in TRUST_ZONES + (CLUSTER_LOWER_TRUST_ZONE,):
            raise EnrollmentError("The trust zone is managed (the machine is yours and may be given a request's documents) or restricted (it works without them). Nothing was changed.")
        if trust_zone == CLUSTER_LOWER_TRUST_ZONE and not admin:
            raise EnrollmentError("Only an administrator can approve a cluster whose pods cannot have their own user namespace: its agents run without the worker's sandbox (a lower trust level), "
                                  "so an administrator chooses which repositories may use it. Ask an administrator. Nothing was changed.")
        if trust_zone == "managed" and not admin:
            raise EnrollmentError("Only an administrator can mark a machine as managed, because a managed machine is given a request's documents. Approve it as restricted, or ask an administrator. Nothing was changed.")
        if network_zone not in ("loopback", "private-lan", "vpn-overlay", "public-internet"):
            raise EnrollmentError("The network zone is loopback, private-lan, vpn-overlay or public-internet. Nothing was changed.")
        if not isinstance(repositories, list) or not repositories or len(set(repositories)) != len(repositories) or len(repositories) > 64:
            raise EnrollmentError("Name at least one repository this machine may work on (each once). Nothing was changed.")
        if known_repositories is not None:
            unknown = [item for item in repositories if not known_repositories(item)]
            if unknown:
                raise EnrollmentError(f"This controller does not know the repository {unknown[0]!r}. See the registered repositories with: forgecommand repo list. Nothing was changed.")
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or not 1 <= concurrency <= MAX_CONCURRENCY:
            raise EnrollmentError(f"A machine runs between 1 and {MAX_CONCURRENCY} steps at once. Nothing was changed.")
        stamp = _iso(self.now())
        with self.db.transaction() as connection:
            row = self._identity(connection, machine_id)
            if row["state"] != "QUARANTINED":
                raise EnrollmentError(f"{machine_id} is {row['state'].lower()}, so it cannot be approved now. Nothing was changed.")
            if row["approval_json"] is not None and row["qualification"] != "FAILED":
                raise EnrollmentError(f"{machine_id} is already approved and its test job has not finished. Wait for it (forgecommand machine show --machine-id {machine_id}). Nothing was changed.")
            self._require_sandbox_for_model_host(connection, row)
            isolation = (extra or {}).get("isolation")
            if row["kind"] == "KUBERNETES":
                if isolation == "pod-only" and trust_zone != CLUSTER_LOWER_TRUST_ZONE:
                    raise EnrollmentError(f"{machine_id} cannot give a pod its own user namespace, so its agents run without the worker's sandbox: that is a lower trust level and it is approved as untrusted "
                                          "(administrator only; no documents reach it). Nothing was changed.")
                if isolation != "pod-only" and trust_zone == CLUSTER_LOWER_TRUST_ZONE:
                    raise EnrollmentError(f"{machine_id} gives each pod its own user namespace, so it is approved as managed or restricted; untrusted is for a cluster that cannot. Nothing was changed.")
            elif trust_zone == CLUSTER_LOWER_TRUST_ZONE:
                raise EnrollmentError("Untrusted is for a Kubernetes cluster whose pods cannot have their own user namespace; a machine that enrolled with a code or was added over SSH is managed or restricted. Nothing was changed.")
            record = {"trust_zone": trust_zone, "repositories": sorted(repositories), "concurrency": concurrency, "network_zone": network_zone, "approved_by": actor[:128], "approved_at": stamp,
                      **{key: value for key, value in (extra or {}).items() if key not in {"trust_zone", "repositories", "concurrency", "network_zone", "approved_by", "approved_at"}}}
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING',qualification_json=NULL,state_changed_at=? WHERE machine_id=?", (json.dumps(record, sort_keys=True), stamp, machine_id))
            self._event(connection, machine_id, "APPROVAL_RECORDED", actor, "approved; the test job must pass before the machine gets work", record, stamp)
            self.audit(connection, actor=actor, event_type="MACHINE_APPROVAL_RECORDED", reason="a machine was approved pending its test job", machine_id=machine_id, details=record)
        return {"machine_id": machine_id, "state": "QUARANTINED", "approval": record, "qualification": "PENDING",
                "message": f"Approval is recorded. {machine_id} now runs one small test job that the controller checks; it gets real work only when that passes."}

    def _require_sandbox_for_model_host(self, connection: sqlite3.Connection, row: sqlite3.Row) -> None:
        """A machine that enrolled as a model host with no sandbox is approved only after a later report passes every sandbox check (``ok`` exactly true)."""
        role = enrolled_role(connection.execute(_ENROLLED_ROLE_SQL, (row["machine_id"],)).fetchall())
        try:
            tests = json.loads(row["self_test_json"] or "{}")
        except ValueError:
            role, tests = ROLE_MODEL_HOST, {}       # (unreadable record: fail closed, as if it were a model host with nothing proven)
        if role != ROLE_MODEL_HOST:
            return
        if not isinstance(tests, Mapping) or not all(isinstance(tests.get(name), Mapping) and tests[name].get("ok") is True for name, _ in SANDBOX_CHECKS):
            raise EnrollmentError(f"{row['machine_id']} enrolled as a model host without a working sandbox, so it cannot be approved yet: a model host runs no work without a passing sandbox. "
                                  "Run setup on that machine as a work machine (or `forgecommand-worker self-test` to see what is missing); once its report shows the sandbox, network and read-only checks passing, approve it. Nothing was changed.")

    def refuse(self, machine_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        machine_id = check_machine_id(machine_id)
        self.access.remove(AccessCause.REFUSAL, machine_id, actor=actor, reason=reason)      # (FC-PX-11 F5: access is removed only through the fenced authority, which calls ``removal_body``)
        return {"machine_id": machine_id, "state": "REFUSED"}

    def removal_body(self, cause: AccessCause, connection: sqlite3.Connection, machine_id: str, repositories: list[str] | None, actor: str, reason: str, stamp: str) -> dict[str, Any]:
        """The cause's own row changes, run by ``AccessAuthority.remove`` inside its fenced transaction (nothing else calls this)."""
        row = self._identity(connection, machine_id)
        if cause is AccessCause.REFUSAL:
            if row["state"] != "QUARANTINED":
                raise EnrollmentError(f"{machine_id} is {row['state'].lower()}, so it cannot be refused now. Nothing was changed.")
            connection.execute("UPDATE machine_identities SET state='REFUSED',state_changed_at=? WHERE machine_id=?", (stamp, machine_id))
            connection.execute("UPDATE machine_certificates SET state='REVOKED' WHERE machine_id=? AND state IN ('CURRENT','SUPERSEDED')", (machine_id,))
            self._withdraw_offers(connection, machine_id, stamp)
            self._end_machine_grant(connection, machine_id, actor=actor, how="refused", reason=reason, stamp=stamp)
            self._event(connection, machine_id, "REFUSED", actor, reason or "refused", {}, stamp)
            self.audit(connection, actor=actor, event_type="MACHINE_REFUSED", reason=reason[:500] or "a machine was refused", machine_id=machine_id, outcome="DENIED")
            return {}
        if cause is AccessCause.LEFT_APPROVED:
            if row["state"] in ("REFUSED", "REVOKED"):
                raise EnrollmentError(f"{machine_id} is already {row['state'].lower()}. Nothing was changed.")
            connection.execute("UPDATE machine_identities SET state='REVOKED',state_changed_at=? WHERE machine_id=?", (stamp, machine_id))
            connection.execute("UPDATE machine_certificates SET state='REVOKED' WHERE machine_id=? AND state IN ('CURRENT','SUPERSEDED')", (machine_id,))
            withdrawn = self._withdraw_offers(connection, machine_id, stamp)
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE machine_id=?", (machine_id,))
            self._end_machine_grant(connection, machine_id, actor=actor, how="revoked", reason=reason, stamp=stamp)
            running = [dict(item) for item in connection.execute(
                "SELECT job_id,kind,task_id,attempt_id FROM worker_jobs WHERE machine_id=? AND state IN ('GRANTED','ACCEPTED')", (machine_id,)).fetchall()]
            self._event(connection, machine_id, "REVOKED", actor, reason or "revoked", {"running_jobs": [item["job_id"] for item in running], "withdrawn_jobs": withdrawn}, stamp)
            self.audit(connection, actor=actor, event_type="MACHINE_REVOKED", reason=reason[:500] or "a machine was revoked", machine_id=machine_id,
                        details={"running_jobs": len(running), "withdrawn_jobs": len(withdrawn)}, outcome="DENIED")
            return {"running": running, "withdrawn": withdrawn}
        if cause is AccessCause.REPOSITORY_REMOVED:
            if row["state"] != "APPROVED" or not row["approval_json"]:
                raise EnrollmentError(f"{machine_id} is {row['state'].lower()}, so a repository cannot be taken from its approval. Nothing was changed.")
            removed = set(repositories or ())
            approval = json.loads(row["approval_json"])
            approval["repositories"] = [item for item in approval.get("repositories", []) if item not in removed]
            connection.execute("UPDATE machine_identities SET approval_json=? WHERE machine_id=?", (json.dumps(approval, sort_keys=True), machine_id))
            self._restrict_capabilities(connection, machine_id, removed)
            return {}
        if cause is AccessCause.QUARANTINE and row["state"] == "APPROVED" and row["approval_json"]:
            # an approved machine cannot go back to QUARANTINED (a final-state rule of the identity table); it is held instead: no repository, no capability, until a repository is granted again
            approval = json.loads(row["approval_json"])
            held = set(approval.get("repositories", []))
            approval["repositories"] = []
            connection.execute("UPDATE machine_identities SET approval_json=? WHERE machine_id=?", (json.dumps(approval, sort_keys=True), machine_id))
            self._restrict_capabilities(connection, machine_id, held)
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE machine_id=?", (machine_id,))
            return {}
        if cause in (AccessCause.CERTWD_WITHDRAWAL, AccessCause.RE_ENROLLMENT):
            # the machine's identity is withdrawn: its own certificates (never a pod's job credential) are refused on their next request
            connection.execute("UPDATE machine_certificates SET state='REVOKED' WHERE machine_id=? AND job_id IS NULL AND state IN ('CURRENT','SUPERSEDED')", (machine_id,))
        return {}

    @staticmethod
    def _restrict_capabilities(connection: sqlite3.Connection, machine_id: str, removed: set[str]) -> None:
        """A capability of the machine no longer lists the repositories whose access was removed (so the scheduler stops choosing the machine for them)."""
        for item in connection.execute("SELECT capability_id,repository_access_json FROM worker_capabilities WHERE machine_id=?", (machine_id,)).fetchall():
            try:
                kept = [name for name in json.loads(item["repository_access_json"]) if name not in removed]
            except (ValueError, TypeError):
                continue
            connection.execute("UPDATE worker_capabilities SET repository_access_json=? WHERE capability_id=?", (json.dumps(kept), item["capability_id"]))

    @staticmethod
    def _withdraw_offers(connection: sqlite3.Connection, machine_id: str, stamp: str) -> list[str]:
        """Jobs that were offered and never handed to the machine are withdrawn (provably not running)."""
        rows = connection.execute("SELECT job_id FROM worker_jobs WHERE machine_id=? AND state='OFFERED'", (machine_id,)).fetchall()
        connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' "
                           "WHERE machine_id=? AND state='OFFERED'", (stamp, ACCESS_RELEASE_PREFIX + "the machine was removed before it took the job", machine_id))
        return [str(row["job_id"]) for row in rows]

    def revoke(self, machine_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Take a machine's access away at once: its certificates are refused on their next request and no new work is offered.  Returns the tasks that were running on it."""
        machine_id = check_machine_id(machine_id)
        outcome = self.access.remove(AccessCause.LEFT_APPROVED, machine_id, actor=actor, reason=reason)      # (FC-PX-11 F5: through the fenced authority, which calls ``removal_body``)
        return {"machine_id": machine_id, "state": "REVOKED", "running": outcome["running"], "withdrawn": outcome["withdrawn"]}

    # ---- telemetry grants (FC-46c)
    @staticmethod
    def _open_grant(connection: sqlite3.Connection, machine_id: str) -> sqlite3.Row | None:
        return connection.execute("SELECT * FROM machine_telemetry_grants WHERE machine_id=? AND ended_at IS NULL", (machine_id,)).fetchone()

    def active_telemetry_grant(self, machine_id: str, connection: sqlite3.Connection | None = None) -> sqlite3.Row | None:
        """The machine's open telemetry grant if it has not run out on the controller's clock (judged here, not by the table), else ``None``.  A grant is not an approval."""
        if connection is None:
            with self.db.transaction(immediate=False) as read:
                return self.active_telemetry_grant(machine_id, read)
        row = self._open_grant(connection, machine_id)
        return row if row is not None and row["expires_at"] > _iso(self.now()) else None

    @staticmethod
    def _grant_words(grant: sqlite3.Row | None) -> dict[str, Any] | None:
        return None if grant is None else {"endpoint_id": grant["endpoint_id"], "granted_by": grant["granted_by"], "granted_at": grant["granted_at"], "expires_at": grant["expires_at"]}

    def issue_telemetry_challenge(self, machine_id: str) -> str | None:
        """FC-46a2a: a fresh challenge (64 lowercase hex) for a machine with an active telemetry grant, recorded with the controller's time of issue, else ``None``.  The machine echoes it in
        its next report, so a report that carries it was sampled after that time.  The grant is judged in the same transaction as the insert, and only the newest
        ``TELEMETRY_CHALLENGES_KEPT`` challenges per machine are kept."""
        with self.db.transaction() as connection:
            if self.active_telemetry_grant(machine_id, connection) is None:
                return None
            nonce = secrets.token_hex(32)
            connection.execute("INSERT INTO machine_telemetry_challenges(nonce,machine_id,issued_at) VALUES (?,?,?)", (nonce, machine_id, _iso(self.now())))
            connection.execute("DELETE FROM machine_telemetry_challenges WHERE machine_id=? AND rowid NOT IN "
                               "(SELECT rowid FROM machine_telemetry_challenges WHERE machine_id=? ORDER BY issued_at DESC, rowid DESC LIMIT ?)",
                               (machine_id, machine_id, TELEMETRY_CHALLENGES_KEPT))
        return nonce

    def _end_grant(self, connection: sqlite3.Connection, grant: sqlite3.Row, *, kind: str, by: str, reason: str, stamp: str) -> None:
        ended = connection.execute("UPDATE machine_telemetry_grants SET ended_at=?,ended_by=?,end_kind=?,end_reason=? WHERE grant_id=? AND ended_at IS NULL",
                                   (stamp, by[:200], kind, (reason.strip() or "no reason given")[:1000], grant["grant_id"]))
        if ended.rowcount != 1:      # pragma: no cover - the transaction holds the write lock
            raise EnrollmentError("The telemetry grant changed while it was being ended. Nothing was changed.")

    def _end_machine_grant(self, connection: sqlite3.Connection, machine_id: str, *, actor: str, how: str, reason: str, stamp: str) -> None:
        """A machine that is refused or revoked loses its open telemetry grant in the same transaction (end kind MACHINE_ENDED), with an audit row of its own (MACHINE_TELEMETRY_ENDED)."""
        grant = self._open_grant(connection, machine_id)
        if grant is None:
            return
        self._end_grant(connection, grant, kind="MACHINE_ENDED", by=actor, reason=f"the machine was {how}: {reason}" if reason.strip() else f"the machine was {how}", stamp=stamp)
        self.audit(connection, actor=actor, event_type="MACHINE_TELEMETRY_ENDED", reason=f"a telemetry grant ended because the machine was {how}", machine_id=machine_id,
                    details={"grant_id": grant["grant_id"], "endpoint_id": grant["endpoint_id"], "end_kind": "MACHINE_ENDED"})

    def grant_telemetry(self, machine_id: str, *, endpoint_id: str, actor: str, admin: bool, reason: str, days: int = DEFAULT_TELEMETRY_GRANT_DAYS) -> dict[str, Any]:
        """Let the controller read this machine's operating-system telemetry for one endpoint (administrator only).  The grant is not an approval: the machine's state, approval and
        qualification are untouched, and a quarantined machine with a grant still gets no work.  A machine has one open grant; one that has run out is ended as EXPIRED first."""
        if not admin:
            raise EnrollmentError("Only an administrator can give a machine a telemetry grant. Ask an administrator. Nothing was changed.")
        machine_id = check_machine_id(machine_id)
        if not isinstance(endpoint_id, str) or not 1 <= len(endpoint_id) <= 128 or _CONTROL.search(endpoint_id):
            raise EnrollmentError("The endpoint is named by 1 to 128 characters (see the endpoints the machine reports: forgecommand machine show). Nothing was changed.")
        if isinstance(days, bool) or not isinstance(days, int) or not MIN_TELEMETRY_GRANT_DAYS <= days <= MAX_TELEMETRY_GRANT_DAYS:
            raise EnrollmentError(f"A telemetry grant lasts between {MIN_TELEMETRY_GRANT_DAYS} and {MAX_TELEMETRY_GRANT_DAYS} days. Nothing was changed.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise EnrollmentError("Say why the machine's telemetry may be read (1 to 1000 characters). Nothing was changed.")
        if not isinstance(actor, str) or not actor.strip():
            raise EnrollmentError("Say who gives the grant. Nothing was changed.")
        now = self.now()
        stamp, expires = _iso(now), _iso(now + timedelta(days=days))
        grant_id = "tg-" + secrets.token_hex(16)
        with self.db.transaction() as connection:
            row = self._identity(connection, machine_id)
            if row["state"] not in ("QUARANTINED", "APPROVED"):
                raise EnrollmentError(f"{machine_id} is {row['state'].lower()}, so it cannot be given a telemetry grant. Nothing was changed.")
            held = self._open_grant(connection, machine_id)
            if held is not None:
                if held["expires_at"] > stamp:
                    raise EnrollmentError(f"{machine_id} already has an active telemetry grant (until {time_words.words(held['expires_at'], exact=True)}); revoke it first (forgecommand machine telemetry-revoke). Nothing was changed.")
                self._end_grant(connection, held, kind="EXPIRED", by="controller", reason="the grant ran out", stamp=stamp)
            connection.execute("INSERT INTO machine_telemetry_grants(grant_id,machine_id,endpoint_id,granted_by,granted_at,expires_at,reason) VALUES(?,?,?,?,?,?,?)",
                               (grant_id, machine_id, endpoint_id, actor[:128], stamp, expires, reason.strip()))
            self.audit(connection, actor=actor, event_type="MACHINE_TELEMETRY_GRANTED", reason=reason.strip()[:500], machine_id=machine_id,
                        details={"grant_id": grant_id, "endpoint_id": endpoint_id, "expires_at": expires})
            grant = dict(self._open_grant(connection, machine_id))
        return grant

    def revoke_telemetry(self, machine_id: str, *, actor: str, admin: bool, reason: str) -> dict[str, Any]:
        """End the machine's open telemetry grant at once (administrator only).  The machine itself is untouched."""
        if not admin:
            raise EnrollmentError("Only an administrator can revoke a machine's telemetry grant. Ask an administrator. Nothing was changed.")
        machine_id = check_machine_id(machine_id)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise EnrollmentError("Say why the grant is revoked (1 to 1000 characters). Nothing was changed.")
        if not isinstance(actor, str) or not actor.strip():
            raise EnrollmentError("Say who revokes the grant. Nothing was changed.")
        stamp = _iso(self.now())
        with self.db.transaction() as connection:
            self._identity(connection, machine_id)
            held = self._open_grant(connection, machine_id)
            if held is None:
                raise EnrollmentError(f"{machine_id} has no open telemetry grant, so there is nothing to revoke. Nothing was changed.")
            self._end_grant(connection, held, kind="REVOKED", by=actor, reason=reason, stamp=stamp)
            self.audit(connection, actor=actor, event_type="MACHINE_TELEMETRY_REVOKED", reason=reason.strip()[:500], machine_id=machine_id,
                        details={"grant_id": held["grant_id"], "endpoint_id": held["endpoint_id"]})
            ended = dict(connection.execute("SELECT * FROM machine_telemetry_grants WHERE grant_id=?", (held["grant_id"],)).fetchone())
        return ended

    # ---- reading
    def _current_certificate(self, machine_id: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT serial,not_before,not_after,state FROM machine_certificates WHERE machine_id=? AND job_id IS NULL ORDER BY issued_at DESC, serial DESC LIMIT 1", (machine_id,))
        return dict(rows[0]) if rows else None

    def summary(self, row: Mapping[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
        moment = now or self.now()
        contact = None
        if row["last_contact_at"]:
            contact = (moment - datetime.fromisoformat(str(row["last_contact_at"]))).total_seconds()
        jobs = self.db.query("SELECT COUNT(*) FROM worker_jobs WHERE machine_id=? AND state IN ('GRANTED','ACCEPTED')", (row["machine_id"],))[0][0]
        certificate = self._current_certificate(str(row["machine_id"]))
        approval = json.loads(row["approval_json"]) if row["approval_json"] else None
        if row["state"] == "QUARANTINED":
            status = ("waiting for its test job" if row["qualification"] == "PENDING" else "its test job failed; approve again to retry" if row["qualification"] == "FAILED" else "waiting for approval")
        else:
            status = {"APPROVED": "approved", "REFUSED": "refused", "REVOKED": "revoked"}[row["state"]]
        zone = approval["trust_zone"] if approval else None
        isolation = (approval or {}).get("isolation")
        if row["kind"] == "KUBERNETES" and isolation is None:       # (a cluster that is not approved yet: what its newest configuration says)
            found = self.db.query("SELECT json_extract(config_json,'$.isolation') isolation FROM cluster_configs WHERE cluster_id=? ORDER BY version DESC LIMIT 1", (row["machine_id"],))
            isolation = found[0]["isolation"] if found else None
        return {"machine_id": row["machine_id"], "kind": row["kind"], "state": row["state"], "status": status, "qualification": row["qualification"], "enrolled_at": row["enrolled_at"],
                "last_contact_at": row["last_contact_at"], "last_contact": contact_words(contact), "running_jobs": int(jobs),
                "isolation": isolation, "lower_trust": zone == CLUSTER_LOWER_TRUST_ZONE or isolation == "pod-only",
                "certificate_expires_at": certificate["not_after"] if certificate else None, "certificate_state": certificate["state"] if certificate else None,
                "trust_zone": approval["trust_zone"] if approval else None, "repositories": approval["repositories"] if approval else [],
                "concurrency": approval["concurrency"] if approval else None, "worker_version": row["worker_version"]}

    def machines(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM machine_identities ORDER BY machine_id")
        moment = self.now()
        return [self.summary(row, now=moment) for row in rows]

    def machine(self, machine_id: str) -> dict[str, Any]:
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows:
            raise EnrollmentError(f"No machine called {machine_id!r} has enrolled. See the machines that have: forgecommand machine list")
        row = rows[0]
        detail = self.summary(row)
        detail.update({
            "facts": json.loads(row["facts_json"]), "self_test": json.loads(row["self_test_json"]), "endpoints": json.loads(row["endpoints_json"]),
            "approval": json.loads(row["approval_json"]) if row["approval_json"] else None,
            "qualification_evidence": json.loads(row["qualification_json"]) if row["qualification_json"] else None,
            "last_report_at": row["last_report_at"],
            "role": enrolled_role(self.db.query(_ENROLLED_ROLE_SQL, (machine_id,))),     # (what the machine said it is when it enrolled: a model host or a work machine)
            "services": json.loads(row["services_json"] or "[]"),     # (what the machine's latest report said of its listed model services: untrusted evidence)
            "telemetry_grant": self._grant_words(self.active_telemetry_grant(machine_id)),
            "certificates": [dict(item) for item in self.db.query("SELECT serial,state,public_key_sha256,not_before,not_after,issued_at,issued_by FROM machine_certificates WHERE machine_id=? AND job_id IS NULL ORDER BY issued_at DESC", (machine_id,))],
            "events": [dict(item) for item in self.db.query("SELECT event_type,actor,reason,occurred_at FROM machine_identity_events WHERE machine_id=? ORDER BY event_id DESC LIMIT 20", (machine_id,))],
            "jobs": [dict(item) for item in self.db.query(
                "SELECT job_id,kind,task_id,state,offered_at,last_heartbeat_at,finished_at FROM worker_jobs WHERE machine_id=? ORDER BY offered_at DESC LIMIT 20", (machine_id,))],
        })
        return detail

    def pending(self) -> list[dict[str, Any]]:
        return [item for item in self.machines() if item["state"] == "QUARANTINED"]
