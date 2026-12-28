"""The per-worker Admin opt-in to run on process-group identity (PX-R9 S1, ECO-D-148 amendment to ECO-D-145; wire: results/px11-r9-contract.md S1.1, frozen).

Default: a worker without per-job cgroup identity refuses an untrusted agent job before the agent starts.  An administrator may allow ONE named worker identity to run on process-group
identity instead.  The opt-in is audited (who, when, machine, revision), revocable, bound to the worker's exact identity (machine id, enrollment uuid and the SPKI sha256 of the key the
controller enrolled), and never qualification evidence: the worker stays visibly UNQUALIFIED, and nothing here reads or writes ``machine_identities.qualification``, the approval or the
test-job evidence, so it cannot feed the Core runtime-stop proof or the M1 acceptance proof.

Storage: the controller's append-only audit trail is the record, so this needs no schema change.  A grant is the audit row ``PROCESS_GROUP_OPTIN_GRANTED`` and a revoke the audit row
``PROCESS_GROUP_OPTIN_REVOKED``; each carries the wire record (``revision`` counts every grant and every revoke of the machine, never reused, never lowered).  The latest valid row
wins.  Fail closed: no row, a row that cannot be read, a stale row (a revision not above one already seen), two rows with one revision and different content (ambiguous), or a grant
whose identity is not the machine's identity now (mismatch) is NOT opted in, and the controller then sends ``null`` (which never refreshes an opt-in on the worker; its 900 s window
runs out).  A revoke is always sent as a ``state: "revoked"`` revision, never as null.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import __version__
from .errors import ConductorError
from .retained_release import guard_off

GRANTED = "PROCESS_GROUP_OPTIN_GRANTED"
REVOKED = "PROCESS_GROUP_OPTIN_REVOKED"
EVENTS = {GRANTED: "granted", REVOKED: "revoked"}
POLICY_VERSION = "process-group-optin"
WIRE_VERSION = 1
WIRE_MEMBER = "process_group_optin"
FALLBACK_REASONS = ("no_job_cgroup", "no_cgroup_namespace")
WORKER_STATES = ("none", "active", "expired", "ambiguous", "mismatch")
MAX_REASON = 300
UNQUALIFIED_WORDS = "Unqualified: this worker identifies jobs by process group, not by a job cgroup. It is not evidence for the runtime-stop proof."
PREVIEW_OFF_WORDS = "Preview: has no effect while the stop guard is off"
# Test seam only (ECO-D-168 condition 1): no setting, environment variable, CLI flag, Helm value or request field reads or sets this.
GRANT_AVAILABLE = False
GRANT_UNAVAILABLE_WORDS = ("Not available in this release: allowing process-group identity has no effect while the runtime stop guard is off, "
                           "and the guard cannot be turned on in this release. Nothing was changed.")
_WIRE_FIELDS = ("version", "machine_id", "key_fingerprint", "revision", "state", "issued_at", "by")


class OptInRefused(ConductorError):
    """A plain refusal.  Nothing was changed: no audit row."""


def _now() -> datetime:
    return datetime.now(UTC)


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def identity_of(database: Any, machine_id: str) -> dict[str, str] | None:
    """The worker identity an opt-in is bound to, as the controller holds it now: ``machine_id``, ``enrollment_uuid`` and ``key_fingerprint`` (``sha256:`` + the SPKI DER sha256 of the
    key of the machine's CURRENT certificate, recorded at signing).  None (fail closed) when the machine is not enrolled, is revoked or refused, has no enrollment uuid, or has no single
    current key."""
    rows = database.query("SELECT state,enrollment_uuid FROM machine_identities WHERE machine_id=?", (machine_id,))
    if not rows or rows[0]["state"] in ("REVOKED", "REFUSED") or not rows[0]["enrollment_uuid"]:
        return None
    keys = {str(row["public_key_sha256"]) for row in database.query(
        "SELECT public_key_sha256 FROM machine_certificates WHERE machine_id=? AND job_id IS NULL AND state='CURRENT'", (machine_id,)) if row["public_key_sha256"]}
    if len(keys) != 1:
        return None
    return {"machine_id": machine_id, "enrollment_uuid": str(rows[0]["enrollment_uuid"]), "key_fingerprint": "sha256:" + keys.pop()}


def _record(event_type: str, body: Mapping[str, Any]) -> dict[str, Any] | None:
    """The wire record and its bound identity from one audit row, or None when the row is not a well-formed opt-in row."""
    wire = body.get("wire")
    if not isinstance(wire, Mapping) or set(wire) != set(_WIRE_FIELDS):
        return None
    if (wire["version"] != WIRE_VERSION or not isinstance(wire["machine_id"], str) or not isinstance(wire["key_fingerprint"], str) or not _integer(wire["revision"])
            or wire["revision"] < 1 or wire["state"] != EVENTS.get(event_type) or not _integer(wire["issued_at"]) or not isinstance(wire["by"], str) or len(wire["by"]) > 120):
        return None
    if not isinstance(body.get("enrollment_uuid"), str):
        return None
    return {"wire": dict(wire), "enrollment_uuid": body["enrollment_uuid"], "reason": str(body.get("reason") or "")}


class ProcessGroupOptIns:
    """The opt-ins, in the controller's audit trail only (a ``Database``)."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or _now

    def _rows(self, machine_id: str, connection: Any = None) -> list[Any]:
        sql = "SELECT audit_id,event_type,details_json FROM audit_events WHERE event_type IN (?,?) AND machine_id=? ORDER BY audit_id"
        args = (GRANTED, REVOKED, machine_id)
        return list(connection.execute(sql, args).fetchall()) if connection is not None else list(self.db.query(sql, args))

    def _highest(self, rows: list[Any]) -> int:
        """The highest revision ever written for the machine, readable or not (the counter is never reused)."""
        top = 0
        for row in rows:
            try:
                revision = json.loads(row["details_json"] or "{}").get("wire", {}).get("revision")
            except (TypeError, ValueError, AttributeError):
                continue
            if _integer(revision):
                top = max(top, revision)
        return top

    def state(self, machine_id: str, *, connection: Any = None) -> dict[str, Any]:
        """The controller's opt-in state for a machine.  ``state``: ``none``, ``granted``, ``revoked``, ``ambiguous`` or ``mismatch``; ``opted_in`` is True only for ``granted``.
        ``stale`` counts rows ignored because their revision was not above one already seen; ``unreadable`` counts rows that are not well-formed."""
        rows = self._rows(machine_id, connection)
        latest: dict[str, Any] | None = None
        seen: dict[int, dict[str, Any]] = {}
        stale = unreadable = 0
        ambiguous = False
        for row in rows:
            try:
                body = json.loads(row["details_json"] or "{}")
            except (TypeError, ValueError):
                body = None
            found = _record(str(row["event_type"]), body) if isinstance(body, Mapping) else None
            if found is None:
                unreadable += 1
                continue
            revision = found["wire"]["revision"]
            if revision in seen:
                if seen[revision] != found and latest is not None and revision == latest["wire"]["revision"]:
                    ambiguous = True      # (two different records claim the latest revision: which one holds cannot be told)
                elif seen[revision] != found:
                    stale += 1
                continue
            seen[revision] = found
            if latest is not None and revision < latest["wire"]["revision"]:
                stale += 1
                continue
            latest, ambiguous = found, False
        identity = identity_of(self.db, machine_id)
        view: dict[str, Any] = {"machine_id": machine_id, "revision": latest["wire"]["revision"] if latest else None, "record": latest, "identity": identity,
                                "stale": stale, "unreadable": unreadable, "next_revision": self._highest(rows) + 1}
        if latest is None:
            view["state"] = "none"
        elif ambiguous:
            view["state"] = "ambiguous"
        elif latest["wire"]["state"] == "revoked":
            view["state"] = "revoked"
        elif identity is None or (latest["wire"]["machine_id"], latest["enrollment_uuid"], latest["wire"]["key_fingerprint"]) != (
                identity["machine_id"], identity["enrollment_uuid"], identity["key_fingerprint"]):
            view["state"] = "mismatch"
        else:
            view["state"] = "granted"
        view["opted_in"] = view["state"] == "granted"
        return view

    def wire(self, machine_id: str, *, report: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
        """The ``process_group_optin`` member of every answer to this machine (contract S1.1): the latest granted or revoked record, or None when there is none or the state is not
        certain (ambiguous, or a grant that no longer names this identity).  ``report`` is the machine's latest space guard report: a grant is never sent to a worker whose latest
        report is guard-off (P12-S4-R4, ECO-D-157: it would have no effect); a revoke always is."""
        view = self.state(machine_id)
        if view["state"] == "granted" and (not GRANT_AVAILABLE or guard_off(report)):
            return None                                   # F1 (ECO-D-168): a granted record is never sent in this release; a revoke always is
        return dict(view["record"]["wire"]) if view["state"] in ("granted", "revoked") else None

    def shown(self, machine_id: str, report: Mapping[str, Any] | None) -> dict[str, Any]:
        """For the Admin card: the controller's state, the worker's own word (``space_guard.process_group_optin`` of its fresh report) and whether the opt-in is in effect, which needs
        both: granted here, and the worker reporting ``active`` with that same revision.  Anything else is not in effect (fail closed).  ``control`` says whether the page offers the
        switch as working: only for a worker whose stop guard is on and that reports a fallback reason; otherwise it is shown disabled with the Preview words."""
        view = self.state(machine_id)
        reported = (report or {}).get("process_group_optin") if isinstance(report, Mapping) else None
        worker = dict(reported) if isinstance(reported, Mapping) and reported.get("state") in WORKER_STATES else None
        bound = (report or {}).get("signal_bound") if isinstance(report, Mapping) else None
        fallback = isinstance(bound, Mapping) and bound.get("reason") in FALLBACK_REASONS
        state = view["state"]
        if state == "granted":
            if worker is None:
                state = "missing"
            elif worker["state"] == "active" and worker.get("revision") == view["revision"]:
                state = "active"
            elif worker["state"] == "active" or (_integer(worker.get("revision")) and worker["revision"] < view["revision"]):
                state = "stale"
            elif worker["state"] in ("expired", "ambiguous", "mismatch"):
                state = worker["state"]
            else:
                state = "missing"
        words = {"none": "Process-group opt-in: not allowed (the default: the worker refuses an untrusted agent job without a job cgroup).",
                 "revoked": f"Process-group opt-in: revoked (revision {view['revision']}).",
                 "ambiguous": "Process-group opt-in: NOT in effect: its state cannot be told (two records claim one revision). Revoke it, then allow it again if it is still wanted.",
                 "mismatch": "Process-group opt-in: NOT in effect: it was given to another identity of this machine (it enrolled again or its key changed). Allow it again if it is still wanted.",
                 "missing": f"Process-group opt-in: allowed here (revision {view['revision']}) but NOT in effect: the worker has not reported taking it.",
                 "stale": f"Process-group opt-in: allowed here (revision {view['revision']}) but NOT in effect: the worker still reports an older revision.",
                 "expired": f"Process-group opt-in: allowed here (revision {view['revision']}) but NOT in effect: it expired on the worker (no fresh answer reached it within 900 s).",
                 "active": f"Process-group opt-in: in effect (revision {view['revision']})."}[state]
        record = (view["record"] or {}).get("wire") or {}
        on = view["state"] == "granted" or (worker is not None and worker["state"] != "none")
        return {"state": state, "controller_state": view["state"], "revision": view["revision"], "in_effect": state == "active", "worker": worker, "by": record.get("by"),
                "issued_at": record.get("issued_at"), "words": words, "unqualified": UNQUALIFIED_WORDS if (fallback or on) else None,
                "control": bool(GRANT_AVAILABLE and fallback and not guard_off(report)),
                "control_words": GRANT_UNAVAILABLE_WORDS if not GRANT_AVAILABLE else (None if (fallback and not guard_off(report)) else PREVIEW_OFF_WORDS + ".")}

    def change(self, machine_id: str, *, grant: bool, by: str, reason: str) -> dict[str, Any]:
        """Write one grant or revoke row (the revision is taken inside the write transaction).  Raises ``OptInRefused`` (nothing written) when it would change nothing or the identity
        cannot be read."""
        if grant and not GRANT_AVAILABLE:
            raise OptInRefused(GRANT_UNAVAILABLE_WORDS)          # F1 (ECO-D-168): before any write
        by, reason = (by or "").strip()[:120], (reason or "").strip()[:MAX_REASON]
        if not by:
            raise OptInRefused("An opt-in change must name the person who made it. Nothing was changed.")
        with self.db.transaction() as connection:
            view = self.state(machine_id, connection=connection)
            problem = refusal(view, grant=grant)
            if problem:
                raise OptInRefused(problem)
            identity = view["identity"] or {"machine_id": machine_id, "enrollment_uuid": (view["record"] or {}).get("enrollment_uuid") or "",
                                                "key_fingerprint": ((view["record"] or {}).get("wire") or {}).get("key_fingerprint") or ""}
            revision = view["next_revision"]
            wire = {"version": WIRE_VERSION, "machine_id": machine_id, "key_fingerprint": identity["key_fingerprint"], "revision": revision, "state": "granted" if grant else "revoked",
                    "issued_at": int(self._clock().timestamp()), "by": by}
            self.db.audit(connection, actor=by, event_type=GRANTED if grant else REVOKED, controller_version=__version__, policy_version=POLICY_VERSION,
                          reason=reason or ("an administrator allowed this worker to run on process-group identity (it stays unqualified)" if grant else
                                            "an administrator revoked this worker's process-group opt-in"),
                          details={"machine_id": machine_id, "enrollment_uuid": identity["enrollment_uuid"], "reason": reason, "wire": wire},
                          correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        return {"machine_id": machine_id, "revision": revision, "state": wire["state"], "key_fingerprint": wire["key_fingerprint"], "by": by}


def refusal(view: Mapping[str, Any], *, grant: bool) -> str | None:
    """Plain words saying why a grant or a revoke would change nothing, or None."""
    machine_id = view["machine_id"]
    if grant:
        if view["identity"] is None:
            return f"{machine_id} has no enrolled identity with one current key, so an opt-in could not be bound to it. Nothing was changed."
        if view["state"] == "granted":
            return f"{machine_id} is already allowed to run on process-group identity (revision {view['revision']}). Nothing was changed."
        return None
    if view["state"] in ("none", "revoked"):
        return f"{machine_id} has no process-group opt-in to revoke. Nothing was changed."
    return None
