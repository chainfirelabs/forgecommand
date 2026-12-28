"""Raise the active Fleet's case time limits as a new Fleet version (FC-QT-ADMIN A2.3, QTA-b2a).

The limits are part of the Fleet manifest, so a change is a new Fleet version.  A raise cannot make an earlier pass fail (a case that fits a limit also fits a longer
one), so every record the active activation relies on is carried to the new version (``carried_from`` basis ``LIMITS_RAISED``, judged live against its source by
``carried_source``) and the new version is activated at once.  Nothing here lowers a limit, pauses dispatch, or runs a model.

How the writes are kept safe (S4, S5):

* Everything that can be refused is checked first, in memory, before the first write: the active Fleet and activation, a requalification job, maintenance, the
  emergency stop, the values, the manifest and every carried record (each judged by the real availability rule against the unsaved new manifest), and the
  confirmation types the activation will need.  A refusal at that point writes nothing.
* The activation itself is one controller transaction.  Inside its write lock the decisive check runs again (``fleet_requalify.fleet_mutation_conflict``: the activation
  is still the one judged and no requalification job is active) and the one audit event is written, so the audit and the activation commit or roll back together, and a
  requalification that starts at the same moment is refused by the same shared check in its own write lock.
* The new Fleet version and its carried records are written before the activation (each idempotent by digest).  If the activation is refused after that, the previous
  Fleet stays active, the version stays recorded and inactive (history), the answer names it, and a retry with the same values finds it by digest and reuses it.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from . import __version__, time_words
from . import fleet_requalify as fr
from .build_identity import controller_build
from .carried_source import connection_query, resolve_source
from .environment_contracts import (DEFAULT_TIME_LIMITS, FleetManifest, QualificationRecord, effective_time_limits, payload_sha256, qualification_availability,
                                    time_limits as validate_time_limits, validate_qualification_binding)
from .errors import ConfigurationError
from .fleet_ids import suggest_fleet_id
from .qualification_gate import load_active_fleet

LOWER_WORDS = "Lowering a time limit needs an administrator."
ROUTE_TO_REQUALIFY = "use Requalify on the Fleet card to record fresh results instead."
_DAY = timedelta(hours=24)


def _refused(code: str, what: str, why: str, nxt: str) -> fr.RequalifyRefused:
    return fr.refused(code, what, why, nxt)


def _limits_of(manifest: FleetManifest) -> dict[str, int]:
    return effective_time_limits(manifest.envelope.payload["activation_policy"]["health_policy"])


def _is_assistant_fleet(manifest: FleetManifest) -> bool:
    return fr.is_assistant_fleet(manifest)


def _manifest_with(active: FleetManifest, fleet_id: str, limits: dict[str, int]) -> FleetManifest:
    payload = copy.deepcopy(active.envelope.payload)
    payload["fleet_id"] = fleet_id
    payload["activation_policy"]["health_policy"]["time_limits"] = dict(limits)
    return FleetManifest.from_object({"schema_version": active.envelope.schema_version, "object_id": fleet_id, "payload": payload, "payload_sha256": payload_sha256(payload)})


def _version_for(connection: Any, active: FleetManifest, limits: dict[str, int]) -> tuple[FleetManifest, bool]:
    """(the manifest this change creates, whether an earlier try already recorded exactly it).  An earlier try is found by digest: any recorded version named
    ``<base>-NNN`` whose payload is the active payload with these limits.  Otherwise the next free id."""
    active_id = str(active.envelope.object_id)
    versions = {str(row[0]): int(row[1]) for row in connection.execute("SELECT fleet_id,COUNT(*) FROM fleet_manifests GROUP BY fleet_id")}
    match = re.fullmatch(r"(?P<base>.+?)-[0-9]{3,}", active_id)
    base = match.group("base") if match else active_id
    pattern = re.compile(re.escape(base) + r"-[0-9]{3,}")
    for fleet_id in sorted(versions):
        if fleet_id != active_id and pattern.fullmatch(fleet_id):
            candidate = _manifest_with(active, fleet_id, limits)
            if _has_digest(connection, fleet_id, candidate.digest):
                return candidate, True
    head = connection.execute("SELECT event_type,fleet_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
    live = str(head["fleet_id"]) if head is not None and str(head["event_type"]) == "ACTIVATED" else None
    return _manifest_with(active, suggest_fleet_id(active_id, versions, live), limits), False


def _has_digest(connection: Any, fleet_id: str, digest: str) -> bool:
    return connection.execute("SELECT 1 FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (fleet_id, digest)).fetchone() is not None


def _carry(connection: Any, controller: Any, ref: dict[str, str], new: FleetManifest, actor: str, now: datetime, basis: str = "LIMITS_RAISED",
           fits_only: bool = False) -> QualificationRecord | None:
    """The carried copy of one snapshot record.  A snapshot record that is itself carried is never a source (no chains): its own source is carried again.

    ``basis`` ``WITHIN_NEW_LIMITS`` (a lower) is judged from the source's real evidence; with ``fits_only`` a record that does not fit (or has no usable times) gives ``None`` instead of refusing."""
    ledger = controller.contract_ledger
    record = ledger.get_qualification(ref["qualification_id"])
    if record is None or record.digest != ref["payload_sha256"]:
        raise _gone()
    source = record
    named = record.envelope.payload.get("carried_from")
    if named is not None:
        source = ledger.get_qualification(named["record_id"])
        if source is None or source.digest != named["record_payload_sha256"]:
            raise _gone()
    src = source.envelope.payload
    old = src.get("time_limits")
    if old is None:
        row = connection.execute("SELECT payload_json FROM fleet_manifests WHERE payload_sha256=?", (src["manifest_digest"],)).fetchone()
        if row is None:
            raise _gone()
        old = effective_time_limits(json.loads(str(row["payload_json"]))["activation_policy"]["health_policy"])
    payload = copy.deepcopy(src)
    qid = "carry-" + hashlib.sha256(f"{source.envelope.object_id}:{new.digest}".encode()).hexdigest()[:24]
    payload.update(qualification_id=qid, manifest_digest=new.digest, actor=actor, time_limits=dict(old),
                   carried_from={"record_id": source.envelope.object_id, "record_payload_sha256": source.digest, "manifest_digest": src["manifest_digest"], "basis": basis})
    carried = QualificationRecord.from_object({"schema_version": record.envelope.schema_version, "object_id": qid, "payload": payload, "payload_sha256": payload_sha256(payload)})
    validate_qualification_binding(carried, new)
    resolved = resolve_source(connection_query(connection), carried, now=now)
    if qualification_availability(carried, new, (), now=now, source=resolved) != "AVAILABLE":
        if fits_only:
            return None
        raise _gone()
    return carried


def _gone() -> fr.RequalifyRefused:
    return _refused("TIME_LIMITS_RECORD_UNUSABLE", "A recorded pass the active Fleet relies on can no longer be carried to a new Fleet version.",
                    "Carrying a pass that is revoked, expired, overtaken by a failure or from another controller build would show a model as ready that cannot take work. Nothing was changed.",
                    ROUTE_TO_REQUALIFY)


def facts(controller: Any, target: str) -> dict[str, Any]:
    """The state the person's yes is bound to: the active Fleet and activation, its limits, and whether a job is running.  Unreadable raises (the decision is refused)."""
    with controller.db.transaction(immediate=False) as connection:
        fleet, reason = load_active_fleet(connection)
        job = fr.read_active_job(connection)
    if fleet is None:
        return {"fleet_id": target, "active": False, "reason": reason, "active_job": None if job is None else job["job_id"]}
    return {"fleet_id": target, "active": str(fleet.activation["fleet_id"]) == target, "activation_event_id": str(fleet.activation["event_id"]),
            "time_limits": _limits_of(fleet.manifest), "active_job": None if job is None else job["job_id"]}


def _judge(controller: Any, wanted: dict[str, int], *, fleet_id: str, activation_event_id: str, ledger_actor: str, now: datetime, maintenance_blocker: Callable[[Any], str | None] | None,
           is_administrator: bool) -> dict[str, Any]:
    """Every check ``change`` makes up to the fit decision, on one read snapshot, writing nothing.  ``change`` and ``plan`` both use it, so there is one place that decides what fits (QTA-d2c)."""
    with controller.db.transaction(immediate=False) as connection:
        fleet, reason = load_active_fleet(connection)
        job = fr.read_active_job(connection)
        if fleet is None:
            raise _refused("TIME_LIMITS_NO_ACTIVE_FLEET", "No Fleet is active." if reason in (None, "NO_ACTIVE_FLEET_EPOCH") else "The active Fleet could not be read.",
                           "Time limits belong to the active Fleet version, so there is nothing to change. Nothing was changed.", "select Refresh to see the current state.")
        if str(fleet.activation["fleet_id"]) != fleet_id or str(fleet.activation["event_id"]) != activation_event_id:
            raise _refused("TIME_LIMITS_FLEET_CHANGED", f"Fleet {fleet_id!r} with this activation is no longer the active one.", "The limits you saw belong to a Fleet version that has changed. Nothing was changed.",
                           "select Refresh and look at the limits again.")
        active = fleet.manifest
        if job is not None:
            raise _refused("REQUALIFY_ALREADY_RUNNING", "A Fleet requalification is in progress.", "Changing the Fleet while models are being checked would mix two sets of results. Nothing was changed.",
                           "watch it on the Status page, or cancel it there first.")
        blocker = (maintenance_blocker or fr.maintenance_blocker_strict)(controller.settings)
        if blocker:
            raise _refused("TIME_LIMITS_MAINTENANCE", blocker, "Changing the Fleet while the controller is being changed could leave it half-recorded. Nothing was changed.", "wait for it to finish, then try again.")
        if fr.read_switches(controller.db)["emergency_stop"]:
            raise _refused("TIME_LIMITS_EMERGENCY_STOP", "The emergency stop is on.", "A person has stopped everything, so the Fleet is not changed now. Nothing was changed.",
                           "clear the emergency stop once the cause is understood, then try again.")
        if _is_assistant_fleet(active):
            raise _refused("TIME_LIMITS_ASSISTANT_FLEET", "This Fleet holds an assistant endpoint.", "Assistant results are recorded differently and cannot be carried to a new version. Nothing was changed.",
                           "use Requalify to record fresh results.")
        old = _limits_of(active)
        lowering = any(wanted[key] < old[key] for key in DEFAULT_TIME_LIMITS)
        if lowering and not is_administrator:
            raise _refused("TIME_LIMITS_LOWER_REFUSED", LOWER_WORDS, "A lower limit can turn recorded passes into failures and pauses new work while models are checked again, so only an administrator may lower one. Nothing was changed.",
                           "keep every limit at or above today's, or ask an administrator to lower them.")
        if wanted == old:
            raise _refused("TIME_LIMITS_NO_CHANGE", "These are the limits already in force.", "There is nothing to change. Nothing was changed.", "raise at least one limit above its current value.")
        new, reused = _version_for(connection, active, wanted)
        basis = "WITHIN_NEW_LIMITS" if lowering else "LIMITS_RAISED"
        build = controller_build()
        usable = controller.usable_fleet_records(fleet_id=fleet_id, manifest_digest=active.digest, controller_build=build, now=now)
        usable_ids = {(record.envelope.object_id, record.digest) for record in usable.values()}
        refs = [{"qualification_id": qid, "payload_sha256": sha} for qid, sha in sorted(fleet.snapshot.items())]
        if not refs or any((ref["qualification_id"], ref["payload_sha256"]) not in usable_ids for ref in refs):
            raise _gone()
        missed: list[dict[str, str]] = []
        to_run: dict[str, list[str]] = {}
        if lowering:
            fitted = [(ref, _carry(connection, controller, ref, new, ledger_actor, now, basis, fits_only=True)) for ref in refs]
            carried = [record for _ref, record in fitted if record is not None]
            missed = [ref for ref, record in fitted if record is None]
            to_run = _roles_to_run(controller, missed)
        else:
            carried = [_carry(connection, controller, ref, new, ledger_actor, now, basis) for ref in refs]
        if not missed and _extra_confirmations(controller, fleet):
            raise _refused("TIME_LIMITS_NEEDS_WORKSTATION", "Activating the new version would need a confirmation that must be given at the workstation.",
                           "A button here cannot give a confirmation the active Fleet did not already rest on. Nothing was changed.", ROUTE_TO_REQUALIFY)
    return {"new": new, "reused": reused, "old": old, "lowering": lowering, "carried": carried, "missed": missed, "to_run": to_run, "fleet": fleet}


def plan(controller: Any, *, fleet_id: str, activation_event_id: str, time_limits: dict[str, Any], is_administrator: bool = False, ledger_actor: str = "preview",
         clock: Callable[[], datetime] | None = None, maintenance_blocker: Callable[[Any], str | None] | None = None) -> dict[str, Any]:
    """What ``change`` would do with these limits, decided by the same checks and the same fit rule, writing nothing (QTA-d2c).  Refuses exactly as ``change`` refuses.

    Returns the direction (``lower`` or ``raise``), ``requalify`` (endpoint -> roles that would be checked again; empty when every pass fits) and ``carried`` (how many passes carry over)."""
    now = (clock or (lambda: datetime.now(UTC)))()
    try:
        wanted = validate_time_limits(time_limits, "time_limits")
    except ConfigurationError as exc:
        raise _refused("TIME_LIMITS_INVALID", f"These limits cannot be used ({fr._bounded(exc, 300)}).", "A limit outside the allowed range, or not a whole number of seconds, cannot be applied.",
                       "give each of the four limits as whole seconds inside the range shown.") from exc
    judged = _judge(controller, wanted, fleet_id=fleet_id, activation_event_id=activation_event_id, ledger_actor=ledger_actor, now=now, maintenance_blocker=maintenance_blocker,
                    is_administrator=is_administrator)
    return {"direction": "lower" if judged["lowering"] else "raise", "requalify": {key: list(value) for key, value in sorted(judged["to_run"].items())},
            "carried": len(judged["carried"]), "previous_time_limits": judged["old"], "time_limits": wanted, "new_fleet_id": str(judged["new"].envelope.object_id)}


def change(controller: Any, principal_id: str, *, fleet_id: str, activation_event_id: str, time_limits: dict[str, Any], ledger_actor: str,
           clock: Callable[[], datetime] | None = None, maintenance_blocker: Callable[[Any], str | None] | None = None, is_administrator: bool = False,
           hold_seconds: float | None = None, requalifier: Any = None) -> dict[str, Any]:
    """Change the active Fleet's limits.  A raise (nothing lower) is for anyone holding the requalify scope; a lower (any value below today's) is for an administrator only (S6).

    Raises ``RequalifyRefused`` (plain words, a stable code) and, up to the point it says otherwise, writes nothing.  ``hold_seconds`` and ``requalifier`` belong to a lower that has models
    to requalify (QTA-d2b): the hold limit is validated by the requalifier first thing, whatever the direction, so a bad value writes nothing."""
    now = (clock or (lambda: datetime.now(UTC)))()
    if hold_seconds is not None:
        if requalifier is None:
            raise _refused("TIME_LIMITS_INVALID", "A hold time cannot be used here.", "No requalification service is available. Nothing was changed.", "leave the hold time out.")
        requalifier.check_hold(hold_seconds)
    try:
        wanted = validate_time_limits(time_limits, "time_limits")
    except ConfigurationError as exc:
        raise _refused("TIME_LIMITS_INVALID", f"These limits cannot be used ({fr._bounded(exc, 300)}).", "A limit outside the allowed range, or not a whole number of seconds, cannot be applied.",
                       "give each of the four limits as whole seconds inside the range shown.") from exc
    judged = _judge(controller, wanted, fleet_id=fleet_id, activation_event_id=activation_event_id, ledger_actor=ledger_actor, now=now, maintenance_blocker=maintenance_blocker,
                    is_administrator=is_administrator)
    new, old, lowering, carried, missed, to_run, fleet = (judged[key] for key in ("new", "old", "lowering", "carried", "missed", "to_run", "fleet"))
    reused = judged["reused"]
    if missed:
        return _lower_by_requalifying(controller, requalifier, principal_id, new=new, carried=carried, to_run=to_run, fleet_id=fleet_id, activation_event_id=activation_event_id,
                                      old=old, wanted=wanted, hold_seconds=hold_seconds)
    verb, past = ("lower", "lowered") if lowering else ("raise", "raised")
    reason_text = f"{verb} the case time limits of Fleet {fleet_id} to {_words(wanted)} (was {_words(old)})"
    controller.import_fleet_manifest(new, actor=ledger_actor, reason=reason_text)
    for record in carried:
        controller.append_qualification_record(record, actor=ledger_actor, reason=f"carry {record.envelope.payload['carried_from']['record_id']} to {new.envelope.object_id} (limits {past})")
    kept = f"Fleet version {new.envelope.object_id} is recorded but not active; Fleet {fleet_id} is still active and was not changed."
    token = uuid.uuid4().hex[:16]
    try:
        plan = controller.plan_fleet_activation(fleet_id=str(new.envelope.object_id), manifest_digest=new.digest, confirmation_ids=[f"confirm-limits-{token}"],
                                                qualification_snapshot=[{"qualification_id": rec.envelope.object_id, "payload_sha256": rec.digest} for rec in carried])
        if sorted(controller.fleet_required_confirmation_types(plan)) != ["FLEET_ACTIVATION"]:
            raise ConfigurationError("the new version needs a confirmation that must be given at the workstation")
        controller.confirm_fleet_activation(plan=plan, confirmation_id=f"confirm-limits-{token}", confirmation_type="FLEET_ACTIVATION",
                                            expires_at=(now.astimezone(UTC).replace(microsecond=0) + _DAY).isoformat(), actor=ledger_actor, reason=reason_text)
        event = controller.activate_fleet(event_id=f"activate-limits-{token}", plan=plan, confirmation=plan["plan_digest"], actor=ledger_actor, reason=reason_text,
                                          guard=_guard(controller, principal_id, fleet_id, activation_event_id, old, wanted, str(new.envelope.object_id), new.digest, reason_text,
                                                       "FLEET_TIME_LIMITS_LOWERED" if lowering else "FLEET_TIME_LIMITS_RAISED"))
    except Exception as exc:  # noqa: BLE001 - whatever refused leaves the previous Fleet active; the recorded version is named so a retry reuses it
        raise _refused("TIME_LIMITS_ACTIVATION_REFUSED", "The new Fleet version could not be activated.", f"{fr._bounded(exc, 400)} {kept}",
                       "try again with the same limits (the recorded version is reused), or use Requalify.") from exc
    return {"fleet_id": str(new.envelope.object_id), "previous_fleet_id": fleet_id, "manifest_digest": new.digest, "event_id": event.get("event_id") if isinstance(event, dict) else None,
            "time_limits": wanted, "previous_time_limits": old, "reused_version": reused, "activated": True,
            "message": f"Fleet {new.envelope.object_id} is active with these time limits: {_words(wanted)}. "
                       + ("Every recorded pass was checked against the new limits and still fits. " if lowering else "Every recorded pass still counts. ") + "Running work keeps the activation it started under."}


def _words(limits: dict[str, int]) -> str:
    return ", ".join(f"{key.replace('_seconds', '').replace('_', ' ')} {limits[key]} s" for key in DEFAULT_TIME_LIMITS)


def _extra_confirmations(controller: Any, fleet: Any) -> bool:
    """True when a dashboard yes could not give every confirmation the new version needs.  The new version differs from the active one only in its id and limits, so it needs
    what activating the active manifest would need after its own activation: the plain-HTTP boundary (and never a profile change)."""
    plan = {"fleet_id": str(fleet.activation["fleet_id"]), "manifest_digest": str(fleet.activation["manifest_digest"]),
            "controller_head": {"event_id": str(fleet.activation["event_id"]), "payload_sha256": str(fleet.activation["payload_sha256"])},
            "deployment_profile_id": str(fleet.activation["deployment_profile_id"])}
    return sorted(controller.fleet_required_confirmation_types(plan)) != ["FLEET_ACTIVATION"]


def _guard(controller: Any, principal_id: str, fleet_id: str, activation_event_id: str, old: dict[str, int], new: dict[str, int], new_fleet_id: str, digest: str,
           reason: str, event_type: str = "FLEET_TIME_LIMITS_RAISED") -> Callable[[Any], None]:
    def guard(connection: Any) -> None:
        moved = fr.fleet_mutation_conflict(connection, activation_event_id=activation_event_id, check_job=True)
        if moved:
            raise ConfigurationError(moved)
        controller.db.audit(connection, actor=principal_id, event_type=event_type, reason=reason, controller_version=__version__, policy_version=fr.POLICY_VERSION,
                            details={"fleet_id": fleet_id, "new_fleet_id": new_fleet_id, "manifest_digest": digest, "previous": old, "new": new})
    return guard


def _roles_to_run(controller: Any, missed: list[dict[str, str]]) -> dict[str, list[str]]:
    """The roles to requalify for the snapshot records that did not fit: every role of each such record, by endpoint."""
    found: dict[str, list[str]] = {}
    for ref in missed:
        record = controller.contract_ledger.get_qualification(ref["qualification_id"])
        if record is None or record.digest != ref["payload_sha256"]:
            raise _gone()
        payload = record.envelope.payload
        roles = found.setdefault(str(payload["endpoint_id"]), [])
        roles.extend(role for role in payload["roles"] if role not in roles)
    return found


def _lower_by_requalifying(controller: Any, requalifier: Any, principal_id: str, *, new: FleetManifest, carried: list[QualificationRecord], to_run: dict[str, list[str]], fleet_id: str,
                           activation_event_id: str, old: dict[str, int], wanted: dict[str, int], hold_seconds: float | None) -> dict[str, Any]:
    """A lower where some passes do not fit the new limits (or record no times): those roles are requalified through the candidate path (A2.5), the fitting passes carried WITHIN_NEW_LIMITS.
    ``start`` is the one reservation (S4, S5): its refusal writes nothing.  The person's yes then activates it like any requalification, and dispatch is held at most until the job's deadline."""
    if requalifier is None:
        raise _refused("TIME_LIMITS_NEEDS_REQUALIFY", "Some models must be checked again under the shorter limits, and no requalification service is available.", "Nothing was changed.", ROUTE_TO_REQUALIFY)
    reason = f"requalify Fleet {fleet_id} under lower case time limits {_words(wanted)} (was {_words(old)})"
    job = requalifier.start(principal_id, reason=reason, candidate={"manifest": new, "carried": carried, "roles": to_run}, hold_seconds=hold_seconds, expected_activation_event_id=activation_event_id)
    with controller.db.transaction() as connection:
        controller.db.audit(connection, actor=principal_id, event_type="FLEET_TIME_LIMITS_LOWERED", reason=reason, controller_version=__version__, policy_version=fr.POLICY_VERSION,
                            details={"fleet_id": fleet_id, "new_fleet_id": str(new.envelope.object_id), "manifest_digest": new.digest, "previous": old, "new": wanted, "job_id": job.get("job_id"),
                                     "requalify": {key: list(value) for key, value in sorted(to_run.items())}, "carried": sorted(record.envelope.object_id for record in carried), "activated": False})
    models = ", ".join(sorted(to_run))
    return {"fleet_id": str(new.envelope.object_id), "previous_fleet_id": fleet_id, "manifest_digest": new.digest, "time_limits": wanted, "previous_time_limits": old, "activated": False,
            "job_id": job.get("job_id"), "job": job, "requalify": to_run, "carried": sorted(record.envelope.object_id for record in carried), "hold_deadline_at": job.get("hold_deadline_at"),
            "message": f"Fleet {new.envelope.object_id} is not active yet. {models} will be checked again under the shorter limits and new work is paused while that runs, until {time_words.words(job.get('hold_deadline_at'), exact=True)} at the latest."
                       f"When the results are ready, confirm to make the new version active; Fleet {fleet_id} stays active until then."}
