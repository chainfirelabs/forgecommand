"""FC-43g2: the model server identity a remote machine's worker showed, and the per-machine baseline recorded when its test job passed.

The worker observes its own endpoint and sends names and digests only (``finishRequest.end_identity``, the protocol's ``modelIdentity``).  It is untrusted evidence: ``accepted`` keeps it
only when it fits the schema and is a plain object, and anything else is stored as absent, never trusted and never partly used.  The controller keeps the accepted body beside the finish
(``worker_job_end_identities``) and the end check reads it back from there.

A **baseline** is the identity a machine showed when its controller-checked test job ended: it is recorded in the same transaction that records the passed test, one row per (machine, endpoint
name), replaced by a newer passed test and every replacement an append-only event.  The baseline decides only the harness, configuration and build comparisons; the served model and the catalog
digest are always compared with the Fleet's manifest endpoint.  A machine with no baseline has those three "not compared".
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .endpoint_hold import differing_fields, is_remote, machine_hold_key, active_hold, set_hold
from .worker_protocol import ProtocolError, validate

BASELINE_FIELDS = ("served_model_id", "catalog_digest", "harness_digest", "config_digest", "build")
BASELINE_ONLY_FIELDS = ("harness_digest", "config_digest", "build")      # compared with the machine's baseline, never with the Fleet's manifest
REPORT_VALID_SECONDS = 300      # (a report is valid this long: the worker sends one every 60 s)
MATCH, CHANGED, DEFER = "MATCH", "CHANGED", "DEFER"
OLD_WORKER_WORDS = "this machine's worker is too old to show which model it serves; upgrade it"
NEXT_REPORT_WORDS = "wait for the machine's next report, about a minute"
_SKEW = timedelta(seconds=60)      # (a report stamped later than this ahead of the clock is not believed)
MAX_IDENTITY_BYTES = 4096      # (the CHECK of worker_job_end_identities.identity_json, migration 083)


def accepted(value: Any) -> dict[str, Any] | None:
    """The identity body when it is a valid ``modelIdentity``, else ``None`` (absent, malformed, too large: all the same, so nothing malformed is ever stored or trusted)."""
    if not isinstance(value, dict):
        return None
    try:
        validate("modelIdentity", value)
    except (ProtocolError, KeyError):
        return None
    text = canonical(value)
    return value if len(text.encode("utf-8")) <= MAX_IDENTITY_BYTES else None


def canonical(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def from_json(text: Any) -> dict[str, Any] | None:
    """A stored identity read back and checked again (a value that cannot be read back, or that no longer fits, is absent)."""
    if not isinstance(text, str) or not text:
        return None
    try:
        return accepted(json.loads(text))
    except (ValueError, RecursionError):
        return None


def stored_end_identity(connection: Any, job_id: str) -> dict[str, Any] | None:
    row = connection.execute("SELECT identity_json FROM worker_job_end_identities WHERE job_id=?", (job_id,)).fetchone()
    return None if row is None else from_json(row["identity_json"])


def baseline(connection: Any, machine_id: str, endpoint_name: str) -> dict[str, Any] | None:
    """The machine's current baseline for one of its endpoints, else ``None``."""
    row = connection.execute("SELECT * FROM machine_endpoint_baselines WHERE machine_id=? AND endpoint_name=?", (machine_id, endpoint_name)).fetchone()
    return None if row is None else {key: row[key] for key in row.keys()}


def record_baseline(connection: Any, settings: Any, *, machine_id: str, job_id: str, at: str) -> bool:
    """Record (or replace) the machine's baseline from a passed test job's stored end identity.  Call inside the transaction that records the pass.

    Nothing is written, and ``False`` is returned, when the job is not this machine's finished test job, when the worker showed no usable identity (an older worker), when it did not show both
    the served model and the catalog digest, or when the machine's endpoint maps to no controller endpoint.  Recording the same job again changes nothing."""
    job = connection.execute("SELECT machine_id,kind,state,endpoint_name FROM worker_jobs WHERE job_id=?", (job_id,)).fetchone()
    if job is None or job["machine_id"] != machine_id or job["kind"] != "MACHINE_TEST" or job["state"] != "FINISHED":
        return False
    identity = stored_end_identity(connection, job_id)
    if identity is None or identity.get("could_not_read") or not identity.get("served_model_id") or not identity.get("catalog_digest"):
        return False
    row = connection.execute("SELECT endpoints_json FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone()
    try:
        reported = json.loads(row["endpoints_json"]) if row is not None else []
    except ValueError:
        return False
    model = next((item.get("model_identity") for item in reported if isinstance(item, dict) and item.get("name") == job["endpoint_name"]), None)
    endpoint = next((item for item in settings.inference_endpoints if model is not None and item.model_identity == model), None)
    if endpoint is None:
        return False
    previous = connection.execute("SELECT job_id FROM machine_endpoint_baselines WHERE machine_id=? AND endpoint_name=?", (machine_id, job["endpoint_name"])).fetchone()
    if previous is not None and previous["job_id"] == job_id:
        return False
    values = (endpoint.endpoint_id, identity["served_model_id"], identity["catalog_digest"], identity.get("harness_digest"), identity.get("config_digest"), identity.get("build"))
    if previous is None:
        connection.execute("INSERT INTO machine_endpoint_baselines(machine_id,endpoint_name,controller_endpoint_id,served_model_id,catalog_digest,harness_digest,config_digest,build,job_id,recorded_at) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?)", (machine_id, job["endpoint_name"], *values, job_id, at))
    else:
        connection.execute("UPDATE machine_endpoint_baselines SET controller_endpoint_id=?,served_model_id=?,catalog_digest=?,harness_digest=?,config_digest=?,build=?,job_id=?,recorded_at=? "
                           "WHERE machine_id=? AND endpoint_name=?", (*values, job_id, at, machine_id, job["endpoint_name"]))
    connection.execute("INSERT INTO machine_endpoint_baseline_events(machine_id,endpoint_name,event,controller_endpoint_id,served_model_id,catalog_digest,harness_digest,config_digest,build,job_id,"
                       "replaced_job_id,occurred_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                       (machine_id, job["endpoint_name"], "RECORDED" if previous is None else "REPLACED", *values, job_id, None if previous is None else previous["job_id"], at))
    return True


def compare_with_reference(connection: Any, machine_id: str, endpoint_name: str, endpoint_id: str, manifest_endpoint: dict[str, Any], identity: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(names that differ, names not compared) for an identity a machine showed.  The served model and catalog digest are compared with the Fleet's manifest endpoint; harness, configuration and
    build with the machine's baseline, and are "not compared" without one (or with one recorded for a different controller endpoint).  Shared by the end check and by the report checks."""
    differing = differing_fields(manifest_endpoint, {name: identity[name] for name in ("served_model_id", "catalog_digest")})
    base = baseline(connection, machine_id, endpoint_name)
    if base is not None and base["controller_endpoint_id"] != endpoint_id:
        base = None      # (the machine's endpoint maps to a different controller endpoint than when it was tested: that baseline says nothing about this one)
    not_compared: list[str] = []
    for name in BASELINE_ONLY_FIELDS:
        if base is None or base[name] is None:
            not_compared.append(name)
        elif identity.get(name) != base[name]:
            differing.append(name)
    return differing, not_compared


@dataclass(frozen=True)
class Verdict:
    """What a machine's newest report says about the model it serves, set against the Fleet: MATCH, CHANGED (``differing`` names the fields) or DEFER (``why`` is plain words; nothing is held)."""

    outcome: str
    differing: tuple[str, ...] = ()
    why: str = ""
    received_at: str | None = None


def _parse(stamp: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(stamp))
    except ValueError:
        return None
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def check_machine(connection: Any, *, machine_id: str, endpoint_id: str, model_identity: str, manifest_endpoint: dict[str, Any], now: datetime, newer_than: str | None = None) -> Verdict:
    """Compare what the machine's newest report shows for the endpoint serving ``model_identity`` with the Fleet's manifest endpoint (read-only; the caller decides what a result does).

    A report counts for ``REPORT_VALID_SECONDS``; with ``newer_than`` it must also have been received after that moment (a release needs a report taken after the hold was set).  A machine that
    never reported, a stale report, an endpoint the report does not list, a worker that sends no identity (an older worker), an identity that could not be read or is incomplete: all DEFER, never a
    match and never a hold, so no work goes to a machine whose model is not shown.  Names and digests only."""
    row = connection.execute("SELECT endpoints_json,last_report_at FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone()
    if row is None:
        return Verdict(DEFER, why=f"machine {machine_id!r} is not known to this controller")
    if not row["last_report_at"]:
        return Verdict(DEFER, why=f"machine {machine_id!r} has not sent a report yet, so it is not shown which model it serves")
    received = _parse(row["last_report_at"])
    if received is None or received > now.astimezone(UTC).replace(microsecond=0) + _SKEW:
        return Verdict(DEFER, why=f"the time of the last report from machine {machine_id!r} cannot be read")
    stamp = str(row["last_report_at"])
    if newer_than is not None:
        since = _parse(newer_than)
        if since is None or received <= since:
            return Verdict(DEFER, why=f"machine {machine_id!r} has not sent a report since this hold was set", received_at=stamp)
    if (now.astimezone(UTC) - received).total_seconds() > REPORT_VALID_SECONDS:
        return Verdict(DEFER, why=f"the last report from machine {machine_id!r} is more than {REPORT_VALID_SECONDS // 60} minutes old, so it is not shown which model it serves now", received_at=stamp)
    try:
        reported = json.loads(row["endpoints_json"] or "[]")
    except ValueError:
        reported = None
    items = [item for item in reported if isinstance(item, dict) and item.get("model_identity") == model_identity] if isinstance(reported, list) else []
    if not items:
        return Verdict(DEFER, why=f"the last report from machine {machine_id!r} lists no endpoint serving this model", received_at=stamp)
    worst: Verdict | None = None
    for item in sorted(items, key=lambda entry: str(entry.get("name"))):
        if "identity" not in item:
            return Verdict(DEFER, why=OLD_WORKER_WORDS, received_at=stamp)
        identity = accepted(item["identity"])
        if identity is None or not identity.get("served_model_id") or not identity.get("catalog_digest"):
            return Verdict(DEFER, why=f"machine {machine_id!r} did not show which model it serves", received_at=stamp)
        if identity.get("could_not_read"):
            return Verdict(DEFER, why=f"machine {machine_id!r} could not read its own {', '.join(identity['could_not_read'])}, so it is not shown which model it serves", received_at=stamp)
        differing, _skipped = compare_with_reference(connection, machine_id, str(item.get("name")), endpoint_id, manifest_endpoint, identity)
        if differing:
            worst = Verdict(CHANGED, differing=tuple(differing), received_at=stamp)
    return worst or Verdict(MATCH, received_at=stamp)



def watch_report(db: Any, settings: Any, machine_id: str, *, now: datetime) -> list[str]:
    """FC-43g3: a machine's report has just arrived.  For each endpoint a running claim on that machine uses, compare what the report shows with the active Fleet; a different model holds
    ``<endpoint>@<machine>`` (source ``watch``) so new work stops going to that machine, and attention shows it.  Nothing running is stopped.  Returns the hold keys set.

    The controller's own local watch stays local-only.  An unreadable or absent identity holds nothing (dispatch defers on it).  Call after the report is recorded, outside its transaction."""
    from .qualification_gate import load_active_fleet
    held: list[str] = []
    with db.transaction() as connection:
        rows = connection.execute("SELECT DISTINCT wc.evidence_json FROM capability_claims cc JOIN worker_capabilities wc ON wc.capability_id=cc.capability_id "
                                  "WHERE cc.machine_id=? AND cc.state='ACTIVE'", (machine_id,)).fetchall()
        if not rows or not is_remote(machine_id):
            return held
        fleet, _reason = load_active_fleet(connection)
        if fleet is None:
            return held
        endpoint_ids: set[str] = set()
        for row in rows:
            try:
                evidence = json.loads(row["evidence_json"])
            except ValueError:
                continue
            name = evidence.get("inference_endpoint_id") if isinstance(evidence, dict) else None
            if isinstance(name, str) and name:
                endpoint_ids.add(name)
        for endpoint_id in sorted(endpoint_ids):
            manifest_endpoint = fleet.endpoints.get(endpoint_id)
            try:
                model_identity = settings.endpoint(endpoint_id).model_identity
                key = machine_hold_key(endpoint_id, machine_id)
            except Exception:  # noqa: BLE001 - an endpoint that is not configured here, or a key too long to hold, is not compared (dispatch refuses the latter)
                continue
            if not manifest_endpoint or active_hold(connection, endpoint_id) is not None or active_hold(connection, key) is not None:
                continue
            verdict = check_machine(connection, machine_id=machine_id, endpoint_id=endpoint_id, model_identity=model_identity, manifest_endpoint=manifest_endpoint, now=now)
            if verdict.outcome == CHANGED and set_hold(connection, key, reason_code="MODEL_CHANGE_DETECTED", source="watch", actor="controller", at=now.astimezone(UTC).isoformat(timespec="seconds"),
                                                       detail={"observed_by": "report", "machine_id": machine_id, "compared_against_fleet": str(fleet.activation["fleet_id"]), "differs_in": list(verdict.differing)}):
                held.append(key)
    return held
