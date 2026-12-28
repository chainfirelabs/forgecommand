"""FC-43c1: releasing an endpoint hold (``fleet.release_hold``).

A hold is released only after a fresh observation of the server, taken in the same act under the endpoint's run lock, matches the active Fleet's manifest endpoint.  The observation reads only the
identity sources the endpoint declares and is untrusted evidence: its parts are compared as digests and identifiers, never shown raw, and a refusal names only the fields that differ.  Releasing
qualifies nothing: dispatch still needs the active Fleet's exact qualification.  Nothing here stops running work or writes ``controller.json``.
"""
from __future__ import annotations

from typing import Any

from . import model_change as mc
from .config import Settings
from datetime import UTC, datetime

from . import remote_identity
from .database import Database, utc_now
from .endpoint_hold import active_hold, differing_fields, release_hold
from .errors import ConductorError
from .qualification_gate import load_active_fleet
from .qualification_run import QualificationRefusal, endpoint_run_lock

_SHOWN = ("catalog_digest", "harness_digest", "config_digest")      # the only observed values recorded, all digests


class ReleaseRefused(ConductorError):
    """The hold stays; the message says what failed, why it matters and what to do."""


def release_facts(db: Database, endpoint_id: str) -> dict[str, Any]:
    """What the precondition digest binds: whether the endpoint is held now, why, and since when."""
    with db.transaction(immediate=False) as connection:
        hold = active_hold(connection, endpoint_id)
    return {"endpoint_id": endpoint_id, "held": hold is not None, "reason_code": None if hold is None else hold["reason_code"], "set_at": None if hold is None else hold["set_at"]}


def release(db: Database, settings: Settings, endpoint_id: str, *, actor: str, seams: mc.Seams | None = None, extra_detail: dict[str, Any] | None = None) -> dict[str, Any]:
    """The one rule: observe under the run lock, compare with the active manifest endpoint, release only on a match; otherwise raise ``ReleaseRefused`` and leave the hold."""
    if "@" in endpoint_id:
        return _release_machine_hold(db, settings, endpoint_id, actor=actor)
    try:
        endpoint = settings.endpoint(endpoint_id)
    except ConductorError as exc:
        raise ReleaseRefused(f"Endpoint {endpoint_id!r} is not configured here, so there is no hold to release. Nothing was changed. Check the endpoint id against `forgecommand model observe`.") from exc
    with endpoint_run_lock(settings, endpoint_id):      # the lock is held through the observation AND the release, so no qualification run can start between them
        with db.transaction(immediate=False) as connection:
            hold = active_hold(connection, endpoint_id)
            fleet, _reason = load_active_fleet(connection)
            manifest_endpoint = None if fleet is None else fleet.endpoints.get(endpoint_id)
        if hold is None:
            raise ReleaseRefused(f"Endpoint {endpoint_id!r} is not on hold. Nothing was changed.")
        if fleet is None or manifest_endpoint is None:
            raise ReleaseRefused(f"The active Fleet does not include endpoint {endpoint_id!r}, so there is nothing to check its server against and the hold stays. "
                                 "Activate a Fleet that includes it (qualify the endpoint first), then try again.")
        sources = mc.effective_sources(endpoint, {})
        observation = mc.observe(endpoint, sources, seams or mc.default_seams(), policy=settings.inference_network_policy, declared_only=True)
        if observation.identity is None:
            parts = ", ".join(sorted({item["source"] for item in observation.problems})) or "its identity sources"
            raise ReleaseRefused(f"The server of endpoint {endpoint_id!r} could not be observed now (could not read: {parts}), so it cannot be confirmed to be the qualified one and the hold stays. "
                                 f"Make sure the server is running and its declared identity sources can be read, then run `forgecommand fleet release-hold {endpoint_id}` again.")
        differing = differing_fields(manifest_endpoint, observation.identity, build_observed=observation.build_observed)
        if differing:
            raise ReleaseRefused(f"The server of endpoint {endpoint_id!r} does not match the active Fleet (differs in: {', '.join(differing)}), so new work would reach a model that was never qualified and the hold stays. "
                                 "Put the qualified model back, or qualify the new one and activate its Fleet; then run the release again.")
        detail = {"compared": sorted(name for name in ("served_model_id", *_SHOWN, "build") if name in observation.identity), "observed": {name: observation.identity[name] for name in _SHOWN if name in observation.identity},
                  "fleet_id": str(fleet.activation["fleet_id"]), "manifest_digest": str(fleet.activation["manifest_digest"]), **(extra_detail or {})}
        with db.transaction() as connection:
            released = release_hold(connection, endpoint_id, actor=actor, at=utc_now(), detail=detail)
        if not released:
            raise ReleaseRefused(f"Endpoint {endpoint_id!r} is no longer on hold. Nothing was changed.")
    return {"status": "RELEASED", "endpoint_id": endpoint_id, "fleet_id": detail["fleet_id"], "compared": detail["compared"],
            "next": "New work may now be sent to this endpoint if the active Fleet still holds its exact qualification; releasing does not qualify anything."}


def _release_machine_hold(db: Database, settings: Settings, key: str, *, actor: str) -> dict[str, Any]:
    """FC-43g3 (decision 9): release one machine's hold (``<endpoint_id>@<machine_id>``) only when that machine's own report, received after the hold was set and not older than five minutes,
    shows the qualified model.  The controller has no server of the machine's to read, so nothing is observed here; the report is untrusted evidence compared as names and digests.  The report
    is read and the hold released in one transaction, so a hold set again in between is never released by an older report.  Authority is the same as for a plain hold."""
    endpoint_id, _separator, machine_id = key.partition("@")
    try:
        endpoint = settings.endpoint(endpoint_id)
    except ConductorError as exc:
        raise ReleaseRefused(f"Endpoint {endpoint_id!r} is not configured here, so there is no hold to release. Nothing was changed. Check the endpoint id against `forgecommand model observe`.") from exc
    with db.transaction() as connection:
        hold = active_hold(connection, key)
        if hold is None:
            raise ReleaseRefused(f"The endpoint {endpoint_id!r} on machine {machine_id!r} is not on hold. Nothing was changed.")
        fleet, _reason = load_active_fleet(connection)
        manifest_endpoint = None if fleet is None else fleet.endpoints.get(endpoint_id)
        if fleet is None or manifest_endpoint is None:
            raise ReleaseRefused(f"The active Fleet does not include endpoint {endpoint_id!r}, so there is nothing to check machine {machine_id!r} against and the hold stays. "
                                 "Activate a Fleet that includes it (qualify the endpoint first), then try again.")
        verdict = remote_identity.check_machine(connection, machine_id=machine_id, endpoint_id=endpoint_id, model_identity=endpoint.model_identity, manifest_endpoint=manifest_endpoint,
                                                now=datetime.now(UTC), newer_than=str(hold["set_at"]))
        if verdict.outcome == remote_identity.DEFER:
            raise ReleaseRefused(f"Machine {machine_id!r} has not shown that it serves the qualified model for endpoint {endpoint_id!r}: {verdict.why}. The hold stays. "
                                 f"Next: {remote_identity.NEXT_REPORT_WORDS}, then run the release again.")
        if verdict.outcome == remote_identity.CHANGED:
            raise ReleaseRefused(f"Machine {machine_id!r} still does not match the active Fleet for endpoint {endpoint_id!r} (differs in: {', '.join(verdict.differing)}), so the hold stays. "
                                 "Put the qualified model back on the machine, or, if the change was intended, run the machine's endpoint test again (that records its new baseline); then run the release again.")
        detail = {"machine_id": machine_id, "report_received_at": verdict.received_at, "fleet_id": str(fleet.activation["fleet_id"]), "manifest_digest": str(fleet.activation["manifest_digest"]),
                  "observed_by": "report"}
        release_hold(connection, key, actor=actor, at=utc_now(), detail=detail)
    return {"status": "RELEASED", "endpoint_id": key, "fleet_id": detail["fleet_id"], "compared": ["served_model_id", "catalog_digest"],
            "next": "New work may now be sent to this machine's endpoint if the active Fleet still holds its exact qualification; releasing does not qualify anything."}


def release_after_activation(db: Database, settings: Settings, endpoint_ids: Any, *, actor: str, event_id: str, seams: mc.Seams | None = None) -> list[dict[str, Any]]:
    """After a Fleet activation: for each listed endpoint that has an active hold, run the same rule as ``release``.  Never raises for a single endpoint: a hold that stays is reported as
    ``{"endpoint_id", "released": False, "reason"}`` (plain words), a released one as ``released: True``.  Endpoints without a hold are not listed."""
    outcomes: list[dict[str, Any]] = []
    for endpoint_id in sorted(set(endpoint_ids)):
        with db.transaction(immediate=False) as connection:
            if active_hold(connection, endpoint_id) is None:
                continue
        try:
            release(db, settings, endpoint_id, actor=actor, seams=seams, extra_detail={"activation_event_id": event_id})
        except ReleaseRefused as exc:
            outcomes.append({"endpoint_id": endpoint_id, "released": False, "reason": str(exc)})
        except QualificationRefusal as exc:
            if exc.code != "QUALIFICATION_ALREADY_RUNNING":      # the activation is already committed: any other lock failure keeps the hold, never fails the activation
                outcomes.append({"endpoint_id": endpoint_id, "released": False, "reason": f"Endpoint {endpoint_id!r} could not be checked ({exc}), so the hold stays."})
                continue
            outcomes.append({"endpoint_id": endpoint_id, "released": False, "reason": f"A run for endpoint {endpoint_id!r} is using the server right now (busy), so it could not be checked and the hold stays. "
                                                                                 f"Run `forgecommand fleet release-hold {endpoint_id}` when it has finished."})
        except ConductorError as exc:      # an unreadable or damaged lock: fail closed, keep the hold
            outcomes.append({"endpoint_id": endpoint_id, "released": False, "reason": f"Endpoint {endpoint_id!r} could not be checked ({exc}), so the hold stays."})
        else:
            outcomes.append({"endpoint_id": endpoint_id, "released": True, "reason": "released: the server matches the newly active Fleet"})
    return outcomes
