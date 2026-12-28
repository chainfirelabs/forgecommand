"""FC-43e1: a person holds a model server before changing its model (``fleet.prepare_change``).

The hold keeps NEW work away from one endpoint of the active Fleet while a person swaps the model on its server.  It uses the ordinary endpoint hold (reason ``PREPARING_CHANGE``, source
``person``), so dispatch refuses the endpoint exactly as for any other hold and ``fleet.release_hold`` lifts it only after a fresh observation matches the active Fleet.  Nothing here stops running
work, writes ``controller.json`` or qualifies anything.
"""
from __future__ import annotations

from typing import Any

from .database import Database, utc_now
from .endpoint_hold import active_hold, hold_words, set_hold
from .errors import ConductorError
from .fleet_requalify import running_claims
from .qualification_gate import load_active_fleet

PREPARING_CHANGE = "PREPARING_CHANGE"


class PrepareRefused(ConductorError):
    """Nothing was held; the message says what failed, why it matters and what to do."""


def prepare_facts(db: Database, endpoint_id: str) -> dict[str, Any]:
    """What the precondition digest binds: the endpoint's active hold (reason and set time) and how many claims run on it, so the digest moves when either changes."""
    with db.transaction(immediate=False) as connection:
        hold = active_hold(connection, endpoint_id)
    return {"endpoint_id": endpoint_id, "held": hold is not None, "reason_code": None if hold is None else hold["reason_code"], "set_at": None if hold is None else hold["set_at"],
            "running": running_claims(db, [endpoint_id])}


def prepare(db: Database, endpoint_id: str, *, actor: str) -> dict[str, Any]:
    """Hold the endpoint in one transaction; refuse when it is not in the active Fleet's manifest or is already held (for any reason), writing nothing."""
    with db.transaction() as connection:
        fleet, _reason = load_active_fleet(connection)
        if fleet is None or endpoint_id not in fleet.endpoints:
            raise PrepareRefused(f"The active Fleet does not include endpoint {endpoint_id!r}, so there is no qualified model here to prepare a change for. Nothing was changed. "
                                 "Check the endpoint id with `forgecommand status`, or activate a Fleet that includes it.")
        existing = active_hold(connection, endpoint_id)
        if existing is not None:
            raise PrepareRefused(f"ALREADY_HELD: endpoint {endpoint_id!r} is already on hold ({existing['reason_code']}: {hold_words(str(existing['reason_code']))}), so nothing was changed. "
                                 f"Next: once the server is the qualified one again, release it with `forgecommand fleet release-hold {endpoint_id}`.")
        running = running_claims(db, [endpoint_id])
        set_hold(connection, endpoint_id, reason_code=PREPARING_CHANGE, source="person", actor=actor, at=utc_now(),
                 detail={"fleet_id": str(fleet.activation["fleet_id"]), "running": running})
    return {"status": "HELD", "endpoint_id": endpoint_id, "reason_code": PREPARING_CHANGE, "running": running,
            "next": "New work is no longer sent to this endpoint. Work already running there is not stopped: wait for it to finish, change the model, then requalify and activate, or cancel with "
                    f"`forgecommand fleet release-hold {endpoint_id}` while the server is still the qualified one."}
