"""FC-43c2a: the watch.  While work is running on a local endpoint, the controller reads that endpoint's server now and then and holds the endpoint when it is no longer the qualified one.

One maintenance phase (``watch_models``).  At most every ``model_watch_seconds`` (default 300; 0 = off) it observes each local endpoint of the active Fleet that has an ACTIVE claim, reusing the
read dispatch makes (``end_check.observe_endpoint``) **outside any transaction**.  A different server sets the endpoint hold (source ``watch``, ``observed_by: watch``) in its own short
transaction; running work is never stopped, cancelled or changed, and nothing here writes ``controller.json``.  A server that cannot be read sets no hold: the unreadable source names and the
number of endpoints sharing each are kept in ``controller_metadata`` (key ``model_watch_unreadable``) for the attention list, and a source that reads again drops out.

One observation at a time per endpoint: a qualification run holds the endpoint's run lock, and the watch skips an endpoint whose lock is taken (no notice; it tries again at its next time).
Only field names, source names and counts are recorded, never what the server returned.
"""
from __future__ import annotations

import json
import time
from typing import Any

from . import end_check, model_change
from .database import utc_now
from .endpoint_hold import active_hold, set_hold
from .fleet_requalify import running_claims
from .machines import LOCAL_MACHINE_ID
from .qualification_gate import load_active_fleet
from .qualification_run import QualificationRefusal, endpoint_run_lock

UNREADABLE_KEY = "model_watch_unreadable"
_clock = time.monotonic      # (tests replace it)


def _state(controller: Any) -> dict[str, tuple[float, tuple[str, ...]]]:
    """Per endpoint, in memory: (when it was last observed, the sources that could not be read then).  A restart starts empty, so every endpoint is observed again."""
    state = controller.__dict__.setdefault("_model_watch_state", {})
    return state  # type: ignore[no-any-return]


def watch_models(controller: Any) -> list[str]:
    """One maintenance tick.  Returns the endpoint ids newly held."""
    interval = int(getattr(controller.settings, "model_watch_seconds", 300))
    state = _state(controller)
    held: list[str] = []
    running: list[str] = []
    if interval > 0:
        with controller.db.transaction(immediate=False) as connection:
            fleet, _reason = load_active_fleet(connection)
            candidates = {} if fleet is None else dict(fleet.endpoints)
        running = [endpoint_id for endpoint_id in sorted(candidates) if running_claims(controller.db, [endpoint_id], machine_id=LOCAL_MACHINE_ID)]
        now = _clock()
        for endpoint_id in running:
            seen = state.get(endpoint_id)
            if seen is not None and now - seen[0] < interval:
                continue
            if _observe(controller, endpoint_id, now):
                held.append(endpoint_id)
    for endpoint_id in [name for name in state if name not in running]:
        del state[endpoint_id]      # no running work there any more: nothing to report about it
    record_unreadable(controller, state)
    return held


def _observe(controller: Any, endpoint_id: str, now: float) -> bool | None:
    """Observe one endpoint.  True when it was held, False when observed and left alone, None when skipped (held already, not in the manifest, or its run lock is taken)."""
    state = _state(controller)
    try:
        with endpoint_run_lock(controller.settings, endpoint_id):
            with controller.db.transaction(immediate=False) as connection:
                fleet, _reason = load_active_fleet(connection)
                manifest_endpoint = None if fleet is None else fleet.endpoints.get(endpoint_id)
                if fleet is None or manifest_endpoint is None or active_hold(connection, endpoint_id) is not None:
                    state.pop(endpoint_id, None)
                    return None
                fleet_id = str(fleet.activation["fleet_id"])
            seams = getattr(controller, "end_check_seams", None) or model_change.default_seams()
            reading = end_check.observe_endpoint(controller.settings, endpoint_id, manifest_endpoint, seams)
    except QualificationRefusal:
        return None      # a qualification run (or an unusable lock) has the endpoint: no notice, the next time tries again
    state[endpoint_id] = (now, tuple(reading.unreadable) if reading.outcome == end_check.UNCONFIRMED else ())
    if reading.outcome != end_check.CHANGED:
        return False
    with controller.db.transaction() as connection:
        return set_hold(connection, endpoint_id, reason_code="MODEL_CHANGE_DETECTED", source="watch", actor="controller", at=utc_now(),
                        detail={"observed_by": "watch", "compared_against_fleet": fleet_id, "differs_in": list(reading.differing)})


def record_unreadable(controller: Any, state: dict[str, tuple[float, tuple[str, ...]]]) -> None:
    """Rewrite ``model_watch_unreadable``: per unreadable source, how many endpoints share it and since when (a source that reads again is gone)."""
    counts: dict[str, int] = {}
    for _at, sources in state.values():
        for source in sources:
            counts[source] = counts.get(source, 0) + 1
    with controller.db.transaction() as connection:
        row = connection.execute("SELECT value FROM controller_metadata WHERE key=?", (UNREADABLE_KEY,)).fetchone()
        try:
            before = json.loads(row[0]) if row is not None else {}
        except ValueError:
            before = {}
        before = before if isinstance(before, dict) else {}
        now = utc_now()
        after = {source: {"endpoints": n, "since": before[source].get("since", now) if isinstance(before.get(source), dict) else now} for source, n in sorted(counts.items())}
        if row is None and not after:
            return
        text = json.dumps(after, sort_keys=True, separators=(",", ":"))
        if row is None or row[0] != text:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                               (UNREADABLE_KEY, text, now))
