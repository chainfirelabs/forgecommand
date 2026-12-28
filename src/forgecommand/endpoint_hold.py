"""FC-43c1: the endpoint hold and the per-attempt end-check record (schema 81).

A hold keeps NEW work away from one configured inference endpoint whose server identity changed or cannot be confirmed.  It narrows dispatch only: it stops no running work, writes no
configuration and qualifies nothing, and releasing it does not qualify anything either (dispatch still needs the active Fleet's exact qualification).  A person releases a hold with
``fleet.release_hold``, and only after a fresh observation of the server, taken under the endpoint's run lock in the same act, matches the active Fleet's manifest endpoint.

Everything an observation returns is untrusted evidence: it is compared as digests and identifiers, never shown raw, never executed, and only the names of the fields that differ are reported.

FC-43g2: a mismatch seen on a remote machine holds ``<endpoint_id>@<machine_id>`` (``machine_hold_key``), so one machine's swap does not stop the local server or another machine.  Dispatch to a
remote machine refuses on either the plain endpoint hold or that machine's hold; a plain hold (a person's prepare, a local watch) still covers every machine.  A key that would not fit the
128-character column is refused in plain words, never shortened, because a shortened key could hold or release a different machine.
"""
from __future__ import annotations

import json
from typing import Any

from .errors import ConductorError

LOCAL_MACHINE = "local"
HOLD_KEY_LIMIT = 128       # (the CHECK of endpoint_holds.endpoint_id, migration 081)
SOURCES = ("watch", "end_check", "person")
OUTCOMES = ("PENDING", "MATCH", "CHANGED", "UNCONFIRMED")
ENDPOINT_HELD = "ENDPOINT_HELD"
MODEL_IDENTITY_UNCONFIRMED = "MODEL_IDENTITY_UNCONFIRMED"
MODEL_CHANGED_DURING_WORK = "MODEL_CHANGED_DURING_WORK"
# The reason a person's own hold uses (FC-43e) and the field names the Fleet compare may report (never values).
COMPARED_FIELDS = ("served_model_id", "catalog_digest", "harness_digest", "config_digest", "build")


class EndpointHeld(ConductorError):
    """Dispatch refused a held endpoint before anything was created, claimed or started (the task stays ready)."""

    def __init__(self, endpoint_id: str, reason_code: str, machine_id: str | None = None) -> None:
        self.endpoint_id, self.reason_code, self.machine_id = endpoint_id, reason_code, machine_id
        if machine_id is not None:
            super().__init__(
                f"{ENDPOINT_HELD}: new work is not sent to inference endpoint {endpoint_id!r} on machine {machine_id!r} because that machine's endpoint is on hold ({reason_code}: {hold_words(reason_code)}). "
                "Work already running there is not stopped, the task stays ready, and the local server and other machines are not affected. "
                "Next: once the machine serves the qualified model again, run its endpoint test again, then release the hold.")
            return
        super().__init__(
            f"{ENDPOINT_HELD}: new work is not sent to inference endpoint {endpoint_id!r} because it is on hold ({reason_code}: {hold_words(reason_code)}). "
            "Work already running there is not stopped, and the task stays ready. "
            f"Next: once the server is the one that was qualified, release the hold with `forgecommand fleet release-hold {endpoint_id}`; it releases only after the server is observed again and matches the active Fleet.")


class MachineHoldKeyTooLong(ConductorError):
    """The endpoint and machine names together do not fit one hold key, so a hold on that machine's endpoint could never be recorded."""

    def __init__(self, endpoint_id: str, machine_id: str) -> None:
        self.endpoint_id, self.machine_id = endpoint_id, machine_id
        super().__init__(
            f"The names of endpoint {endpoint_id!r} and machine {machine_id!r} are too long together to hold that machine's endpoint on its own ({len(endpoint_id) + 1 + len(machine_id)} characters, "
            f"at most {HOLD_KEY_LIMIT}), so nothing was sent to it and nothing was held. Next: shorten the endpoint id or the machine id, then try again.")


def hold_words(reason_code: str) -> str:
    """Plain words for a hold's reason; an unknown code is still shown (bounded) rather than hidden."""
    return {
        "MODEL_CHANGED_DURING_WORK": "the model server no longer looked like the one that was qualified when an attempt ended",
        "MODEL_CHANGED_DURING_ATTEMPT": "the model changed during this work",
        "MODEL_IDENTITY_UNCONFIRMED": "the model server's identity could not be confirmed",
        "MODEL_CHANGE_DETECTED": "the model server's identity changed",
        "PREPARING_CHANGE": "a person is preparing to change the model on it",
    }.get(reason_code, "a hold was set on it")


def active_hold(connection: Any, endpoint_id: str) -> dict[str, Any] | None:
    """The endpoint's active hold row, else None.  A table or row that cannot be read is an error, never 'not held' (the caller fails closed)."""
    row = connection.execute("SELECT * FROM endpoint_holds WHERE endpoint_id=? AND released_at IS NULL", (endpoint_id,)).fetchone()
    return None if row is None else {key: row[key] for key in row.keys()}


def is_remote(machine_id: str | None) -> bool:
    return bool(machine_id) and machine_id != LOCAL_MACHINE


def machine_hold_key(endpoint_id: str, machine_id: str) -> str:
    """The hold key of one machine's use of an endpoint: ``<endpoint_id>@<machine_id>``.  Raises :class:`MachineHoldKeyTooLong` rather than shorten it."""
    key = f"{endpoint_id}@{machine_id}"
    if len(key) > HOLD_KEY_LIMIT:
        raise MachineHoldKeyTooLong(endpoint_id, machine_id)
    return key


def refuse_if_held(connection: Any, endpoint_id: str, machine_id: str | None = None) -> None:
    """Raise :class:`EndpointHeld` while the endpoint is held (called inside the dispatch transaction, before anything is created).

    For a remote ``machine_id`` it refuses on the plain endpoint hold (which covers every machine) and on that machine's own hold.  The local path (no machine, or ``local``) is unchanged."""
    hold = active_hold(connection, endpoint_id)
    if hold is not None:
        raise EndpointHeld(endpoint_id, str(hold["reason_code"]))
    if is_remote(machine_id):
        machine_hold = active_hold(connection, machine_hold_key(endpoint_id, str(machine_id)))
        if machine_hold is not None:
            raise EndpointHeld(endpoint_id, str(machine_hold["reason_code"]), machine_id=str(machine_id))


def _detail(detail: dict[str, Any] | None) -> str:
    return json.dumps(detail or {}, sort_keys=True, separators=(",", ":"))


def set_hold(connection: Any, endpoint_id: str, *, reason_code: str, source: str, actor: str, at: str, detail: dict[str, Any] | None = None) -> bool:
    """Hold the endpoint (inside the caller's transaction).  Returns False and writes nothing when it is already held, so a repeat adds no event."""
    if source not in SOURCES:
        raise ConductorError(f"unknown hold source {source!r}")
    if active_hold(connection, endpoint_id) is not None:
        return False
    connection.execute(
        """INSERT INTO endpoint_holds(endpoint_id,reason_code,source,set_at,set_by,released_at,released_by) VALUES(?,?,?,?,?,NULL,NULL)
           ON CONFLICT(endpoint_id) DO UPDATE SET reason_code=excluded.reason_code,source=excluded.source,set_at=excluded.set_at,set_by=excluded.set_by,released_at=NULL,released_by=NULL""",
        (endpoint_id, reason_code, source, at, actor))
    connection.execute("INSERT INTO endpoint_hold_events(endpoint_id,event,reason_code,source,actor,detail_json,occurred_at) VALUES(?,?,?,?,?,?,?)",
                       (endpoint_id, "SET", reason_code, source, actor, _detail(detail), at))
    return True


def release_hold(connection: Any, endpoint_id: str, *, actor: str, at: str, detail: dict[str, Any] | None = None) -> bool:
    """Release the active hold (inside the caller's transaction).  False when there is none."""
    hold = active_hold(connection, endpoint_id)
    if hold is None:
        return False
    connection.execute("UPDATE endpoint_holds SET released_at=?,released_by=? WHERE endpoint_id=? AND released_at IS NULL", (at, actor, endpoint_id))
    connection.execute("INSERT INTO endpoint_hold_events(endpoint_id,event,reason_code,source,actor,detail_json,occurred_at) VALUES(?,?,?,?,?,?,?)",
                       (endpoint_id, "RELEASED", hold["reason_code"], "person", actor, _detail(detail), at))
    return True


def insert_pending_end_check(connection: Any, attempt_id: str, *, at: str) -> None:
    """The attempt's PENDING end-check row, written in the transaction that records its qualification (fail closed by the absence of a positive result)."""
    connection.execute("INSERT INTO attempt_end_checks(attempt_id,outcome,observed_json,created_at,settled_at) VALUES(?,?,NULL,?,NULL)", (attempt_id, "PENDING", at))


def end_check_outcome(connection: Any, attempt_id: str) -> str | None:
    """The attempt's end-check outcome, or None when it has no row (it was dispatched before schema 81)."""
    row = connection.execute("SELECT outcome FROM attempt_end_checks WHERE attempt_id=?", (attempt_id,)).fetchone()
    return None if row is None else str(row["outcome"])


def differing_fields(manifest_endpoint: dict[str, Any], observed: dict[str, Any], *, build_observed: bool = True) -> list[str]:
    """The NAMES of the identity fields where the observation differs from the Fleet manifest endpoint (values are never returned).

    Only the parts the observation actually has are compared: a declared-sources-only observation of an endpoint that declares no harness or configuration source has no such part, and that is
    not a difference.  The manifest endpoint keeps the served model under ``model`` and the other parts under the names in ``COMPARED_FIELDS``."""
    names: list[str] = []
    for name in COMPARED_FIELDS:
        if name not in observed or (name == "build" and not build_observed):
            continue
        if manifest_endpoint.get("model" if name == "served_model_id" else name) != observed[name]:
            names.append(name)
    return names
