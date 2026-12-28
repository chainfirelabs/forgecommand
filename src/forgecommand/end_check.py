"""FC-43b1: the check at the end of an attempt, when its result arrives.

Dispatch writes a PENDING end-check row for a qualified attempt (``endpoint_hold.insert_pending_end_check``) and the trust rule refuses output while it is PENDING.  When the attempt's result
arrives, this module reads the inference endpoint the attempt ran on, **outside any transaction**, and decides MATCH, CHANGED or UNCONFIRMED against the manifest endpoint of the Fleet the
attempt was qualified against.  The caller then settles the row in the same transaction that records the result (``settle``: a compare-and-set from PENDING, so a replay or a duplicate settles
once).

Only the identity sources the endpoint declares are read (``declared_only``): a source it does not declare is "not declared", not a problem, so a catalog-only endpoint can settle MATCH.  A
source it declares that cannot be read leaves the answer UNCONFIRMED.  Only the parts that were actually observed are compared; the comparison is the same one ``fleet.release_hold`` uses.

Everything an observation returns is untrusted evidence: it is compared as digests and identifiers and recorded as digests only.  A swap that is undone before the check (swap and restore inside one
attempt) cannot be seen by a single end-of-attempt reading; that limit is stated and pinned in ``tests/test_fc43_end_check.py``.

Words used for people: "the model changed during this work" and "the model could not be confirmed at the end of this work".

FC-43g2: an attempt that ran on a remote machine (its capacity claim names a machine other than ``local``) is never observed by the controller, because the controller's own server for that
endpoint says nothing about the machine's.  Its end check reads the identity the machine's worker sent with its finish and the controller stored (``remote_identity``): the served model and the
catalog digest are compared with the Fleet manifest endpoint, the harness, configuration and build with the machine's baseline (recorded when its test job passed) and are "not compared" when the
machine has none.  An identity that is absent, malformed, not from this attempt's finished job, or not complete is UNCONFIRMED ("the machine did not say which model it served at the end of this
work").  A mismatch holds ``<endpoint_id>@<machine_id>`` only, so the local server and other machines keep working.  If that key would not fit, the check is UNCONFIRMED and nothing is held (never
a shortened key).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from . import model_change as mc
from .config import Settings
from .database import Database
from . import remote_identity
from .endpoint_hold import LOCAL_MACHINE, MachineHoldKeyTooLong, differing_fields, is_remote, machine_hold_key
from .environment_contracts import FleetManifest
from .errors import ConfigurationError
from .runtime.acp import RUNTIME_ADAPTER_ID as ACP_ADAPTER_ID
from .runtime.omp import ADAPTER_ID_SPELLINGS as PANE_ADAPTER_SPELLINGS

MATCH, CHANGED, UNCONFIRMED = "MATCH", "CHANGED", "UNCONFIRMED"
CHANGED_EVENT = "MODEL_CHANGED_DURING_ATTEMPT"
UNCONFIRMED_EVENT = "MODEL_UNCONFIRMED_AT_ATTEMPT_END"
CHANGED_WORDS = "the model changed during this work"
UNCONFIRMED_WORDS = "the model could not be confirmed at the end of this work"
_DIGESTS = ("catalog_digest", "harness_digest", "config_digest")      # the only observed values ever recorded
_CAPABILITY = re.compile(r"^(?:{}):(.+)$".format("|".join(re.escape(item) for item in (ACP_ADAPTER_ID, *PANE_ADAPTER_SPELLINGS))))   # ECO-D-252: old pane ids still parse
MACHINE_DID_NOT_SAY = "the machine did not say which model it served at the end of this work"
KEY_TOO_LONG_WORDS = ("the model could not be confirmed at the end of this work: the endpoint and machine names are too long together to hold that machine's endpoint on its own, "
                      "so nothing was held. Shorten the endpoint id or the machine id")


@dataclass(frozen=True)
class EndCheck:
    """What the end check saw for one attempt (nothing here is a raw observed value, only names and digests)."""

    attempt_id: str
    endpoint_id: str
    fleet_id: str
    outcome: str                              # MATCH, CHANGED or UNCONFIRMED
    differing: tuple[str, ...] = ()           # names of the identity fields that differ (CHANGED)
    unreadable: tuple[str, ...] = ()          # names of the sources that could not be read (UNCONFIRMED)
    observed: tuple[tuple[str, str], ...] = ()   # (field, digest) pairs, digests only
    machine_id: str = LOCAL_MACHINE           # the machine the attempt ran on; anything but ``local`` was checked from what that machine's worker said
    not_compared: tuple[str, ...] = ()        # remote only: the parts left uncompared because the machine has no baseline for them
    reason: str = ""                          # remote only: the plain reason for UNCONFIRMED when it is not "could not read"

    def hold_key(self) -> str:
        """The key a CHANGED outcome holds: the endpoint id, or ``<endpoint_id>@<machine_id>`` for a remote machine (raises MachineHoldKeyTooLong rather than shorten it)."""
        return machine_hold_key(self.endpoint_id, self.machine_id) if is_remote(self.machine_id) else self.endpoint_id

    def observed_json(self) -> str:
        body: dict[str, Any] = {"observed": dict(self.observed), "compared_against_fleet": self.fleet_id, "differs_in": list(self.differing), "could_not_read": list(self.unreadable)}
        if is_remote(self.machine_id):
            body.update({"machine_id": self.machine_id, "not_compared": list(self.not_compared)})
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def words(self) -> str:
        """The plain reason, for the failure record and the event."""
        if self.outcome == UNCONFIRMED and self.reason:
            return self.reason
        if self.outcome == CHANGED:
            return f"{CHANGED_WORDS} (differs in: {', '.join(self.differing)})"
        parts = f" (could not read: {', '.join(self.unreadable)})" if self.unreadable else ""
        return f"{UNCONFIRMED_WORDS}{parts}"


def _attempt_machine(connection: Any, attempt_id: str) -> str:
    """The machine the attempt ran on: its capacity claim's machine, else the machine of its worker job, else the local one."""
    claim = connection.execute("SELECT machine_id FROM capability_claims WHERE attempt_id=? ORDER BY acquired_at DESC LIMIT 1", (attempt_id,)).fetchone()
    if claim is not None:
        return str(claim["machine_id"])
    job = connection.execute("SELECT machine_id FROM worker_jobs WHERE attempt_id=?", (attempt_id,)).fetchone()
    return LOCAL_MACHINE if job is None else str(job["machine_id"])


def _qualified_endpoint(connection: Any, attempt_id: str, machine_id: str = LOCAL_MACHINE) -> tuple[str, str, dict[str, Any]] | None:
    """(endpoint id, fleet id, manifest endpoint) the PENDING attempt was qualified against; ``None`` when the attempt has no PENDING row."""
    row = connection.execute(
        """SELECT q.capability_id,q.fleet_id,q.manifest_digest FROM attempt_end_checks e JOIN attempt_qualifications q ON q.attempt_id=e.attempt_id
           WHERE e.attempt_id=? AND e.outcome='PENDING' AND q.status='QUALIFIED'""", (attempt_id,)).fetchone()
    if row is None:
        return None
    fleet_id, capability_id = str(row["fleet_id"]), str(row["capability_id"])
    found = _CAPABILITY.fullmatch(capability_id)
    endpoint_id = found.group(1) if found else ""
    if is_remote(machine_id) and endpoint_id.endswith(f"@{machine_id}"):      # (a machine's capability is named ``<adapter>:<endpoint>@<machine>``; the endpoint is the part before it)
        endpoint_id = endpoint_id[:-len(machine_id) - 1]
    manifest = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (fleet_id, row["manifest_digest"])).fetchone()
    endpoints: dict[str, dict[str, Any]] = {}
    if manifest is not None:
        try:
            payload = FleetManifest.from_object({"schema_version": manifest["schema_version"], "object_id": manifest["fleet_id"], "payload": json.loads(str(manifest["payload_json"])),
                                                 "payload_sha256": manifest["payload_sha256"]}).envelope.payload
            endpoints = {str(item["endpoint_id"]): item for item in payload["endpoints"]}
        except (ConfigurationError, KeyError, TypeError, ValueError):
            endpoints = {}
    if not endpoint_id or endpoint_id not in endpoints:      # (an environment attempt names the Fleet's own capability id instead)
        endpoint_id = next((key for key, item in endpoints.items() if item.get("capability_id") == capability_id), endpoint_id)
    return endpoint_id, fleet_id, endpoints.get(endpoint_id, {})


def observe_end_check(db: Database, settings: Settings, attempt_id: str, seams: mc.Seams) -> EndCheck | None:
    """Observe the endpoint the attempt ran on and decide the outcome.  Call OUTSIDE any transaction.

    ``None`` when the attempt has no PENDING end-check row (a replay, an attempt that predates schema 81, or one that was never qualified): nothing is observed and nothing changes.
    A fact that cannot be established (the Fleet record, the configured endpoint, a declared source) is UNCONFIRMED, never a match."""
    with db.transaction(immediate=False) as connection:
        machine_id = _attempt_machine(connection, attempt_id)
        found = _qualified_endpoint(connection, attempt_id, machine_id)
        if found is not None and is_remote(machine_id):
            return _remote_end_check(connection, attempt_id, machine_id, *found)      # never observed here: the controller's own server says nothing about the machine's
    if found is None:
        return None
    endpoint_id, fleet_id, manifest_endpoint = found
    reading = observe_endpoint(settings, endpoint_id, manifest_endpoint, seams)
    return EndCheck(attempt_id, endpoint_id, fleet_id, reading.outcome, differing=reading.differing, unreadable=reading.unreadable, observed=reading.observed)


def _remote_end_check(connection: Any, attempt_id: str, machine_id: str, endpoint_id: str, fleet_id: str, manifest_endpoint: dict[str, Any]) -> EndCheck:
    """The end check of an attempt that ran on a remote machine, from the identity its worker sent with the finish (read inside the caller's transaction; nothing is observed).

    Served model and catalog digest are compared with the Fleet's manifest endpoint; harness, configuration and build with the machine's baseline, and "not compared" without one.  Absent,
    malformed, unbound or incomplete is UNCONFIRMED, never a match."""
    def unconfirmed(reason: str = "", unreadable: tuple[str, ...] = ()) -> EndCheck:
        return EndCheck(attempt_id, endpoint_id, fleet_id, UNCONFIRMED, unreadable=unreadable, machine_id=machine_id, reason=reason)

    try:
        machine_hold_key(endpoint_id, machine_id)
    except MachineHoldKeyTooLong:
        return unconfirmed(KEY_TOO_LONG_WORDS)
    if not manifest_endpoint:
        return unconfirmed(unreadable=("fleet record",))
    job = connection.execute("SELECT j.job_id,j.machine_id,j.dispatch_id,j.state,j.endpoint_name,a.dispatch_id attempt_dispatch FROM worker_jobs j JOIN attempts a ON a.attempt_id=j.attempt_id "
                             "WHERE j.attempt_id=?", (attempt_id,)).fetchone()
    bound = job is not None and job["machine_id"] == machine_id and job["state"] == "FINISHED" and job["dispatch_id"] == job["attempt_dispatch"]
    identity = remote_identity.stored_end_identity(connection, str(job["job_id"])) if bound else None
    if identity is None or not identity.get("served_model_id") or not identity.get("catalog_digest"):
        return unconfirmed(MACHINE_DID_NOT_SAY)
    observed = tuple((name, str(identity[name])) for name in _DIGESTS if name in identity)
    if identity.get("could_not_read"):
        return EndCheck(attempt_id, endpoint_id, fleet_id, UNCONFIRMED, unreadable=tuple(identity["could_not_read"]), observed=observed, machine_id=machine_id)
    differing, not_compared = remote_identity.compare_with_reference(connection, machine_id, str(job["endpoint_name"]), endpoint_id, manifest_endpoint, identity)
    return EndCheck(attempt_id, endpoint_id, fleet_id, CHANGED if differing else MATCH, differing=tuple(differing), observed=observed, machine_id=machine_id, not_compared=tuple(not_compared))


@dataclass(frozen=True)
class Reading:
    """What one live observation of an endpoint against a manifest endpoint showed (names and digests only)."""

    outcome: str                              # MATCH, CHANGED or UNCONFIRMED
    differing: tuple[str, ...] = ()
    unreadable: tuple[str, ...] = ()
    observed: tuple[tuple[str, str], ...] = ()


def observe_endpoint(settings: Settings, endpoint_id: str, manifest_endpoint: dict[str, Any], seams: mc.Seams) -> Reading:
    """Read the configured endpoint's declared identity sources and compare them with the Fleet's manifest endpoint.  Call OUTSIDE any transaction (it does network and file I/O).

    Shared by the end-of-attempt check and by dispatch (FC-43b3).  Any fact that cannot be established (an empty manifest endpoint, the configured endpoint, a declared source, any exception while
    reading an untrusted server) is UNCONFIRMED, never a match."""
    if not manifest_endpoint:
        return Reading(UNCONFIRMED, unreadable=("fleet record",))
    try:
        endpoint = settings.endpoint(endpoint_id)
    except ConfigurationError:
        return Reading(UNCONFIRMED, unreadable=("endpoint configuration",))
    try:
        observation = mc.observe(endpoint, mc.effective_sources(endpoint, {}), seams, policy=settings.inference_network_policy, declared_only=True)
    except Exception:  # noqa: BLE001 - whatever goes wrong while reading an untrusted server is "could not be confirmed"
        return Reading(UNCONFIRMED, unreadable=("endpoint",))
    if observation.identity is None:
        names = tuple(sorted({str(item["source"]) for item in observation.problems})) or ("identity sources",)
        return Reading(UNCONFIRMED, unreadable=names)
    observed = tuple((name, str(observation.identity[name])) for name in _DIGESTS if name in observation.identity)
    differing = differing_fields(manifest_endpoint, observation.identity, build_observed=observation.build_observed)
    return Reading(CHANGED if differing else MATCH, differing=tuple(differing), observed=observed)


def settle(connection: Any, check: EndCheck, *, at: str) -> bool:
    """Compare-and-set the attempt's end-check row from PENDING (inside the caller's transaction).  False when it was already settled: a replay or a duplicate settles once."""
    return bool(connection.execute("UPDATE attempt_end_checks SET outcome=?,observed_json=?,settled_at=? WHERE attempt_id=? AND outcome='PENDING'",
                                   (check.outcome, check.observed_json(), at, check.attempt_id)).rowcount)
