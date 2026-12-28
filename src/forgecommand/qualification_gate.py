"""One rule for "does this capability hold a valid qualification right now?" (D-013).

Authority is the ACTIVE Fleet epoch (the newest ``fleet_activation_events`` row, which must be ``ACTIVATED``) and the
qualification snapshot that epoch was activated with.  A capability is qualified for one role when

* the configured endpoint exactly matches the Fleet manifest endpoint (provider, model, build, catalog, config, harness,
  resource profile);
* a snapshot record names that capability/endpoint/identity, contains the role, and is AVAILABLE now (PASS, observed,
  unexpired, not revoked or superseded, healthy telemetry) and has not been overtaken by a later FAIL for the same
  capability/roles/suite;
* the record's ``kind`` is at least the policy minimum; and
* the record is bound to the RUNNING controller build (a record without a build, or with another one, is stale).

Both the EnvironmentSpec eligibility decision and plain dispatch use these helpers so there is a single rule.  Everything is
read-only on a caller-supplied connection (so the caller's snapshot pins every read) and fails closed: any unknown, corrupt, or
missing fact is "not qualified" with an UPPER_SNAKE reason code, never an exception the caller could mistake for success.
"""
from __future__ import annotations

import json
import shlex
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from . import carried_source, operator_commands as oc
from .config import MachineServiceSource, Settings
from .environment_contracts import (FleetManifest, _agent_tool, QualificationEvent, QualificationRecord, _time,
                                    validate_qualification_binding)
from .endpoint_hold import MODEL_CHANGED_DURING_WORK, MODEL_IDENTITY_UNCONFIRMED, end_check_outcome, insert_pending_end_check
from .errors import ConfigurationError
from .fleet_lifecycle import FleetLifecycle
from .profiles import OperatingPolicyRefusal
from .runtime.acp import RUNTIME_ADAPTER_ID
from .runtime.omp import adapter_ids_equal, capability_label, transport_adapter_id
from .qualification_suite import EXPIRY_WARNING_DAYS  # D-014: DEGRADED from this many days before a qualification expires

KIND_ORDER = {"QUICK": 0, "STANDARD": 1, "EXTENDED": 2}
DEFAULT_MIN_KIND = "QUICK"
DEFAULT_ROLE = "implementation"

# Reason codes (UPPER_SNAKE).  The first five are the environment path's existing codes.
NO_ACTIVE_FLEET_EPOCH = "NO_ACTIVE_FLEET_EPOCH"
FLEET_MANIFEST_MISMATCH = "FLEET_MANIFEST_MISMATCH"
CONFIGURED_ENDPOINT_NOT_IN_FLEET = "CONFIGURED_ENDPOINT_NOT_IN_FLEET"
RUNTIME_IDENTITY_MISMATCH = "RUNTIME_IDENTITY_MISMATCH"
NO_FRESH_EXACT_QUALIFICATION = "NO_FRESH_EXACT_QUALIFICATION"
QUALIFICATION_KIND_BELOW_MINIMUM = "QUALIFICATION_KIND_BELOW_MINIMUM"
QUALIFICATION_CONTROLLER_BUILD_MISMATCH = "QUALIFICATION_CONTROLLER_BUILD_MISMATCH"
CAPABILITY_ENDPOINT_UNCONFIGURED = "CAPABILITY_ENDPOINT_UNCONFIGURED"
ASSISTANT_ENDPOINT_REVIEW_ONLY = "ASSISTANT_ENDPOINT_REVIEW_ONLY"
AGENT_TOOL_UNRECORDED = "AGENT_TOOL_UNRECORDED"
AGENT_TOOL_ADAPTER_MISMATCH = "AGENT_TOOL_ADAPTER_MISMATCH"
AGENT_TOOL_COPY_MISSING = "AGENT_TOOL_COPY_MISSING"   # the store's own code (runtime/agent_tool_store.py)
QUALIFICATION_OK = "QUALIFIED"

# What an operator does about each reason; every dispatch refusal and operator-state line carries one of these.
_GENERIC_RUN_COMMAND = "forgecommand qualification run --activate, adding the model server's endpoint id (--endpoint), your name (--actor) and the reason (--reason)"
_NEXT_STEP_TEMPLATE = "requalify it: use Requalify on the Status page, or on the workstation run this (it qualifies and activates): {command}"
_GENERIC_MODEL_CHANGE_COMMAND = "forgecommand model change, adding the model server's endpoint id (--endpoint), your name (--actor) and the reason (--reason)"
_IDENTITY_STEP_TEMPLATE = ("the model server no longer matches the active Fleet, so the Status page offers no Requalify button for it; on the workstation "
                           "record the change and requalify it with: {command}")
_BELOW_MINIMUM_STEP = (
    "the built-in suite produces QUICK qualifications only, so requalifying cannot meet this policy minimum. To lower it, set the profile's "
    "min_qualification_kind to QUICK with `forgecommand policy set profile-option PROFILE --min-qualification-kind QUICK`. A stronger qualification "
    "from your own longer suite is the advanced path (fleet qualification guide, 'Requalify the Fleet')"
)
_EXPLANATION = {
    NO_ACTIVE_FLEET_EPOCH: "no Fleet has been activated, so no capability has a qualification the controller can trust",
    FLEET_MANIFEST_MISMATCH: "the active Fleet's manifest cannot be read back exactly",
    CONFIGURED_ENDPOINT_NOT_IN_FLEET: "the configured inference endpoint is not part of the active Fleet",
    RUNTIME_IDENTITY_MISMATCH: "the configured endpoint does not exactly match the active Fleet's endpoint identity (provider, model, build, catalog, config, harness, resource profile); legacy endpoints without that identity cannot be qualified",
    NO_FRESH_EXACT_QUALIFICATION: "the active Fleet has no current, exact, unrevoked PASS qualification for this capability and role (it may be missing, expired, revoked, superseded, or overtaken by a later FAIL)",
    QUALIFICATION_KIND_BELOW_MINIMUM: "the capability's qualification is of a lower kind than the policy minimum (min_qualification_kind)",
    QUALIFICATION_CONTROLLER_BUILD_MISMATCH: "the capability's qualification is not bound to the running controller build (it was recorded for an earlier release or without a build)",
    CAPABILITY_ENDPOINT_UNCONFIGURED: "the capability's inference endpoint is not configured",
    ASSISTANT_ENDPOINT_REVIEW_ONLY: "the endpoint is a review-only assistant endpoint and never runs implementation work",
    AGENT_TOOL_UNRECORDED: "the capability's qualification does not record which agent program it was run with, so the controller cannot tell whether the program that would do the work is the one that was tested; requalify it so the record names the program",
    AGENT_TOOL_ADAPTER_MISMATCH: "the capability's qualification names an agent program for a different runtime adapter than the one that would run the work, so it says nothing about that runtime; requalify the capability with the runtime it will use",
}


def dispatch_capability_id(settings: Settings, endpoint_id: str) -> str:
    """The worker capability a plain dispatch to ``endpoint_id`` uses: the configured transport's adapter name plus the endpoint."""
    return transport_adapter_id(settings.omp_execution_transport) + ":" + endpoint_id


def capability_endpoint(capability_id: str) -> str:
    """The endpoint id inside a capability id ("<adapter>:<endpoint>" or "<adapter>:<endpoint>@<machine>"); "" when none is named."""
    return capability_id.split(":", 1)[1].split("@", 1)[0] if ":" in capability_id else ""


def next_step(reason_code: str, *, command: str | None = None) -> str:
    """The operator's next step for a not-qualified reason; ``command`` is the ready-to-run guided command when the caller knows it."""
    if reason_code == QUALIFICATION_KIND_BELOW_MINIMUM:
        return _BELOW_MINIMUM_STEP
    if reason_code == RUNTIME_IDENTITY_MISMATCH:
        return _IDENTITY_STEP_TEMPLATE.format(command=command or _GENERIC_MODEL_CHANGE_COMMAND)
    return _NEXT_STEP_TEMPLATE.format(command=command or _GENERIC_RUN_COMMAND)


def explain(reason_code: str) -> str:
    return _EXPLANATION.get(reason_code, "the capability has no valid qualification")


@dataclass(frozen=True)
class QualificationVerdict:
    qualified: bool
    reason_code: str
    qualification_id: str | None = None
    qualification_digest: str | None = None
    fleet_id: str | None = None
    manifest_digest: str | None = None
    activation_event_id: str | None = None
    kind: str | None = None
    agent_tool: dict[str, str] | None = None     # FC-48a: the agent program the qualified record names (adapter_id, version, sha256), when it names one


@dataclass(frozen=True)
class ActiveFleet:
    activation: Any
    snapshot: dict[str, str]          # qualification_id -> payload digest, from the activation epoch
    manifest: FleetManifest

    @property
    def endpoints(self) -> dict[str, dict[str, Any]]:
        return {item["endpoint_id"]: item for item in self.manifest.envelope.payload["endpoints"]}

    @property
    def binding(self) -> dict[str, Any]:
        a = self.activation
        return {"fleet_id": str(a["fleet_id"]), "manifest_digest": str(a["manifest_digest"]), "activation_event_id": str(a["event_id"]),
                "activation_event_digest": str(a["payload_sha256"]), "activation_epoch": int(a["sequence_id"])}


def load_active_fleet(connection: Any) -> tuple[ActiveFleet | None, str | None]:
    """(active Fleet, None) or (None, reason code).  Unknown or corrupt epoch evidence is never an active Fleet."""
    activation = connection.execute("SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
    if activation is None or activation["event_type"] != "ACTIVATED":
        return None, NO_ACTIVE_FLEET_EPOCH
    try:
        payload = FleetLifecycle._activation_row_valid(activation)
        row = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (activation["fleet_id"], activation["manifest_digest"])).fetchone()
        if row is None:
            return None, FLEET_MANIFEST_MISMATCH
        manifest = FleetManifest.from_object({"schema_version": row["schema_version"], "object_id": row["fleet_id"], "payload": json.loads(str(row["payload_json"])), "payload_sha256": row["payload_sha256"]})
        snapshot = {str(ref["qualification_id"]): str(ref["payload_sha256"]) for ref in payload["qualification_snapshot"]}
    except (ConfigurationError, KeyError, TypeError, json.JSONDecodeError):
        return None, FLEET_MANIFEST_MISMATCH
    return ActiveFleet(activation, snapshot, manifest), None


def active_fleet_suite_note(connection: Any) -> str | None:
    """A plain note (never a warning) when the active Fleet requires an older built-in suite version that this release still runs (F-075); ``None`` otherwise or when unreadable."""
    from . import qualification_suite as suite
    try:
        fleet, _reason = load_active_fleet(connection)
        if fleet is None:
            return None
        versions = {str(item["suite_version"]) for item in fleet.manifest.envelope.payload["activation_policy"]["required_suites"] if item["suite_id"] == suite.SUITE_ID}
        older = sorted(version for version in versions if suite.is_supported_version(version) and version != suite.SUITE_VERSION)
        return suite.newer_suite_note(older[0]) if older else None
    except Exception:  # noqa: BLE001 - an unreadable Fleet adds no note; the qualification rows already say what is wrong
        return None


def endpoint_identity_matches(configured: Any, endpoint: dict[str, Any]) -> bool:
    """The configured endpoint exactly equals the Fleet manifest endpoint; a legacy endpoint (no identity) never matches.

    The identity is provider, served model id, model identity, build, catalog, configuration and harness digests, and resource profile.  An endpoint that sets ``accepts_images`` (FC-32.4)
    is also bound to its address: pictures are sent to that address, so a verdict earned at another address does not carry over (the manifest endpoint's ``url`` must equal the configured one)."""
    try:
        identity = configured.environment_identity()
    except ConfigurationError:
        return False
    if getattr(configured, "accepts_images", False) is True and str(endpoint.get("url", "")).rstrip("/") != str(configured.url).rstrip("/"):
        return False
    return bool(endpoint["provider"] == identity["provider"] and endpoint["model"] == configured.served_model_id
                and configured.model_identity == endpoint["provider"] + "/" + endpoint["model"] and endpoint["build"] == identity["build"]
                and endpoint["catalog_digest"] == identity["catalog_digest"] and endpoint["config_digest"] == identity["config_digest"]
                and endpoint["harness_digest"] == identity["harness_digest"] and endpoint["resource_profile"] == identity["resource_profile"])


def record_from_connection(connection: Any, qualification_id: str, digest: str) -> QualificationRecord | None:
    row = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (qualification_id, digest)).fetchone()
    if row is None:
        return None
    return QualificationRecord.from_object({"schema_version": row["schema_version"], "object_id": row["qualification_id"],
                                            "payload": json.loads(str(row["payload_json"])), "payload_sha256": row["payload_sha256"]})


def record_agent_tool(record: QualificationRecord) -> dict[str, str] | None:
    """The agent program a record names (a copy), or None when it names none."""
    tool = record.envelope.payload.get("agent_tool")
    return None if tool is None else dict(tool)


def runtime_adapter_of(capability_id: str) -> str:
    """The runtime adapter a dispatch capability id (``<adapter>:<endpoint>[@machine]``) belongs to."""
    return capability_id.split(":", 1)[0]


def _later_fail(connection: Any, record: QualificationRecord, *, now: datetime, role: str | None = None) -> bool:
    """A FAIL observed after this record, for the same manifest/capability/suite and sharing a role with it, overtakes it for the shared roles; see ``carried_source.later_fail``
    (shared so a carried record's source is judged by the same rule).  ``role`` None means the caller cannot name the role: any overlap overtakes (fail closed)."""
    return carried_source.later_fail(carried_source.connection_query(connection), record, now=now, role=role)


def record_usable_on_connection(connection: Any, record: QualificationRecord, manifest: FleetManifest, current: datetime, *, role: str | None = None) -> bool:
    """``role`` (QF-6f) is the role being judged: another role of the same record stays usable when a later FAIL names only this one.  With none, any overlap refuses."""
    try:
        validate_qualification_binding(record, manifest)
        rows = connection.execute("SELECT * FROM qualification_events WHERE record_id=? ORDER BY sequence_id", (record.envelope.object_id,))
        events = [QualificationEvent.from_object({"schema_version": row["schema_version"], "object_id": row["event_id"], "payload": json.loads(str(row["payload_json"])), "payload_sha256": row["payload_sha256"]}) for row in rows]
        return carried_source.availability(carried_source.connection_query(connection), record, manifest, events, now=current) == "AVAILABLE" and not _later_fail(connection, record, now=current, role=role)
    except (ConfigurationError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False


CONTROLLER_MACHINE = "controller"   # the machine key of a model whose agent runs on this controller's machine (FC-48f3)


def endpoint_machine(settings: Settings, endpoint_id: str) -> str:
    """The machine an endpoint's agent runs on: the enrolled worker machine whose service serves it, else this controller.

    An endpoint with no telemetry source configured is also "controller": the machine cannot be told, so the controller's own store check applies (fail closed)."""
    source = settings.telemetry_source(endpoint_id)
    return source.machine if isinstance(source, MachineServiceSource) else CONTROLLER_MACHINE


def valid_agent_tool_triple(tool: Any, adapter_id: str) -> bool:
    """FC-48f4: a record's ``agent_tool`` is a well-formed (adapter_id, version, sha256) triple for ``adapter_id``.  The shape is the QualificationRecord contract's own
    (``environment_contracts._agent_tool``: exactly the three keys, a non-empty version, sha256 64 lowercase hex), so a record the ledger accepted always passes it."""
    try:
        return isinstance(tool, dict) and tool.get("adapter_id") == adapter_id and _agent_tool(tool) is not None
    except ConfigurationError:
        return False


def record_dispatch_grade(connection: Any, record: QualificationRecord, manifest: FleetManifest, now: datetime, *, controller_build: str,
                          runtime_adapter: str | None, store_lookup: Callable[[str], Any] | None, on_worker: bool = False) -> str | None:
    """FC-48f1: None when dispatch would accept this one record, else the reason code (the same codes ``exact_qualification`` and the agent tool store use).

    Dispatch accepts a record only if it is usable on the connection (binding, availability, no later FAIL for the same tool), is bound to the running
    ``controller_build``, and, for the ACP runtime, names an agent program for that adapter whose stored copy is still intact (``store_lookup`` raises
    AGENT_TOOL_COPY_* otherwise).  Fleet activation and agent tool counting use this so they never accept a record dispatch would refuse.
    FC-48f4: ``on_worker`` is True when the record's endpoint runs on an enrolled worker machine (``endpoint_machine``).  Machines may hold different bytes, so such a
    record is dispatch-grade on a valid triple without a lookup in the controller's store; the worker itself refuses bytes it lacks.  False (the default, and the answer
    whenever the machine cannot be told) keeps the controller's store check.
    Policy kind minimums are per task and are not part of it."""
    if not record_usable_on_connection(connection, record, manifest, now):
        return NO_FRESH_EXACT_QUALIFICATION
    payload = record.envelope.payload
    if payload.get("controller_build") != controller_build:
        return QUALIFICATION_CONTROLLER_BUILD_MISMATCH
    if runtime_adapter is None:
        return None
    tool = payload.get("agent_tool")
    acp = runtime_adapter == RUNTIME_ADAPTER_ID
    if not isinstance(tool, dict):      # absent, or not a triple at all
        return AGENT_TOOL_UNRECORDED if acp else None
    if not adapter_ids_equal(tool.get("adapter_id"), runtime_adapter):
        return AGENT_TOOL_ADAPTER_MISMATCH
    if acp and on_worker:
        return None if valid_agent_tool_triple(tool, runtime_adapter) else AGENT_TOOL_UNRECORDED
    if acp:
        if store_lookup is None:
            return AGENT_TOOL_COPY_MISSING
        try:
            store_lookup(str(tool.get("sha256", "")))
        except Exception as exc:  # noqa: BLE001 - fail closed; the store's own refusal code is the reason
            return str(getattr(exc, "code", AGENT_TOOL_COPY_MISSING))
    return None


def record_identity_matches(payload: dict[str, Any], endpoint: dict[str, Any], *, role: str) -> bool:
    """The one identity test for a qualification record against a manifest endpoint entry: capability, endpoint, provider, build, catalog, configuration, harness
    and resource profile all equal, and ``role`` among the record's roles.  ``exact_qualification`` (dispatch) and ``kept_roles`` (qualification run) both use it."""
    try:
        return bool(payload["capability_id"] == endpoint["capability_id"] and payload["endpoint_id"] == endpoint["endpoint_id"] and payload["provider"] == endpoint["provider"]
                    and payload["build"] == endpoint["build"] and payload["catalog_digest"] == endpoint["catalog_digest"] and payload["config_digest"] == endpoint["config_digest"]
                    and payload["harness_digest"] == endpoint["harness_digest"] and payload["resource_profile"] == endpoint["resource_profile"] and role in payload["roles"])
    except (KeyError, TypeError):
        return False


def kept_roles(connection: Any, manifest: FleetManifest, endpoint: dict[str, Any], roles: list[str], *, now: datetime, min_kind: str, controller_build: str,
               runtime_adapter: str | None, store_lookup: Callable[[str], Any] | None, on_worker: bool = False, suite_version: str | None = None) -> dict[str, str]:
    """FC-QUAL-FAST QF-3: {role: qualification id} for each of ``roles`` that already holds a dispatch-grade PASS record bound to this manifest, so a run need not repeat it.

    A record counts only when its identity equals the manifest endpoint's (``record_identity_matches``), it is a PASS of at least ``min_kind`` (and of ``suite_version``
    when given), and ``record_dispatch_grade`` accepts it (usable on the connection, the controller build, the agent tool copy).  Active or not does not matter; the records
    are the ones bound to this manifest.  The newest observation wins.  Any error means nothing is kept (fail closed: the roles run)."""
    if min_kind not in KIND_ORDER:
        return {}
    try:
        rows = connection.execute("SELECT qualification_id, payload_sha256 FROM qualification_records WHERE manifest_digest=? ORDER BY sequence_id", (manifest.digest,)).fetchall()
        best: dict[str, QualificationRecord] = {}
        for row in rows:
            try:
                record = record_from_connection(connection, str(row[0]), str(row[1]))
                if record is None:
                    continue
                q = record.envelope.payload
                if q.get("result") != "PASS" or KIND_ORDER.get(q.get("kind"), -1) < KIND_ORDER[min_kind] or (suite_version is not None and q.get("suite_version") != suite_version):
                    continue
                wanted = [role for role in roles if record_identity_matches(q, endpoint, role=role)]
                if not wanted or record_dispatch_grade(connection, record, manifest, now, controller_build=controller_build, runtime_adapter=runtime_adapter,
                                                       store_lookup=store_lookup, on_worker=on_worker) is not None:
                    continue
                for role in wanted:
                    held = best.get(role)
                    if held is None or (str(q["observed_at"]), record.envelope.object_id) > (str(held.envelope.payload["observed_at"]), held.envelope.object_id):
                        best[role] = record
            except (ConfigurationError, KeyError, TypeError, ValueError, json.JSONDecodeError):
                continue
        return {role: record.envelope.object_id for role, record in best.items()}
    except Exception:  # noqa: BLE001 - fail closed: an unreadable ledger keeps nothing
        return {}


def exact_qualification(connection: Any, fleet: ActiveFleet, endpoint: dict[str, Any], *, role: str, now: datetime,
                        min_kind: str, controller_build: str, runtime_adapter: str | None = None) -> tuple[QualificationRecord | None, str]:
    """The best acceptable record for one Fleet endpoint and role, or (None, reason code).  Lowest object id wins, as before.

    ``runtime_adapter`` (FC-48a) is the runtime adapter of the capability being dispatched, when the caller knows it.  For the ACP runtime a record must name
    the agent program it was run with (``AGENT_TOOL_UNRECORDED`` otherwise), and a record that names a program for another adapter is refused
    (``AGENT_TOOL_ADAPTER_MISMATCH``).  Without it, or for any other adapter, records are judged as before."""
    if min_kind not in KIND_ORDER:
        return None, NO_FRESH_EXACT_QUALIFICATION
    usable: list[QualificationRecord] = []
    for qualification_id, digest in fleet.snapshot.items():
        try:
            record = record_from_connection(connection, qualification_id, digest)
        except (ConfigurationError, KeyError, TypeError, json.JSONDecodeError):
            continue
        if record is None:
            continue
        if record_identity_matches(record.envelope.payload, endpoint, role=role) and record_usable_on_connection(connection, record, fleet.manifest, now, role=role):
            usable.append(record)
    if not usable:
        return None, NO_FRESH_EXACT_QUALIFICATION
    bound = [item for item in usable if item.envelope.payload.get("controller_build") == controller_build]
    if not bound:
        return None, QUALIFICATION_CONTROLLER_BUILD_MISMATCH
    adequate = [item for item in bound if KIND_ORDER[item.envelope.payload["kind"]] >= KIND_ORDER[min_kind]]
    if not adequate:
        return None, QUALIFICATION_KIND_BELOW_MINIMUM
    if runtime_adapter is not None:
        unrecorded = runtime_adapter == RUNTIME_ADAPTER_ID     # only the ACP runtime requires the record to name its program
        matching = [item for item in adequate if (tool := item.envelope.payload.get("agent_tool")) is not None and adapter_ids_equal(tool["adapter_id"], runtime_adapter)]
        other = [item for item in adequate if item.envelope.payload.get("agent_tool") is None]
        adequate = matching if unrecorded else matching + other
        if not adequate:
            return None, AGENT_TOOL_UNRECORDED if unrecorded and other else AGENT_TOOL_ADAPTER_MISMATCH
    return sorted(adequate, key=lambda item: item.envelope.object_id)[0], QUALIFICATION_OK


def qualified_capability(connection: Any, settings: Settings, *, endpoint_id: str, capability_id: str, role: str, now: datetime,
                         min_kind: str = DEFAULT_MIN_KIND, controller_build: str) -> QualificationVerdict:
    """Is ``capability_id`` (served by configured endpoint ``endpoint_id``) validly qualified for ``role`` at ``now``?

    ``capability_id`` is the dispatch capability's identifier (kept for the caller's records); the Fleet's own capability
    identifier comes from the manifest endpoint the configured endpoint matches.  Never raises for missing or damaged
    evidence: that is simply "not qualified".
    """
    current = now.astimezone(UTC)
    try:
        fleet, reason = load_active_fleet(connection)
        if fleet is None:
            return QualificationVerdict(False, reason or NO_ACTIVE_FLEET_EPOCH)
        base = {"fleet_id": str(fleet.activation["fleet_id"]), "manifest_digest": str(fleet.activation["manifest_digest"]), "activation_event_id": str(fleet.activation["event_id"])}
        configured = next((item for item in settings.inference_endpoints if item.endpoint_id == endpoint_id), None)
        if configured is None:
            return QualificationVerdict(False, CAPABILITY_ENDPOINT_UNCONFIGURED, **base)
        endpoint = fleet.endpoints.get(endpoint_id)
        if endpoint is None:
            return QualificationVerdict(False, CONFIGURED_ENDPOINT_NOT_IN_FLEET, **base)
        if "assistant_endpoint" in endpoint:
            return QualificationVerdict(False, ASSISTANT_ENDPOINT_REVIEW_ONLY, **base)
        if not endpoint_identity_matches(configured, endpoint):
            return QualificationVerdict(False, RUNTIME_IDENTITY_MISMATCH, **base)
        record, reason = exact_qualification(connection, fleet, endpoint, role=role, now=current, min_kind=min_kind, controller_build=controller_build,
                                             runtime_adapter=runtime_adapter_of(capability_id))
        if record is None:
            return QualificationVerdict(False, reason, **base)
        return QualificationVerdict(True, QUALIFICATION_OK, record.envelope.object_id, record.digest, kind=str(record.envelope.payload["kind"]),
                                    agent_tool=record_agent_tool(record), **base)
    except Exception:  # noqa: BLE001 - fail closed: damaged or unreadable evidence is never "qualified"
        return QualificationVerdict(False, NO_FRESH_EXACT_QUALIFICATION)


def qualification_invalidation(connection: Any, qualification_id: str, qualification_digest: str, *, now: datetime | None = None, role: str | None = None) -> str | None:
    """Why a dispatch-time record can no longer be trusted (revoked, or overtaken by a later FAIL), else None.

    Expiry after dispatch is deliberately NOT an invalidation: the output was produced while the qualification was valid.
    A routine supersession by a PASS successor is not one either.  A record that cannot be read back is invalidated.
    QF-6f: a later FAIL overtakes the attempt only for the role it names, so ``role`` is the attempt's role; with none (not determinable) any overlap overtakes (fail closed).
    """
    current = (now or datetime.now(UTC)).astimezone(UTC)
    try:
        record = record_from_connection(connection, qualification_id, qualification_digest)
        if record is None:
            return "QUALIFICATION_RECORD_MISSING"
        for row in connection.execute("SELECT payload_json FROM qualification_events WHERE record_id=? AND record_payload_sha256=? ORDER BY sequence_id", (qualification_id, qualification_digest)):
            event = json.loads(str(row["payload_json"]))
            if _time(event["occurred_at"], "occurred_at") > current:
                continue
            if event["event_type"] == "REVOKED":
                return "QUALIFICATION_REVOKED"
            successor = connection.execute("SELECT payload_json FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (event["successor_record_id"], event["successor_payload_sha256"])).fetchone()
            if successor is None or json.loads(str(successor["payload_json"])).get("result") != "PASS":
                return "QUALIFICATION_SUPERSEDED_BY_NON_PASS"
        if _later_fail(connection, record, now=current, role=role):
            return "QUALIFICATION_OVERTAKEN_BY_FAIL"
    except Exception:  # noqa: BLE001 - fail closed
        return "QUALIFICATION_EVIDENCE_UNREADABLE"
    return None


# ----------------------------------------------------------- the per-attempt record (schema 42)
LEGACY_ATTEMPT_REASON = "LEGACY_ATTEMPT_NO_QUALIFICATION_RECORD"
TRUST_REASON_PREFIX = "unqualified_capability:"


def record_attempt_qualification(connection: Any, *, attempt_id: str, capability_id: str, verdict: QualificationVerdict, policy_required: bool,
                                 controller_build: str, recorded_at: str) -> None:
    """Append the attempt's one qualification row; call inside the transaction that inserts the attempt (never updated afterwards)."""
    connection.execute(
        """INSERT INTO attempt_qualifications(attempt_id,capability_id,status,reason_code,qualification_id,qualification_digest,kind,fleet_id,
                                              manifest_digest,activation_event_id,controller_build,policy_required,recorded_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (attempt_id, capability_id[:256], "QUALIFIED" if verdict.qualified else "UNQUALIFIED", verdict.reason_code, verdict.qualification_id if verdict.qualified else None,
         verdict.qualification_digest if verdict.qualified else None, verdict.kind if verdict.qualified else None, verdict.fleet_id if verdict.qualified else None,
         verdict.manifest_digest if verdict.qualified else None, verdict.activation_event_id if verdict.qualified else None, controller_build, int(policy_required), recorded_at))
    # FC-43c1: the attempt's end check starts PENDING in this same transaction, so output is untrusted until a positive result settles it.
    insert_pending_end_check(connection, attempt_id, at=recorded_at)


def attempt_qualification(connection: Any, attempt_id: str) -> dict[str, Any] | None:
    row = connection.execute("SELECT * FROM attempt_qualifications WHERE attempt_id=?", (attempt_id,)).fetchone()
    return None if row is None else {key: row[key] for key in row.keys()}


def attempt_role(connection: Any, attempt_id: str) -> str | None:
    """The model role an attempt ran as, or None when it cannot be told (callers then judge fail closed).

    Neither ``attempts`` nor ``attempt_qualifications`` stores it, so it is read as dispatch chose it: the task's plan node requirement's ``model_role``.  A controller-dispatched
    attempt (template 1.0) of a task with no plan node, or whose requirement names no role, ran as ``DEFAULT_ROLE`` (``Dispatcher._planned_role``).  Any other attempt with no
    explicit role, a missing attempt, or unreadable JSON gives None."""
    try:
        row = connection.execute("SELECT a.task_template_version AS template, p.capability_requirement_json AS requirement FROM attempts a "
                                 "LEFT JOIN plan_nodes p ON p.task_id=a.task_id WHERE a.attempt_id=?", (attempt_id,)).fetchone()
        if row is None:
            return None
        role = json.loads(row["requirement"]).get("model_role") if row["requirement"] is not None else None
        if isinstance(role, str) and role:
            return role
        return DEFAULT_ROLE if row["template"] == "1.0" else None
    except Exception:  # noqa: BLE001 - fail closed: an undeterminable role makes any overlapping FAIL overtake
        return None


def trust_refusal(connection: Any, attempt_id: str, *, now: datetime | None = None) -> str | None:
    """The trust invariant (D-013, not configurable): ``unqualified_capability:<reason>`` when this attempt's output must not be trusted.

    A missing row is a pre-schema-42 legacy attempt and is treated exactly as unqualified.  A QUALIFIED row stays trusted unless
    its record was revoked, superseded by a non-PASS record, or overtaken by a later FAIL since dispatch; expiry after dispatch
    does not matter.  Any evidence that cannot be read back is untrusted.  None means the invariant does not gate this attempt.
    """
    try:
        row = attempt_qualification(connection, attempt_id)
        if row is None:
            return TRUST_REASON_PREFIX + LEGACY_ATTEMPT_REASON
        if row["status"] != "QUALIFIED":
            return TRUST_REASON_PREFIX + str(row["reason_code"])
        outcome = end_check_outcome(connection, attempt_id)      # FC-43c1: no row predates schema 81 and is judged as before
        if outcome in ("PENDING", "UNCONFIRMED"):
            return TRUST_REASON_PREFIX + MODEL_IDENTITY_UNCONFIRMED
        if outcome == "CHANGED":
            return TRUST_REASON_PREFIX + MODEL_CHANGED_DURING_WORK
        invalid = qualification_invalidation(connection, str(row["qualification_id"]), str(row["qualification_digest"]), now=now, role=attempt_role(connection, attempt_id))
        return None if invalid is None else TRUST_REASON_PREFIX + invalid
    except Exception:  # noqa: BLE001 - fail closed
        return TRUST_REASON_PREFIX + "QUALIFICATION_EVIDENCE_UNREADABLE"


QUALIFIED_DISPATCH_CODE = "qualified_dispatch_required"


class QualifiedDispatchRefusal(OperatingPolicyRefusal):
    """``require_qualified_dispatch`` refused a dispatch before anything was created, claimed, or started (the task stays READY)."""

    def __init__(self, capability_id: str, verdict: QualificationVerdict, *, next_command: str | None = None) -> None:
        self.capability_id, self.verdict, self.next_command = capability_id, verdict, next_command
        super().__init__(
            QUALIFIED_DISPATCH_CODE,
            f"{QUALIFIED_DISPATCH_CODE}: endpoint {capability_label(capability_id)!r} has no valid qualification ({verdict.reason_code}: {explain(verdict.reason_code)}). "
            f"The policy requires qualified dispatch, so nothing was created, claimed, or started and the task stays ready. Next: {next_step(verdict.reason_code, command=next_command)}.",
        )

    def short_reason(self) -> str:
        """The bounded operator-state reason: capability, reason code, and the next step in about 300 characters."""
        if self.verdict.reason_code == QUALIFICATION_KIND_BELOW_MINIMUM:
            return (f"endpoint {capability_label(self.capability_id)} is not qualified ({self.verdict.reason_code}); the built-in suite gives QUICK only: "
                    "lower it: forgecommand policy set profile-option PROFILE --min-qualification-kind QUICK")
        endpoint = capability_endpoint(self.capability_id)
        if self.verdict.reason_code == RUNTIME_IDENTITY_MISMATCH:
            change = f"forgecommand model change --endpoint {shlex.quote(endpoint)} --actor {oc.suggested_actor()} --reason {shlex.quote('the model server changed')}" if endpoint else _GENERIC_MODEL_CHANGE_COMMAND
            return (f"endpoint {capability_label(self.capability_id)} is not qualified ({self.verdict.reason_code}); the model server changed: on the workstation run: {change}")
        short_command = f"forgecommand qualification run --endpoint {shlex.quote(endpoint)} --activate --actor {oc.suggested_actor()} --reason {shlex.quote('requalify the model server')}" if endpoint else _GENERIC_RUN_COMMAND
        return (f"endpoint {capability_label(self.capability_id)} is not qualified ({self.verdict.reason_code}); requalify it on the Status page or run: {short_command}")


# ------------------------------------------------------------------- operator state
def fleet_unusable_endpoints(connection: Any, settings: Settings, *, now: datetime, min_kind: str, build: str) -> dict[str, dict[str, Any]]:
    """Active-Fleet endpoints that are configured here and match the Fleet's identity but hold no usable qualification for one or more of
    their roles (F-053): {endpoint_id: {capability_id, model, roles: [...], reason, fleet_id}}.  Such a model is in the Fleet and healthy but the
    gate refuses every task for those roles, so it must never read as "everything is healthy".  Uses the dispatch gate's own check
    (``exact_qualification``); an endpoint the Fleet or the configuration does not name is not judged here.  Raises on unreadable evidence."""
    fleet, _reason = load_active_fleet(connection)
    if fleet is None:
        return {}
    found: dict[str, dict[str, Any]] = {}
    for endpoint in fleet.manifest.envelope.payload["endpoints"]:
        if "assistant_endpoint" in endpoint:
            continue
        configured = next((item for item in settings.inference_endpoints if item.endpoint_id == endpoint["endpoint_id"]), None)
        if configured is None or not endpoint_identity_matches(configured, endpoint):
            continue
        adapter = runtime_adapter_of(dispatch_capability_id(settings, configured.endpoint_id))
        missing: list[str] = []
        reasons: set[str] = set()
        for role in endpoint["roles"]:
            record, why = exact_qualification(connection, fleet, endpoint, role=str(role), now=now, min_kind=min_kind, controller_build=build,
                                                runtime_adapter=adapter)
            if record is None:
                missing.append(str(role))
                reasons.add(why)
        if missing:
            found[str(endpoint["endpoint_id"])] = {"capability_id": str(endpoint["capability_id"]), "model": str(endpoint["model"]), "roles": missing,
                                                   "reason": sorted(reasons)[0], "fleet_id": str(fleet.activation["fleet_id"])}
    return found


class _SettingsRows:
    """Lets the settings store read through an open read-only connection."""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def query(self, sql: str, parameters: tuple = (), *, connection: Any = None) -> list[Any]:
        return self._connection.execute(sql, parameters).fetchall()


def planner_unassigned(connection: Any, settings: Settings, *, now: datetime | None = None) -> list[str]:
    """The active-Fleet endpoints that hold a usable planner qualification while the planner job list is empty (the cause behind a NO_PLANNER refusal).

    Empty when a planner is assigned, when no Fleet is active, when no Fleet endpoint holds a usable planner qualification, or when the stored settings cannot be read
    (the other health facts report an unreadable state).  Read-only; ``status`` and ``doctor`` share it."""
    from .build_identity import controller_build
    from .connections import entries_of
    from .settings_store import SettingsStore
    current = (now or datetime.now(UTC)).astimezone(UTC)
    try:
        record = SettingsStore(_SettingsRows(connection)).current()
        if not record.readable or entries_of(record.assignments, "planner"):
            return []
        fleet, _reason = load_active_fleet(connection)
        if fleet is None:
            return []
        found: list[str] = []
        for endpoint_id, endpoint in sorted(fleet.endpoints.items()):
            if "planner" not in endpoint.get("roles", []) or "assistant_endpoint" in endpoint:
                continue
            verdict, _why = exact_qualification(connection, fleet, endpoint, role="planner", now=current, min_kind=DEFAULT_MIN_KIND, controller_build=controller_build(),
                                                runtime_adapter=runtime_adapter_of(dispatch_capability_id(settings, endpoint_id)))
            if verdict is not None:
                found.append(endpoint_id)
        return found
    except Exception:  # noqa: BLE001 - an unreadable answer adds no item here; the other facts report unreadable state
        return []


def qualification_health(connection: Any, settings: Settings, policies_body: dict[str, Any], *, now: datetime | None = None) -> tuple[str, dict[str, Any]]:
    """The operator-state ``qualification`` fact on ONE read snapshot: (value, detail).

    ``qualified`` / ``unqualified``: some repository's effective policy requires qualified dispatch, and the configured primary (and
    each non-optional environment-eligible) endpoint does / does not hold a valid qualification.  ``not_required`` /
    ``not_required_unqualified``: no repository requires it, so dispatch is not gated (unqualified output is still always human
    reviewed).  ``unknown``: the policy or evidence could not be read.
    """
    from .build_identity import controller_build
    from .profiles import effective_policy_for
    current = (now or datetime.now(UTC)).astimezone(UTC)
    try:
        required, min_kind, registered = False, DEFAULT_MIN_KIND, 0
        for row in connection.execute("SELECT repository_id,policy_profile FROM repositories ORDER BY repository_id"):
            registered += 1
            effective = effective_policy_for(policies_body, str(row["policy_profile"]))
            flag, kind = effective.qualification_requirement()
            if flag:
                required, min_kind = True, max(min_kind, kind, key=KIND_ORDER.__getitem__)
        build = controller_build()
        targets = [item for item in settings.inference_endpoints if item.endpoint_id == settings.inference_primary_endpoint_id or (item.environment_eligible and not item.optional)]
        unqualified = {}
        for item in targets:
            capability_id = dispatch_capability_id(settings, item.endpoint_id)
            verdict = qualified_capability(connection, settings, endpoint_id=item.endpoint_id, capability_id=capability_id, role=DEFAULT_ROLE,
                                           now=current, min_kind=min_kind, controller_build=build)
            if not verdict.qualified:
                unqualified[capability_id] = verdict.reason_code
        # F-053: every role of every active-Fleet endpoint, not only the default role of the primary one.
        unusable = fleet_unusable_endpoints(connection, settings, now=current, min_kind=min_kind, build=build)
        problem = bool(unqualified or unusable)
        value = ("unqualified" if problem else "qualified") if required else ("not_required_unqualified" if problem else "not_required")
        detail: dict[str, Any] = {"unqualified": unqualified, "min_kind": min_kind, "unusable": unusable, "repositories": registered}      # (M12: "no repository registered yet" instead of "not gated")
        if value == "qualified":
            # D-014: positive visibility (capability, kind, roles, expiry) and a warning window before expiry.
            summaries = {dispatch_capability_id(settings, item.endpoint_id): summary for item in targets
                         if (summary := _qualified_summary(connection, item.endpoint_id, now=current, min_kind=min_kind, build=build,
                                                runtime_adapter=runtime_adapter_of(dispatch_capability_id(settings, item.endpoint_id)))) is not None}
            detail["qualified"] = summaries
            soon = {capability: summary for capability, summary in summaries.items() if _time(summary["expires_at"], "expires_at") - current <= timedelta(days=EXPIRY_WARNING_DAYS)}
            detail["expiring"] = soon
            if soon:
                value = "qualified_expiring"
        # F-054: ready-to-run commands (real endpoint, Fleet, service unit, actor and reason) for every endpoint that may need one.
        wanted = {item.endpoint_id for item in targets} | set(unusable) | {str(info["endpoint_id"]) for info in detail.get("expiring", {}).values()}
        fleet, _why = load_active_fleet(connection)
        fleet_id = None if fleet is None else str(fleet.activation["fleet_id"])
        detail["commands"] = {endpoint_id: oc.qualification_run_command(settings, endpoint_id, fleet_id) for endpoint_id in sorted(wanted)}
        return value, detail
    except Exception:  # noqa: BLE001 - unknown is never healthy
        return "unknown", {}


def _qualified_summary(connection: Any, endpoint_id: str, *, now: datetime, min_kind: str, build: str, runtime_adapter: str | None = None) -> dict[str, Any] | None:
    """What currently qualifies one endpoint: the weakest kind, every role holding a valid record, and the earliest expiry among them."""
    fleet, _reason = load_active_fleet(connection)
    endpoint = None if fleet is None else fleet.endpoints.get(endpoint_id)
    if fleet is None or endpoint is None:
        return None
    roles: list[str] = []
    kinds: list[str] = []
    expiries: list[datetime] = []
    for role in endpoint["roles"]:
        record, _why = exact_qualification(connection, fleet, endpoint, role=role, now=now, min_kind=min_kind, controller_build=build,
                                       runtime_adapter=runtime_adapter)
        if record is not None:
            roles.append(role)
            kinds.append(str(record.envelope.payload["kind"]))
            expiries.append(_time(record.envelope.payload["expires_at"], "expires_at"))
    if not roles:
        return None
    return {"kind": min(kinds, key=KIND_ORDER.__getitem__), "roles": roles, "expires_at": min(expiries).isoformat(timespec="seconds"),
            "endpoint_id": endpoint_id, "fleet_id": str(fleet.activation["fleet_id"])}
