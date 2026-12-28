"""Machine registry: explicit machine intent, untrusted readiness evidence, and eligibility.

A ``MachineManifest`` is append-only operator intent.  Readiness observations are
append-only, untrusted evidence that goes stale; readiness is always a derived
projection and never authority.  The deterministic machine ``local`` always
exists and needs no manifest.  Nothing here contacts a network, starts a
process, or stores secret material (credential profiles are referenced by name).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from importlib.resources import files
from typing import Any, BinaryIO, Callable, Iterable, Mapping, Protocol

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .database import CURRENT_SCHEMA_VERSION, Database, read_only_connection
from .environment_contracts import Envelope, _exact, _id, _time, canonical_json_bytes
from .errors import ConductorError, ConfigurationError
from .result_transfer import ResultManifest

LOCAL_MACHINE_ID = "local"
MAX_OBSERVATION_WINDOW = timedelta(hours=24)
READINESS_CATEGORIES = ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL")
READINESS_OUTCOMES = ("READY", "NOT_READY", "UNKNOWN")
_SECRET_KEY_FRAGMENTS = ("token", "secret", "password", "passwd", "credential", "private", "apikey", "api_key")

REASON_CODES = (
    "machine_unknown", "machine_disabled", "machine_unreachable", "machine_readiness_stale",
    "runtime_adapter_missing", "repository_unavailable", "toolchain_missing:<name>",
    "network_zone_denied", "egress_denied", "credential_not_ready", "trust_below_required",
    "machine_capacity_exhausted",
)


def _vocabularies() -> dict[str, Any]:
    try:
        text = files(__package__).joinpath("contracts", "v1", "machine-vocabularies.json").read_text(encoding="utf-8")
        body = json.loads(text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError("machine vocabularies cannot be loaded") from exc
    if not isinstance(body, dict) or body.get("schema_version") != "1.0":
        raise ConfigurationError("machine vocabularies are malformed")
    return body


def _schema() -> dict[str, Any]:
    try:
        return json.loads(files(__package__).joinpath("schemas", "machine-manifest-v1.schema.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError("cannot load machine manifest schema") from exc


def _checked_name(value: str, name: str, forbidden: Iterable[str]) -> str:
    banned = set(forbidden)
    if any(part in banned for part in value.split("-")):
        raise ConfigurationError(f"{name} must not name a provider or model; machine manifests describe machines only")
    return value


def _timestamp(value: datetime | str) -> datetime:
    parsed = _time(value, "timestamp") if isinstance(value, str) else value
    if parsed.tzinfo is None:
        raise ConfigurationError("machine timestamps must include a timezone")
    return parsed.astimezone(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


@dataclass(frozen=True)
class MachineManifest:
    """Validated, enveloped, digest-addressed machine description (version 1.0)."""

    envelope: Envelope

    @classmethod
    def from_object(cls, value: Any) -> "MachineManifest":
        try:
            Draft202012Validator(_schema()).validate(value)
        except ValidationError as exc:
            location = ".".join(str(item) for item in exc.absolute_path) or "document"
            raise ConfigurationError(f"MachineManifest schema rejected {location}") from exc
        envelope = Envelope.from_object(value, kind="MachineManifest")
        payload = envelope.payload
        vocabulary = _vocabularies()
        forbidden = vocabulary["forbidden_name_tokens"]
        if _id(payload["machine_id"], "MachineManifest.machine_id") != envelope.object_id:
            raise ConfigurationError("MachineManifest identity is invalid")
        if envelope.object_id == LOCAL_MACHINE_ID:
            raise ConfigurationError("the machine ID 'local' is reserved for the controller host and cannot be imported")
        for field_name, vocab_key in (("os", "os"), ("arch", "arch"), ("trust_zone", "trust_zone"), ("network_zone", "network_zone"), ("egress_policy", "egress_policy")):
            if payload[field_name] not in vocabulary[vocab_key]:
                raise ConfigurationError(f"MachineManifest.{field_name} must be one of: {', '.join(vocabulary[vocab_key])}")
        profile = _exact(payload["runtime_profile"], {"transport", "endpoint_ref"}, "MachineManifest.runtime_profile")
        if profile["transport"] not in vocabulary["transport"]:
            raise ConfigurationError(f"MachineManifest.runtime_profile.transport must be one of: {', '.join(vocabulary['transport'])}")
        for list_name in ("runtime_adapter_ids", "credential_profiles", "capability_tags"):
            items = payload[list_name]
            if len(set(items)) != len(items):
                raise ConfigurationError(f"MachineManifest.{list_name} must not repeat an entry")
            for item in items:
                _checked_name(item, f"MachineManifest.{list_name}", forbidden)
        if len(set(payload["repository_ids"])) != len(payload["repository_ids"]):
            raise ConfigurationError("MachineManifest.repository_ids must not repeat an entry")
        names = [item["name"] for item in payload["toolchains"]]
        if len(set(names)) != len(names):
            raise ConfigurationError("MachineManifest.toolchains must not repeat a toolchain")
        for item in names:
            _checked_name(item, "MachineManifest.toolchains", forbidden)
        return cls(envelope)

    @property
    def digest(self) -> str:
        return self.envelope.payload_sha256

    @property
    def machine_id(self) -> str:
        return self.envelope.object_id


@dataclass(frozen=True)
class Machine:
    """Resolved machine facts used for eligibility."""

    machine_id: str
    display_name: str
    enabled: bool
    is_local: bool = False
    trust_zone: str = "trusted"
    network_zone: str = "loopback"
    egress_policy: str = "unrestricted"
    runtime_adapter_ids: tuple[str, ...] = ()
    repository_ids: tuple[str, ...] = ()
    toolchains: tuple[tuple[str, str], ...] = ()
    credential_profiles: tuple[str, ...] = ()
    capability_tags: tuple[str, ...] = ()
    configured_concurrency: int = 0
    transport: str = "local"
    manifest_digest: str | None = None
    cpu_cores: int | None = None
    memory_mib: int | None = None
    gpu_count: int | None = None

    @classmethod
    def from_manifest(cls, manifest: MachineManifest) -> "Machine":
        body = manifest.envelope.payload
        return cls(
            machine_id=manifest.machine_id, display_name=body["display_name"], enabled=bool(body["enabled"]),
            trust_zone=body["trust_zone"], network_zone=body["network_zone"], egress_policy=body["egress_policy"],
            runtime_adapter_ids=tuple(body["runtime_adapter_ids"]), repository_ids=tuple(body["repository_ids"]),
            toolchains=tuple((item["name"], item["version"]) for item in body["toolchains"]),
            credential_profiles=tuple(body["credential_profiles"]), capability_tags=tuple(body["capability_tags"]),
            configured_concurrency=int(body["configured_concurrency"]), transport=body["runtime_profile"]["transport"],
            manifest_digest=manifest.digest, cpu_cores=int(body["cpu_cores"]), memory_mib=int(body["memory_mib"]),
            gpu_count=int(body["gpu_count"]),
        )


LOCAL_MACHINE = Machine(machine_id=LOCAL_MACHINE_ID, display_name="Controller host", enabled=True, is_local=True)


@dataclass(frozen=True)
class ReadinessFact:
    outcome: str
    observed_at: datetime
    stale_after: datetime


@dataclass(frozen=True)
class MachineSnapshot:
    """Everything the pure eligibility function needs; built by controller evidence."""

    machine: Machine
    readiness: Mapping[str, ReadinessFact] = field(default_factory=dict)
    active_slots: int = 0


@dataclass(frozen=True)
class MachineRequirement:
    repository_id: str
    runtime_adapter_id: str
    slots: int = 1
    minimum_trust: str = "untrusted"
    network_zones: tuple[str, ...] = ()
    egress_policies: tuple[str, ...] = ()
    toolchains: tuple[str, ...] = ()
    credential_profile: str | None = None


def machine_exclusion_reasons(
    machine: MachineSnapshot | None, requirement: MachineRequirement, now: datetime,
) -> tuple[str, ...]:
    """Pure eligibility: every reason a machine cannot take this work, or ().

    Unknown or missing evidence is ineligible.  The local machine is the
    controller host: its runtime, repositories, and capacity are judged by the
    existing first-hand local checks, so it never accrues machine reasons.
    """
    if machine is None:
        return ("machine_unknown",)
    record = machine.machine
    if record.is_local:
        return ()
    current = _timestamp(now)
    reasons: list[str] = []
    if not record.enabled:
        reasons.append("machine_disabled")
    vocabulary = _vocabularies()
    zones = vocabulary["trust_zone"]
    if requirement.minimum_trust not in zones or record.trust_zone not in zones or zones.index(record.trust_zone) < zones.index(requirement.minimum_trust):
        reasons.append("trust_below_required")
    if requirement.network_zones and record.network_zone not in requirement.network_zones:
        reasons.append("network_zone_denied")
    if requirement.egress_policies and record.egress_policy not in requirement.egress_policies:
        reasons.append("egress_denied")
    if requirement.runtime_adapter_id not in record.runtime_adapter_ids:
        reasons.append("runtime_adapter_missing")
    if requirement.repository_id not in record.repository_ids:
        reasons.append("repository_unavailable")
    declared = dict(record.toolchains)
    for name in sorted(set(requirement.toolchains)):
        if name not in declared:
            reasons.append(f"toolchain_missing:{name}")
    if requirement.credential_profile is not None and requirement.credential_profile not in record.credential_profiles:
        reasons.append("credential_not_ready")
    needed = ["REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS"] + (["CREDENTIAL"] if requirement.credential_profile is not None else [])
    refusal = {"REACHABILITY": "machine_unreachable", "RUNTIME_ADAPTER": "runtime_adapter_missing", "REPOSITORY_ACCESS": "repository_unavailable", "CREDENTIAL": "credential_not_ready"}
    stale = False
    for category in needed:
        fact = machine.readiness.get(category)
        if fact is None or fact.outcome == "UNKNOWN" or fact.stale_after <= current or fact.observed_at > current:
            stale = True
        elif fact.outcome != "READY":
            reasons.append(refusal[category])
    if stale:
        reasons.append("machine_readiness_stale")
    if machine.active_slots + requirement.slots > record.configured_concurrency:
        reasons.append("machine_capacity_exhausted")
    return tuple(dict.fromkeys(reasons))


REACTIVATION_EVENT = "MACHINE_MANIFEST_REACTIVATED"
IMPORT_EVENT = "MACHINE_MANIFEST_IMPORTED"


def effective_manifest_row(connection: sqlite3.Connection, machine_id: str) -> sqlite3.Row | None:
    """The one manifest import currently in force for a machine, or None when it has never been imported.

    Normally the newest import.  An audited re-activation (``reactivate_manifest``) may point back at an older import; it only
    holds while no newer import exists, so importing a new manifest always supersedes a roll-back.  A re-activation record that
    is damaged or does not match the ledger raises ``ConfigurationError``: the caller treats the machine as unknown, never as
    silently on its newest manifest.
    """
    latest = connection.execute(
        "SELECT sequence_id,schema_version,payload_json,payload_sha256 FROM machine_manifest_imports WHERE machine_id=? ORDER BY sequence_id DESC LIMIT 1", (machine_id,),
    ).fetchone()
    if latest is None:
        return None
    event = connection.execute(
        "SELECT audit_id,details_json FROM audit_events WHERE event_type=? AND machine_id=? ORDER BY audit_id DESC LIMIT 1", (REACTIVATION_EVENT, machine_id),
    ).fetchone()
    if event is None:
        return latest
    try:
        details = json.loads(event["details_json"])
        after, target, digest = details["after_sequence_id"], details["target_sequence_id"], details["manifest_digest"]
    except (TypeError, ValueError, KeyError):
        raise ConfigurationError(f"the manifest re-activation record for machine {machine_id!r} is damaged") from None
    if not isinstance(after, int) or not isinstance(target, int) or not isinstance(digest, str):
        raise ConfigurationError(f"the manifest re-activation record for machine {machine_id!r} is damaged")
    if after != latest["sequence_id"]:
        return latest  # a newer manifest was imported after the roll-back, which supersedes it
    row = connection.execute(
        "SELECT sequence_id,schema_version,payload_json,payload_sha256 FROM machine_manifest_imports WHERE machine_id=? AND sequence_id=? AND payload_sha256=?",
        (machine_id, target, digest),
    ).fetchone()
    if row is None:
        raise ConfigurationError(f"the manifest re-activation record for machine {machine_id!r} names an import that is not in the ledger")
    return row


def load_machine_snapshot(connection: sqlite3.Connection, machine_id: str) -> MachineSnapshot | None:
    """Read one machine's current manifest, fresh-by-digest readiness, and held slots."""
    claims = int(connection.execute(
        "SELECT COALESCE(SUM(slots),0) FROM capability_claims WHERE machine_id=? AND state='ACTIVE'", (machine_id,),
    ).fetchone()[0])
    if machine_id == LOCAL_MACHINE_ID:
        return MachineSnapshot(LOCAL_MACHINE, {}, claims)
    try:
        row = effective_manifest_row(connection, machine_id)
    except (ConfigurationError, sqlite3.Error):
        return None  # unreadable re-activation evidence is an unknown machine, never an eligible one
    if row is None:
        return None
    try:
        manifest = MachineManifest.from_object({
            "schema_version": row["schema_version"], "object_id": machine_id,
            "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"],
        })
        readiness: dict[str, ReadinessFact] = {}
        for category in READINESS_CATEGORIES:
            observation = connection.execute(
                "SELECT outcome,observed_at,stale_after FROM machine_readiness_observations WHERE machine_id=? AND manifest_digest=? AND category=? ORDER BY sequence_id DESC LIMIT 1",
                (machine_id, manifest.digest, category),
            ).fetchone()
            if observation is not None:
                readiness[category] = ReadinessFact(str(observation["outcome"]), _timestamp(str(observation["observed_at"])), _timestamp(str(observation["stale_after"])))
    except (ConfigurationError, TypeError, ValueError, json.JSONDecodeError):
        # A damaged registry row is unknown evidence, never an eligible machine.
        return None
    return MachineSnapshot(Machine.from_manifest(manifest), readiness, claims)


def machine_requirement(
    *, repository_id: str, runtime_adapter_id: str, slots: int = 1, **extra: Any,
) -> MachineRequirement:
    return MachineRequirement(repository_id=repository_id, runtime_adapter_id=runtime_adapter_id, slots=slots, **extra)


# --- adapter protocol -------------------------------------------------------

class MachineContactError(ConductorError):
    """The machine cannot currently be contacted; this is not evidence of failure."""


class InspectState(StrEnum):
    RUNNING = "RUNNING"
    EXITED = "EXITED"
    ABSENT = "ABSENT"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class InspectResult:
    """Adapter answer about one runner.

    For ``EXITED`` the ``evidence_digest`` is, by definition, the sha256 of the
    canonical ResultManifest (``result_transfer.ResultManifest.digest``); a
    result transfer is authorized only when a freshly described manifest
    hashes to exactly the digest recorded here.
    """

    state: InspectState
    evidence_digest: str | None = None
    proof: str | None = None

    def normalized(self) -> "InspectResult":
        """Adapter output is untrusted: anything not exactly shaped is UNKNOWN."""
        try:
            state = InspectState(self.state)
        except ValueError:
            return InspectResult(InspectState.UNKNOWN)
        if state == InspectState.EXITED:
            digest = self.evidence_digest
            if isinstance(digest, str) and len(digest) == 64 and not set(digest) - set("0123456789abcdef"):
                return InspectResult(state, digest, None)
            return InspectResult(InspectState.UNKNOWN)
        if state == InspectState.ABSENT:
            if isinstance(self.proof, str) and self.proof.strip() and len(self.proof) <= 512:
                return InspectResult(state, None, self.proof.strip())
            return InspectResult(InspectState.UNKNOWN)
        return InspectResult(state)


@dataclass(frozen=True)
class LaunchReceipt:
    runner_id: str
    session_id: str
    idempotent: bool = False
    remote_pid: int | None = None


@dataclass(frozen=True)
class ReadinessObservation:
    category: str
    outcome: str
    evidence: Mapping[str, Any] = field(default_factory=dict)


class MachineAdapter(Protocol):
    """The only way the controller touches a non-local machine.

    ``launch`` must be idempotent on ``dispatch_id``.  Every method raises
    :class:`MachineContactError` when the machine cannot be reached; callers
    treat that as missing evidence, never as proof of absence or failure.
    """

    def readiness(self, machine_id: str) -> tuple[ReadinessObservation, ...]: ...

    def launch(self, machine_id: str, *, dispatch_id: str, runner_id: str, packet_digest: str) -> LaunchReceipt: ...

    def inspect(self, machine_id: str, *, runner_id: str, dispatch_id: str) -> InspectResult: ...

    def request_stop(self, machine_id: str, *, runner_id: str, dispatch_id: str) -> bool: ...

    def describe_result(self, machine_id: str, *, runner_id: str, dispatch_id: str) -> "ResultManifest | None":
        """Describe the finished runner's result; the controller normalizes the answer.

        Anything malformed, absent, or not yet final is treated as UNKNOWN.  The
        manifest digest is the EXITED evidence digest reported by ``inspect``.
        """
        ...

    def fetch_result_artifact(
        self, machine_id: str, *, runner_id: str, dispatch_id: str, artifact: str, sink: BinaryIO, max_bytes: int,
    ) -> int:
        """Stream ``artifact`` ("bundle" or "packet") into the controller-opened ``sink``.

        The sink enforces ``max_bytes``.  There is deliberately no push, ref
        update, or remote-cleanup method: the remote copy is never released or
        modified by the controller in this release.
        """
        ...


# --- ledger -----------------------------------------------------------------

def _recording_text(value: str, name: str, *, limit: int = 1024) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigurationError(f"{name} must be bounded safe text")
    return value.strip()


def _bounded_evidence(evidence: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(evidence, Mapping):
        raise ConfigurationError("readiness evidence must be an object")
    body = dict(evidence)
    for key in body:
        if not isinstance(key, str) or any(fragment in key.lower() for fragment in _SECRET_KEY_FRAGMENTS):
            raise ConfigurationError("readiness evidence must not contain credential or secret fields")
    if len(canonical_json_bytes(body)) > 4096:
        raise ConfigurationError("readiness evidence exceeds 4096 bytes")
    return body


class MachineRegistry:
    """Append-only manifest imports and readiness observations."""

    def __init__(self, database: Database | None, database_path: object | None = None):
        self.database, self._path = database, database_path

    @classmethod
    def read_only(cls, path: object) -> "MachineRegistry":
        return cls(None, path)

    def _writer(self) -> Database:
        if self.database is None:
            raise ConductorError("machine registry is read-only")
        return self.database

    def _read_connection(self):
        path = self.database.path if self.database is not None else self._path
        if path is None:
            raise ConductorError("machine registry database is unavailable")
        return read_only_connection(path, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False)

    def import_manifest(self, manifest: MachineManifest, *, actor: str, reason: str) -> dict[str, object]:
        actor, reason = _recording_text(actor, "actor", limit=128), _recording_text(reason, "reason")
        envelope = manifest.envelope
        with self._writer().transaction() as connection:
            existing = connection.execute(
                "SELECT sequence_id FROM machine_manifest_imports WHERE machine_id=? AND payload_sha256=?",
                (manifest.machine_id, manifest.digest),
            ).fetchone()
            idempotent = existing is not None
            if not idempotent:
                connection.execute(
                    "INSERT INTO machine_manifest_imports(machine_id,schema_version,payload_json,payload_sha256,imported_at,imported_by,reason) VALUES(?,?,?,?,?,?,?)",
                    (manifest.machine_id, envelope.schema_version, canonical_json_bytes(envelope.payload).decode("utf-8"), manifest.digest, _iso(datetime.now(UTC)), actor, reason),
                )
            from . import __version__
            # Every import request leaves one audit row, a replay of an already imported version included (ids and digest only).
            event_id = self._writer().audit(
                connection, actor=actor, event_type=IMPORT_EVENT, reason=reason, controller_version=__version__, policy_version="machine-registry",
                details={"machine_id": manifest.machine_id, "manifest_digest": manifest.digest, "schema_version": envelope.schema_version, "idempotent": idempotent},
                correlation={"machine_id": manifest.machine_id, "outcome_class": "SUCCEEDED"},
            )
        return {"machine_id": manifest.machine_id, "manifest_digest": manifest.digest, "idempotent": idempotent, "audit_id": event_id}

    def reactivate_manifest(self, machine_id: str, manifest_digest: str, *, actor: str, reason: str) -> dict[str, object]:
        """Explicitly make a previously imported manifest version the one in force again (an audited roll-back).

        Nothing is re-imported or rewritten: the import ledger stays append-only.  The roll-back is one audit event that holds only
        until a newer manifest is imported.  It grants no work and contacts nothing, and readiness evidence is judged by manifest
        digest, so evidence recorded for other versions never counts for this one.
        """
        actor, reason = _recording_text(actor, "actor", limit=128), _recording_text(reason, "reason")
        if not isinstance(machine_id, str) or not machine_id or machine_id == LOCAL_MACHINE_ID:
            raise ConductorError("manifest re-activation needs the ID of an imported remote machine")
        if not isinstance(manifest_digest, str) or len(manifest_digest) != 64 or set(manifest_digest) - set("0123456789abcdef"):
            raise ConductorError("manifest re-activation needs the 64-character manifest digest of a previously imported version (see `machine show`)")
        with self._writer().transaction() as connection:
            connection.row_factory = sqlite3.Row
            current = effective_manifest_row(connection, machine_id)
            if current is None:
                raise ConductorError(f"machine {machine_id!r} has never been imported, so there is no manifest version to re-activate")
            target = connection.execute(
                "SELECT sequence_id,schema_version,payload_json,payload_sha256 FROM machine_manifest_imports WHERE machine_id=? AND payload_sha256=?", (machine_id, manifest_digest),
            ).fetchone()
            if target is None:
                raise ConductorError(f"manifest {manifest_digest[:12]} was never imported for machine {machine_id!r}; import it first or pick a digest from `machine show`")
            try:  # a stored version that no longer validates is never re-activated
                checked = MachineManifest.from_object({"schema_version": target["schema_version"], "object_id": machine_id, "payload": json.loads(target["payload_json"]), "payload_sha256": target["payload_sha256"]})
            except (ConfigurationError, TypeError, ValueError):
                raise ConductorError(f"the stored manifest {manifest_digest[:12]} for machine {machine_id!r} does not validate, so it was not re-activated") from None
            if checked.digest != manifest_digest:
                raise ConductorError(f"the stored manifest {manifest_digest[:12]} for machine {machine_id!r} does not match its digest, so it was not re-activated")
            if current["payload_sha256"] == manifest_digest:
                return {"machine_id": machine_id, "manifest_digest": manifest_digest, "reactivated": False, "note": "that manifest version is already the one in force"}
            latest = int(connection.execute("SELECT MAX(sequence_id) FROM machine_manifest_imports WHERE machine_id=?", (machine_id,)).fetchone()[0])
            from . import __version__
            event_id = self._writer().audit(
                connection, actor=actor, event_type=REACTIVATION_EVENT, reason=reason, controller_version=__version__, policy_version="machine-registry",
                details={"machine_id": machine_id, "manifest_digest": manifest_digest, "target_sequence_id": int(target["sequence_id"]),
                         "after_sequence_id": latest, "previous_manifest_digest": current["payload_sha256"]},
                correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"},
            )
        return {"machine_id": machine_id, "manifest_digest": manifest_digest, "previous_manifest_digest": current["payload_sha256"], "reactivated": True, "audit_id": event_id}

    def snapshot(self, machine_id: str) -> MachineSnapshot | None:
        with self._read_connection() as connection:
            return load_machine_snapshot(connection, machine_id)

    def machine_ids(self) -> list[str]:
        with self._read_connection() as connection:
            rows = connection.execute("SELECT DISTINCT machine_id FROM machine_manifest_imports ORDER BY machine_id").fetchall()
        return [LOCAL_MACHINE_ID] + [str(row[0]) for row in rows]

    def record_observation(
        self, machine_id: str, category: str, outcome: str, *, observed_at: datetime | str, stale_after: datetime | str,
        evidence: Mapping[str, Any] | None = None, actor: str, observation_id: str | None = None,
    ) -> dict[str, object]:
        if machine_id == LOCAL_MACHINE_ID:
            raise ConductorError("the local machine is observed first-hand; readiness observations apply to imported machines only")
        if category not in READINESS_CATEGORIES:
            raise ConfigurationError(f"readiness category must be one of: {', '.join(READINESS_CATEGORIES)}")
        if outcome not in READINESS_OUTCOMES:
            raise ConfigurationError(f"readiness outcome must be one of: {', '.join(READINESS_OUTCOMES)}")
        actor = _recording_text(actor, "actor", limit=128)
        observed, stale = _timestamp(observed_at), _timestamp(stale_after)
        if not observed < stale <= observed + MAX_OBSERVATION_WINDOW:
            raise ConfigurationError("stale_after must follow observed_at by at most 24 hours")
        body = _bounded_evidence(evidence or {})
        record_id = observation_id or f"machine-observation-{uuid.uuid4().hex}"
        if len(record_id) > 128 or not record_id.strip():
            raise ConfigurationError("observation ID is invalid")
        with self._writer().transaction() as connection:
            current = connection.execute(
                "SELECT payload_sha256 FROM machine_manifest_imports WHERE machine_id=? ORDER BY sequence_id DESC LIMIT 1", (machine_id,),
            ).fetchone()
            if current is None:
                raise ConductorError("machine is not imported; import its manifest before recording readiness")
            payload = {
                "kind": "MachineReadinessObservation", "machine_id": machine_id, "manifest_digest": current["payload_sha256"],
                "category": category, "outcome": outcome, "observed_at": _iso(observed), "stale_after": _iso(stale),
                "evidence": body, "recorded_by": actor,
            }
            digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            prior = connection.execute("SELECT payload_sha256 FROM machine_readiness_observations WHERE observation_id=?", (record_id,)).fetchone()
            if prior is not None:
                if prior["payload_sha256"] != digest:
                    raise ConductorError("observation ID is already bound to different readiness evidence")
                return {"observation_id": record_id, "idempotent": True}
            same = connection.execute("SELECT observation_id,sequence_id FROM machine_readiness_observations WHERE payload_sha256=?", (digest,)).fetchone()
            if same is not None:
                newest = connection.execute(
                    "SELECT MAX(sequence_id) FROM machine_readiness_observations WHERE machine_id=? AND manifest_digest=? AND category=?",
                    (machine_id, current["payload_sha256"], category)).fetchone()[0]
                if newest != same["sequence_id"]:
                    raise ConductorError("an identical readiness observation was already recorded earlier in this second and is no longer the latest; retry in a moment")
                # Byte-identical evidence that is still the latest (same manifest, category, outcome, and second): a repeated refresh is a no-op.
                return {"observation_id": same["observation_id"], "idempotent": True}
            connection.execute(
                "INSERT INTO machine_readiness_observations(observation_id,machine_id,manifest_digest,category,outcome,observed_at,stale_after,evidence_json,payload_sha256,recorded_at,recorded_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (record_id, machine_id, current["payload_sha256"], category, outcome, payload["observed_at"], payload["stale_after"], canonical_json_bytes(body).decode("utf-8"), digest, _iso(datetime.now(UTC)), actor),
            )
        return {"observation_id": record_id, "idempotent": False}

    def list_machines(self) -> list[dict[str, object]]:
        with self._read_connection() as connection:
            result: list[dict[str, object]] = [{"machine_id": LOCAL_MACHINE_ID, "display_name": LOCAL_MACHINE.display_name, "enabled": True, "manifest_digest": None, "kind": "controller-host"}]
            for (machine_id,) in connection.execute("SELECT DISTINCT machine_id FROM machine_manifest_imports ORDER BY machine_id").fetchall():
                try:
                    row = effective_manifest_row(connection, machine_id)
                except ConfigurationError as exc:
                    result.append({"machine_id": machine_id, "display_name": None, "enabled": False, "manifest_digest": None, "kind": "imported", "problem": str(exc)})
                    continue
                payload = json.loads(row["payload_json"])
                imported_at = connection.execute("SELECT imported_at FROM machine_manifest_imports WHERE sequence_id=?", (row["sequence_id"],)).fetchone()[0]
                result.append({"machine_id": machine_id, "display_name": payload["display_name"], "enabled": payload["enabled"], "manifest_digest": row["payload_sha256"], "kind": "imported", "imported_at": imported_at})
        return result

    def show_machine(self, machine_id: str) -> dict[str, object]:
        if machine_id == LOCAL_MACHINE_ID:
            return {"machine_id": LOCAL_MACHINE_ID, "kind": "controller-host", "display_name": LOCAL_MACHINE.display_name, "manifest": None, "observations": []}
        with self._read_connection() as connection:
            row = effective_manifest_row(connection, machine_id)
            if row is None:
                raise ConductorError(f"machine {machine_id!r} is not imported; run `forgecommand machine import` first")
            observations = connection.execute(
                "SELECT observation_id,category,outcome,observed_at,stale_after,manifest_digest FROM machine_readiness_observations WHERE machine_id=? ORDER BY sequence_id",
                (machine_id,),
            ).fetchall()
            versions = int(connection.execute("SELECT COUNT(*) FROM machine_manifest_imports WHERE machine_id=?", (machine_id,)).fetchone()[0])
            history = [dict(item) for item in connection.execute(
                "SELECT sequence_id,payload_sha256 AS manifest_digest,imported_at,imported_by FROM machine_manifest_imports WHERE machine_id=? ORDER BY sequence_id", (machine_id,)).fetchall()]
        return {
            "machine_id": machine_id, "kind": "imported", "manifest_versions": versions, "manifest_history": history,
            "active_sequence_id": row["sequence_id"],
            "manifest": {"schema_version": row["schema_version"], "object_id": machine_id, "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"]},
            "observations": [dict(item) for item in observations],
        }

    def readiness_report(self, machine_id: str, *, adapter_installed: bool, now: datetime | None = None) -> dict[str, object]:
        """Plain-language readiness: one line and one remediation per category."""
        current = _timestamp(now or datetime.now(UTC))
        snapshot = MachineSnapshot(LOCAL_MACHINE) if machine_id == LOCAL_MACHINE_ID else self.snapshot(machine_id)
        return build_readiness_report(snapshot, machine_id, adapter_installed=adapter_installed, now=current)


def build_readiness_report(
    snapshot: MachineSnapshot | None, machine_id: str, *, adapter_installed: bool, now: datetime,
) -> dict[str, object]:
    if snapshot is None:
        message = f"Machine {machine_id!r} is not known to this controller."
        return {"machine_id": machine_id, "ready": False, "summary": "not ready: machine is unknown",
                "lines": [{"category": "machine", "status": "unknown", "message": message,
                           "remediation": "Run `forgecommand machine validate` then `forgecommand machine import` with its manifest."}]}
    machine = snapshot.machine
    if machine.is_local:
        return {"machine_id": machine_id, "ready": True, "summary": "ready: the controller host is always available to itself",
                "lines": [{"category": "machine", "status": "ready", "message": "This is the controller host; local checks are first-hand.",
                           "remediation": "No action needed."}]}
    lines: list[dict[str, str]] = []

    def fact_line(category: str, label: str, good: str, bad: str, unknown: str, fix_bad: str, fix_unknown: str) -> bool:
        fact = snapshot.readiness.get(category)
        if fact is None or fact.outcome == "UNKNOWN" or fact.stale_after <= now:
            lines.append({"category": label, "status": "unknown", "message": unknown, "remediation": fix_unknown})
            return False
        if fact.outcome == "READY":
            lines.append({"category": label, "status": "ready", "message": good, "remediation": "No action needed."})
            return True
        lines.append({"category": label, "status": "not ready", "message": bad, "remediation": fix_bad})
        return False

    reachable_ok = fact_line(
        "REACHABILITY", "reachable", "The machine is reachable.", "The machine is unreachable.",
                  "Reachability has not been observed recently, so it is treated as unreachable.",
                  "Check the machine's power and network path; once its runtime adapter reports reachability again the controller records it.",
                  "Reachability comes from the machine's runtime adapter; stale or missing evidence is never trusted.")
    adapter_ready = adapter_installed and fact_line(
        "RUNTIME_ADAPTER", "runtime adapter", "The runtime adapter is ready.", "The runtime adapter reported a problem.",
        "Runtime adapter readiness has not been observed recently.",
        "Repair the adapter on the machine; the controller records the next report.", "Runtime readiness comes from the machine's runtime adapter; stale or missing evidence is never trusted.")
    if not adapter_installed:
        lines.append({"category": "runtime adapter", "status": "not ready", "message": "No remote runtime adapter is installed on this controller.",
                      "remediation": "Install a supported remote runtime adapter for this machine's transport; none ship with this release."})
    declared = ", ".join(machine.runtime_adapter_ids) or "none"
    lines.append({"category": "declared runtimes", "status": "info", "message": f"Manifest declares runtime adapters: {declared}.", "remediation": "Edit the manifest and import a new version to change them."})
    repository_ok = fact_line(
        "REPOSITORY_ACCESS", "repository access", "Declared repositories are accessible.", "The machine cannot access a declared repository.",
        "Repository access has not been observed recently.", "Grant the machine read access to the declared repositories; the controller records the next adapter report.",
        "Repository access comes from the machine's runtime adapter; stale or missing evidence is never trusted.")
    if not machine.credential_profiles:
        lines.append({"category": "credentials", "status": "info", "message": "No credential profiles are declared; none are required.", "remediation": "No action needed."})
        credential_ok = True
    else:
        credential_ok = fact_line(
            "CREDENTIAL", "credentials", "Declared credential profiles are available on the machine.", "A declared credential profile is not available.",
            "Credential readiness has not been observed recently.", "Provision the named credential profile on the machine (profiles are referenced by name only); the controller records the next adapter report.",
            "Credential readiness comes from the machine's runtime adapter; stale or missing evidence is never trusted.")
    lines.append({"category": "policy restrictions", "status": "info",
                  "message": f"Trust zone {machine.trust_zone}, network zone {machine.network_zone}, egress {machine.egress_policy}.",
                  "remediation": "Tasks whose policy needs a different zone or egress will skip this machine; edit the manifest to change it."})
    capacity_ok = snapshot.active_slots < machine.configured_concurrency
    lines.append({"category": "capacity", "status": "ready" if capacity_ok else "not ready",
                  "message": f"{snapshot.active_slots} of {machine.configured_concurrency} concurrent slots are in use.",
                  "remediation": "No action needed." if capacity_ok else "Wait for running work to finish or raise configured_concurrency in a new manifest version."})
    enabled_ok = machine.enabled
    lines.append({"category": "enabled", "status": "ready" if enabled_ok else "not ready",
                  "message": "The machine is enabled." if enabled_ok else "The machine is disabled in its manifest.",
                  "remediation": "No action needed." if enabled_ok else "Import a manifest version with enabled set to true to allow work."})
    ready = reachable_ok and adapter_ready and repository_ok and credential_ok and capacity_ok and enabled_ok
    if ready:
        summary = "ready: machine can accept work"
    elif not adapter_installed:
        summary = "not ready: no remote runtime adapter is installed"
    else:
        blocked = [line["category"] for line in lines if line["status"] in {"not ready", "unknown"}]
        summary = "not ready: " + ", ".join(blocked)
    return {"machine_id": machine_id, "ready": ready, "summary": summary, "lines": lines}
