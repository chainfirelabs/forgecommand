"""Append/replay-only adapter evidence; this module has no lifecycle authority."""
from __future__ import annotations

import json
import hashlib
import math
import re
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Mapping

from . import carried_source
from .adapter_contracts import AdapterRegistry, AssistantAdapterProfile, RuntimeAdapterProfile, structural_registry
from .contract_ledger import ContractLedger
from .database import Database, utc_now
from .endpoints import _validate_replayed_observation
from .environment_contracts import (
    EndpointManifest, FleetManifest, QualificationEvent, QualificationRecord,
    canonical_json_bytes, payload_sha256,
    validate_qualification_binding,
)
from .errors import ConfigurationError
from .fleet_lifecycle import FleetLifecycle

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_GIT_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_TERMINAL = {"SUCCEEDED", "CLARIFICATION", "FAILED", "BLOCKED", "CANCELED", "UNKNOWN"}
_EVENTS = _TERMINAL | {"STARTED"}
_USAGE_NUMBERS = ("input_tokens", "output_tokens", "cached_tokens", "latency_ms", "cost_minor", "memory_bytes")


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ConfigurationError(f"adapter evidence {label} is not a stable ID")
    return value


def _text(value: Any, label: str, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 4096:
        raise ConfigurationError(f"adapter evidence {label} is invalid")
    return value


def _digest(value: Any, label: str, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ConfigurationError(f"adapter evidence {label} is not a SHA-256 digest")
    return value


def _git_sha(value: Any, label: str, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not _GIT_SHA.fullmatch(value):
        raise ConfigurationError(f"adapter evidence {label} is not a Git SHA")
    return value


def _aware(value: Any, label: str) -> str:
    value = _text(value, label)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConfigurationError(f"adapter evidence {label} is not an aware timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ConfigurationError(f"adapter evidence {label} is not an aware timestamp")
    return value


def _payload(value: Any, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ConfigurationError("adapter evidence payload shape is invalid")
    canonical_json_bytes(value)
    return value


class BindingNoLongerCarries(ConfigurationError):
    """The activation part of the binding check failed for a cause a rebind fixes (R2b, R3, R4)."""


@dataclass(frozen=True)
class ActivationCarry:
    """Which Fleet activation a profile is bound to and which one is in force (equal unless the binding is carried)."""

    bound_event_id: str
    bound_sequence: int
    current_event_id: str
    current_sequence: int
    current_event_digest: str
    carried: bool


class AdapterEvidenceLedger:
    def __init__(self, database: Database, registry: AdapterRegistry | None = None):
        self.db = database
        # Kind rules for profiles being appended.  Stored evidence is re-read
        # structurally (see structural_registry) so a changed allowlist cannot
        # make durable history unreadable.
        self.registry = registry

    @staticmethod
    def _validate_historical_binding(connection: Any, profile: AssistantAdapterProfile) -> None:
        """Prove that the evidence a profile was registered against still exists and agrees.

        Unlike the current-epoch check this does not require the Fleet to still
        be active: opening a database must keep working after a later Fleet
        activation or deactivation, while a deleted, altered, or mismatched
        manifest, activation event, or qualification record is still refused.
        Enablement and selection use the strict current-epoch check instead.
        """
        p = profile.to_object()["payload"]
        binding = p["qualification_binding"]
        if binding is None:
            return
        fleet_row = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (binding["fleet_id"], binding["manifest_digest"])).fetchone()
        if fleet_row is None:
            raise ConfigurationError("assistant adapter external evidence is unavailable")
        manifest = ContractLedger._read_row(None, fleet_row, binding["fleet_id"], FleetManifest.from_object, id_column="fleet_id")
        activation = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=? AND payload_sha256=? AND fleet_id=?", (binding["activation_event_id"], binding["activation_event_digest"], binding["fleet_id"])).fetchone()
        if activation is None or activation["event_type"] != "ACTIVATED" or activation["sequence_id"] != binding["activation_epoch"] or activation["manifest_digest"] != manifest.digest:
            raise ConfigurationError("assistant adapter activation evidence is unavailable")
        activation_body = FleetLifecycle._activation_row_valid(activation)
        record_row = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (binding["qualification_id"], binding["qualification_digest"])).fetchone()
        if record_row is None:
            raise ConfigurationError("assistant adapter external evidence is unavailable")
        record = ContractLedger._read_row(None, record_row, binding["qualification_id"], QualificationRecord.from_object, id_column="qualification_id")
        qualified = record.envelope.payload
        if ({"qualification_id": record.envelope.object_id, "payload_sha256": record.digest} not in activation_body["qualification_snapshot"]
                or (qualified["manifest_digest"], qualified["capability_id"], qualified["expires_at"]) != (manifest.digest, binding["capability_id"], binding["expires_at"])):
            raise ConfigurationError("assistant adapter qualification binding is mismatched")
        validate_qualification_binding(record, manifest)
        qualification_configuration = binding.get("qualification_config_digest", p["configuration_digest"])
        if (any(p[name] != qualified[name] for name in ("provider", "model", "build", "harness_digest"))
                or qualification_configuration != qualified["config_digest"]):
            raise ConfigurationError("assistant adapter identity does not match qualification")

    @staticmethod
    def _validate_assistant_binding(connection: Any, profile: AssistantAdapterProfile, *, current: bool = True) -> ActivationCarry | None:
        """Replay external profile qualification on the caller's DB snapshot.

        Profile projections are intentionally not authority.  This reuses the
        canonical parsers used by the contract, lifecycle, and endpoint
        ledgers, rather than treating a foreign-key match as evidence.
        ``current=False`` proves only that the bound evidence exists and agrees
        (see ``_validate_historical_binding``).

        The check has two parts.  The activation part (R1-R4, see
        ``_validate_activation_binding``) proves the binding is still carried by
        the controller's newest Fleet activation: the same Fleet, the same
        manifest, the bound qualification record still in force, and no
        deactivation or other Fleet's activation since the bound activation.
        The evidence part (R5, ``_validate_assistant_evidence``) proves the
        qualification, identity and endpoint evidence itself.  Returns the
        activation facts (bound versus current) for ``adapter probe``.
        """
        if not current:
            AdapterEvidenceLedger._validate_historical_binding(connection, profile)
            return None
        binding = profile.to_object()["payload"]["qualification_binding"]
        if binding is None:
            return None
        fleet_row = connection.execute(
            "SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?",
            (binding["fleet_id"], binding["manifest_digest"]),
        ).fetchone()
        manifest = AdapterEvidenceLedger._contract_row(fleet_row, binding["fleet_id"], FleetManifest.from_object, "fleet_id")
        head = AdapterEvidenceLedger._global_activation_head(connection)
        carry = AdapterEvidenceLedger._validate_activation_binding(connection, profile, manifest, head)
        AdapterEvidenceLedger._validate_assistant_evidence(connection, profile, manifest)
        return carry

    @staticmethod
    def _contract_row(row: Any, object_id: str, parser: Any, key: str) -> Any:
        if row is None:
            raise ConfigurationError("assistant adapter external evidence is unavailable")
        # ContractLedger owns envelope parsing; make its replay guarantee
        # explicit here because this is deliberately a connection-scoped
        # read and cannot use its normal Database lookup helpers.
        item = ContractLedger._read_row(None, row, object_id, parser, id_column=key)
        if row["payload_json"] != canonical_json_bytes(item.envelope.payload).decode("utf-8"):
            raise ConfigurationError("assistant adapter external evidence is not canonical")
        return item

    @staticmethod
    def _global_activation_head(connection: Any) -> Any:
        """The controller's newest activation event across all Fleets, validated."""
        global_head = connection.execute(
            "SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1"
        ).fetchone()
        if global_head is None:
            raise ConfigurationError("assistant adapter activation evidence is unavailable")
        if global_head["payload_json"] != canonical_json_bytes(FleetLifecycle._payload(global_head)).decode("utf-8"):
            raise ConfigurationError("assistant adapter activation chain is malformed")
        FleetLifecycle._activation_row_valid(global_head)
        return global_head

    @staticmethod
    def _validate_activation_binding(connection: Any, profile: AssistantAdapterProfile, manifest: Any, head: Any,
                                     prospective: tuple[str, list[dict[str, str]]] | None = None) -> ActivationCarry:
        """Activation part of the binding check (R1-R4); ``head`` is the newest activation event row.

        R1  ``head`` is in the binding's Fleet chain, is that chain's head and is ACTIVATED.
        R2  The bound event is an ACTIVATED event of that chain at or before ``head`` with the
            bound id, digest and sequence, and its own payload authorised this binding
            (its manifest digest and qualification snapshot).
        R2b Every activation event after the bound one up to ``head`` is an ACTIVATED event of the
            same chain (a deactivation or another Fleet's activation in between needs a rebind).
        R3  The head's manifest is the binding's manifest.
        R4  The bound qualification record is in the head's qualification snapshot.

        ``prospective`` (manifest digest, qualification snapshot) asks the same question of an activation that
        has not happened: a new ACTIVATED event of the binding's chain after ``head`` with that manifest and
        snapshot.  R1 is then not asked of ``head`` (R2b still refuses a deactivation or another Fleet's event
        up to it), and the refusals that a rebind fixes are ``BindingNoLongerCarries``.
        """
        binding = profile.to_object()["payload"]["qualification_binding"]
        adapter_id = profile.envelope.object_id
        rebind = f"forgecommand adapter rebind {adapter_id} --plan"

        # FleetLifecycle._activation_row_valid is the canonical activation
        # projection validator.  Rebuild the one fleet chain; its head must be
        # the controller's newest activation event (R1).
        activation_rows = list(connection.execute(
            "SELECT * FROM fleet_activation_events WHERE fleet_id=? ORDER BY sequence_id",
            (binding["fleet_id"],),
        ))
        if not activation_rows:
            raise ConfigurationError("assistant adapter activation evidence is unavailable")
        by_id: dict[str, Any] = {}
        payloads: dict[str, dict[str, Any]] = {}
        children: dict[str, str] = {}
        roots: list[str] = []
        for row in activation_rows:
            event_id = str(row["event_id"])
            if event_id in by_id or row["payload_json"] != canonical_json_bytes(FleetLifecycle._payload(row)).decode("utf-8"):
                raise ConfigurationError("assistant adapter activation chain is malformed")
            by_id[event_id] = row
            payloads[event_id] = FleetLifecycle._activation_row_valid(row)
        for event_id, row in by_id.items():
            predecessor = row["predecessor_event_id"]
            if predecessor is None:
                roots.append(event_id)
                continue
            predecessor = str(predecessor)
            if predecessor not in by_id or by_id[predecessor]["payload_sha256"] != row["predecessor_event_digest"] or predecessor in children:
                raise ConfigurationError("assistant adapter activation chain is malformed")
            children[predecessor] = event_id
        if len(roots) != 1:
            raise ConfigurationError("assistant adapter activation chain is malformed")
        chain: list[str] = []
        current = roots[0]
        while current:
            if current in chain:
                raise ConfigurationError("assistant adapter activation chain is malformed")
            chain.append(current)
            current = children.get(current, "")
        if len(chain) != len(by_id):
            raise ConfigurationError("assistant adapter activation chain is malformed")
        active = by_id[chain[-1]]
        if prospective is None and (active["event_type"], active["event_id"], active["payload_sha256"], active["sequence_id"]) != (
            "ACTIVATED", head["event_id"], head["payload_sha256"], head["sequence_id"],
        ):
            raise ConfigurationError("assistant adapter activation binding is not the current ACTIVE epoch")
        bound = by_id.get(str(binding["activation_event_id"]))
        if (bound is None or bound["payload_sha256"] != binding["activation_event_digest"]
                or bound["sequence_id"] != binding["activation_epoch"] or bound["event_type"] != "ACTIVATED"
                or bound["sequence_id"] > head["sequence_id"]):
            raise ConfigurationError("assistant adapter activation binding is not the current ACTIVE epoch")
        bound_payload = payloads[str(bound["event_id"])]
        if bound_payload["manifest_digest"] != manifest.digest:
            raise ConfigurationError("assistant adapter activation manifest is mismatched")
        reference = {"qualification_id": binding["qualification_id"], "payload_sha256": binding["qualification_digest"]}
        if reference not in bound_payload["qualification_snapshot"]:
            raise ConfigurationError("assistant adapter activation qualification snapshot is mismatched")
        if bound["sequence_id"] < head["sequence_id"]:
            # R2b: one keyed range read over the activation events since the bound one.
            for between in connection.execute(
                "SELECT event_id, event_type, fleet_id FROM fleet_activation_events WHERE sequence_id>? AND sequence_id<=? ORDER BY sequence_id",
                (bound["sequence_id"], head["sequence_id"]),
            ):
                if between["fleet_id"] != binding["fleet_id"] or str(between["event_id"]) not in by_id:
                    cause = "another Fleet was activated after this binding was made"
                elif between["event_type"] == "DEACTIVATED":
                    cause = "the Fleet was deactivated after this binding was made"
                elif between["event_type"] != "ACTIVATED":
                    cause = "another Fleet was activated after this binding was made"
                else:
                    continue
                raise BindingNoLongerCarries(
                    f"assistant adapter binding no longer carries: {cause} (activation {bound['sequence_id']} to {head['sequence_id']}). "
                    f"Run `{rebind}` to bind it to the current activation.")
        head_payload = ({"manifest_digest": prospective[0], "qualification_snapshot": prospective[1]} if prospective is not None
                        else payloads[str(active["event_id"])])
        if head_payload["manifest_digest"] != binding["manifest_digest"]:
            raise BindingNoLongerCarries(
                f"assistant adapter binding no longer carries: the Fleet changed (activation {head['sequence_id']} uses a different Fleet manifest). "
                f"Run `{rebind}` to bind it to the current Fleet.")
        if reference not in head_payload["qualification_snapshot"]:
            raise BindingNoLongerCarries(
                f"assistant adapter binding no longer carries: the qualification evidence changed (activation {head['sequence_id']} does not hold the bound qualification record). "
                f"Run `{rebind}` to bind it to the current evidence.")
        return ActivationCarry(str(bound["event_id"]), int(bound["sequence_id"]), str(head["event_id"]), int(head["sequence_id"]), str(head["payload_sha256"]),
                               carried=bound["sequence_id"] != head["sequence_id"])

    @staticmethod
    def prospective_binding_state(connection: Any, profile: AssistantAdapterProfile, manifest_digest: str,
                                  qualification_snapshot: list[dict[str, str]]) -> tuple[str, str]:
        """What a coming activation (this Fleet chain, that manifest and snapshot) does to one assistant binding, read-only.

        ("CARRIES", "") when the binding would still carry (R2b-R4) and its evidence holds (R5);
        ("REBIND", words) when R2b, R3 or R4 would fail; ("UNUSABLE", words) when R5 fails now, which a rebind does not fix.
        Anything unreadable raises ``ConfigurationError``."""
        binding = profile.to_object()["payload"]["qualification_binding"]
        if binding is None:
            raise ConfigurationError("assistant adapter has no qualification binding")
        fleet_row = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (binding["fleet_id"], binding["manifest_digest"])).fetchone()
        manifest = AdapterEvidenceLedger._contract_row(fleet_row, binding["fleet_id"], FleetManifest.from_object, "fleet_id")
        head = AdapterEvidenceLedger._global_activation_head(connection)
        try:
            AdapterEvidenceLedger._validate_activation_binding(connection, profile, manifest, head, (manifest_digest, qualification_snapshot))
        except BindingNoLongerCarries as exc:
            return "REBIND", str(exc)
        try:
            AdapterEvidenceLedger._validate_assistant_evidence(connection, profile, manifest)
        except ConfigurationError as exc:
            return "UNUSABLE", str(exc)
        return "CARRIES", ""

    @staticmethod
    def _validate_assistant_evidence(connection: Any, profile: AssistantAdapterProfile, manifest: Any) -> None:
        """Evidence part of the binding check (R5): the qualification record, its availability, identity and endpoint evidence."""
        p = profile.to_object()["payload"]
        binding = p["qualification_binding"]
        contract_row = AdapterEvidenceLedger._contract_row

        record_row = connection.execute(
            "SELECT * FROM qualification_records WHERE qualification_id=? AND payload_sha256=?",
            (binding["qualification_id"], binding["qualification_digest"]),
        ).fetchone()
        record = contract_row(record_row, binding["qualification_id"], QualificationRecord.from_object, "qualification_id")
        qualified = record.envelope.payload
        qualification_projection_fields = ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "suite_version", "result", "observed_at", "expires_at")
        all_qualifications: list[QualificationRecord] = []
        for row in connection.execute("SELECT * FROM qualification_records ORDER BY sequence_id"):
            candidate = contract_row(row, str(row["qualification_id"]), QualificationRecord.from_object, "qualification_id")
            if any(row[field] != candidate.envelope.payload[field] for field in qualification_projection_fields):
                raise ConfigurationError("assistant adapter qualification projection is inconsistent")
            all_qualifications.append(candidate)
        if (qualified["manifest_digest"], qualified["capability_id"], qualified["expires_at"]) != (
            manifest.digest, binding["capability_id"], binding["expires_at"],
        ):
            raise ConfigurationError("assistant adapter qualification binding is mismatched")
        validate_qualification_binding(record, manifest)

        events: list[QualificationEvent] = []
        supersessions: set[tuple[str, str]] = set()
        for row in connection.execute("SELECT * FROM qualification_events ORDER BY sequence_id"):
            event = contract_row(row, str(row["event_id"]), QualificationEvent.from_object, "event_id")
            event_payload = event.envelope.payload
            for field in ("event_type", "record_id", "record_payload_sha256", "successor_record_id", "successor_payload_sha256", "occurred_at"):
                if row[field] != event_payload[field]:
                    raise ConfigurationError("assistant adapter qualification event projection is inconsistent")
            if event_payload["record_id"] == record.envelope.object_id:
                if event_payload["record_payload_sha256"] != record.digest:
                    raise ConfigurationError("assistant adapter qualification event is mismatched")
                events.append(event)
            if event_payload["event_type"] == "SUPERSEDED":
                supersessions.add((event_payload["record_id"], event_payload["successor_record_id"]))

        qualification_key = (
            qualified["manifest_digest"], qualified["capability_id"], tuple(sorted(qualified["roles"])),
            qualified["suite_id"], qualified["suite_version"],
        )
        applicable = [candidate for candidate in all_qualifications if (
            candidate.envelope.payload["manifest_digest"], candidate.envelope.payload["capability_id"],
            tuple(sorted(candidate.envelope.payload["roles"])), candidate.envelope.payload["suite_id"],
            candidate.envelope.payload["suite_version"],
        ) == qualification_key]
        observed_at = datetime.fromisoformat(qualified["observed_at"].replace("Z", "+00:00")).astimezone(UTC)
        newer = [candidate for candidate in applicable if datetime.fromisoformat(candidate.envelope.payload["observed_at"].replace("Z", "+00:00")).astimezone(UTC) > observed_at]
        if newer:
            raise ConfigurationError("assistant adapter qualification is not the newest applicable observation")
        tied = [candidate for candidate in applicable if datetime.fromisoformat(candidate.envelope.payload["observed_at"].replace("Z", "+00:00")).astimezone(UTC) == observed_at]
        if len({candidate.envelope.payload["result"] for candidate in tied}) > 1:
            heads = [candidate for candidate in tied if not any((candidate.envelope.object_id, other.envelope.object_id) in supersessions for other in tied)]
            if len(heads) != 1 or heads[0].envelope.object_id != record.envelope.object_id:
                raise ConfigurationError("equal-time qualification PASS/FAIL is ambiguous")
        if carried_source.availability(carried_source.connection_query(connection), record, manifest, events, now=datetime.now(UTC)) != "AVAILABLE":
            raise ConfigurationError("assistant adapter qualification is unavailable")
        qualification_configuration = (binding["qualification_config_digest"]
                                       if "qualification_config_digest" in binding
                                       else p["configuration_digest"])
        # Qualification records name the Fleet capability role ``review``;
        # the closed assistant profile names the corresponding invocation
        # role ``reviewer``.  This semantic projection is available only to
        # the parser-gated Step 5B extended binding.
        roles_match = (tuple(p["roles"]) == ("reviewer",)
                       and tuple(qualified["roles"]) == ("review",)
                       if "qualification_config_digest" in binding
                       else tuple(p["roles"]) == tuple(qualified["roles"]))
        if (any(p[name] != qualified[name] for name in ("provider", "model", "build", "harness_digest"))
                or qualification_configuration != qualified["config_digest"]
                or not roles_match):
            raise ConfigurationError("assistant adapter identity does not match qualification")

        endpoint = p["endpoint_binding"]
        if endpoint is not None:
            if endpoint["model_id"] != p["model"] or endpoint["endpoint_id"] != qualified["endpoint_id"]:
                raise ConfigurationError("assistant adapter endpoint profile identity is mismatched")
            endpoint_manifest_row = connection.execute(
                "SELECT * FROM endpoint_manifest_imports WHERE manifest_id=? AND payload_sha256=?",
                (endpoint["manifest_id"], endpoint["manifest_digest"]),
            ).fetchone()
            endpoint_manifest = contract_row(endpoint_manifest_row, endpoint["manifest_id"], EndpointManifest.from_object, "manifest_id")
            entry = connection.execute(
                "SELECT * FROM endpoint_manifest_entries WHERE manifest_id=? AND endpoint_id=?",
                (endpoint["manifest_id"], endpoint["endpoint_id"]),
            ).fetchone()
            declared = next((item for item in endpoint_manifest.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint["endpoint_id"]), None)
            declared_target_digest = None if not isinstance(declared, dict) else hashlib.sha256(str(declared["target"]).encode("utf-8")).hexdigest()
            if (entry is None or not isinstance(declared, dict) or entry["target"] != declared["target"]
                    or entry["adapter"] != declared["adapter"] or entry["target_sha256"] != declared_target_digest
                    or endpoint["target_sha256"] != declared_target_digest):
                raise ConfigurationError("assistant adapter endpoint manifest entry is inconsistent")
            catalog_row = connection.execute(
                "SELECT * FROM endpoint_catalog_observations WHERE observation_id=? AND payload_sha256=?",
                (endpoint["catalog_observation_id"], endpoint["catalog_observation_digest"]),
            ).fetchone()
            if catalog_row is None:
                raise ConfigurationError("assistant adapter endpoint catalog evidence is unavailable")
            try:
                catalog = _validate_replayed_observation(
                    json.loads(catalog_row["payload_json"]), catalog_row,
                    manifest=endpoint_manifest, endpoint_id=endpoint["endpoint_id"],
                    target_sha256=endpoint["target_sha256"], actor=catalog_row["recorded_by"], reason=catalog_row["reason"],
                )
            except (TypeError, ValueError, ConfigurationError) as exc:
                raise ConfigurationError("assistant adapter endpoint catalog evidence is malformed") from exc
            latest = connection.execute(
                "SELECT observation_id,payload_sha256,outcome FROM endpoint_catalog_observations WHERE manifest_id=? AND manifest_digest=? AND endpoint_id=? AND target_sha256=? ORDER BY sequence_id DESC LIMIT 1",
                (endpoint["manifest_id"], endpoint["manifest_digest"], endpoint["endpoint_id"], endpoint["target_sha256"]),
            ).fetchone()
            if (latest is None or tuple(latest) != (endpoint["catalog_observation_id"], endpoint["catalog_observation_digest"], "OBSERVED")
                    or catalog["outcome"] != "OBSERVED" or endpoint["model_id"] not in catalog["catalog"]["model_ids"]
                    or catalog["catalog"]["catalog_sha256"] != qualified["catalog_digest"]):
                raise ConfigurationError("assistant adapter endpoint catalog binding is not current")

    @staticmethod
    def _append(connection: Any, table: str, identity: str, ident: str, body: dict[str, Any], columns: Mapping[str, Any]) -> str:
        digest = payload_sha256(body)
        rendered = canonical_json_bytes(body).decode("utf-8")
        old = connection.execute(f"SELECT * FROM {table} WHERE {identity}=?", (ident,)).fetchone()
        if old is not None:
            if old["payload_sha256"] != digest or old["payload_json"] != rendered or any(old[name] != value for name, value in columns.items() if name != "recorded_at"):
                raise ConfigurationError("adapter evidence immutable replay conflict")
            return digest
        collision = connection.execute(f"SELECT 1 FROM {table} WHERE payload_sha256=?", (digest,)).fetchone()
        if collision is not None:
            raise ConfigurationError("adapter evidence digest collision")
        names = [identity, "payload_sha256", "payload_json", *columns]
        connection.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})", (ident, digest, rendered, *columns.values()))
        return digest

    def append_assistant_profile(self, item: AssistantAdapterProfile, *, actor: str, reason: str, connection: Any | None = None) -> str:
        item = AssistantAdapterProfile.from_object(item.to_object(), self.registry)
        p = item.envelope.payload
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as connection:
            self._validate_assistant_binding(connection, item)
            return self._append(connection, "assistant_adapter_profiles", "adapter_id", item.envelope.object_id, item.to_object()["payload"], {"schema_version": "1.0", "adapter_kind": p["adapter_kind"], "adapter_protocol": p["adapter_protocol"], "recorded_at": utc_now(), "recorded_by": _id(actor, "actor"), "reason": _text(reason, "reason")})

    def append_runtime_profile(self, item: RuntimeAdapterProfile, *, actor: str, reason: str) -> str:
        item = RuntimeAdapterProfile.from_object(item.to_object(), self.registry)
        p = item.envelope.payload
        with self.db.transaction() as connection:
            return self._append(connection, "runtime_adapter_profiles", "runtime_adapter_id", item.envelope.object_id, item.to_object()["payload"], {"schema_version": "1.0", "adapter_kind": p["adapter_kind"], "adapter_protocol": p["adapter_protocol"], "recorded_at": utc_now(), "recorded_by": _id(actor, "actor"), "reason": _text(reason, "reason")})

    def append_invocation_intent(self, body: dict[str, Any], *, actor: str, reason: str, connection: Any | None = None) -> str:
        fields = {"invocation_id", "adapter_id", "adapter_digest", "invocation_kind", "role", "repository_id", "base_sha", "candidate_sha", "evidence_digest", "provider", "model", "build", "harness_digest", "configuration_digest", "credential_profile_id", "effective_limits_digest", "session_id", "instance_id", "request_digest", "response_schema_digest", "fallback_chain_digest", "fallback_from_invocation_id", "offline_policy", "idempotency_key", "recorded_at", "actor", "reason"}
        p = _payload(body, fields)
        for name in ("invocation_id", "adapter_id", "repository_id", "session_id", "instance_id", "idempotency_key"):
            _id(p[name], name)
        for name in ("adapter_digest", "harness_digest", "configuration_digest", "effective_limits_digest", "request_digest", "response_schema_digest", "fallback_chain_digest"):
            _digest(p[name], name)
        _git_sha(p["base_sha"], "base_sha"); _git_sha(p["candidate_sha"], "candidate_sha", nullable=True)
        _digest(p["evidence_digest"], "evidence_digest", nullable=True)
        _id(p["fallback_from_invocation_id"], "fallback_from_invocation_id") if p["fallback_from_invocation_id"] is not None else None
        for name in ("provider", "model", "build"):
            _text(p[name], name)
        _id(p["credential_profile_id"], "credential_profile_id") if p["credential_profile_id"] is not None else None
        _aware(p["recorded_at"], "recorded_at")
        if _id(p["actor"], "actor") != _id(actor, "actor") or _text(p["reason"], "reason") != _text(reason, "reason"):
            raise ConfigurationError("adapter invocation audit binding is invalid")
        if p["invocation_kind"] not in {"PLANNER", "REVIEWER"} or p["role"] != p["invocation_kind"].lower() or p["offline_policy"] not in {"ONLINE", "OFFLINE"}:
            raise ConfigurationError("adapter invocation kind, role, or policy is invalid")
        if (p["invocation_kind"] == "PLANNER") != (p["candidate_sha"] is None and p["evidence_digest"] is None):
            raise ConfigurationError("adapter invocation repository evidence binding is invalid")
        columns = {name: p[name] for name in fields if name not in {"invocation_id", "recorded_at", "actor", "reason"}}
        columns.update(recorded_at=p["recorded_at"], recorded_by=p["actor"], reason=p["reason"])
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as connection:
            profile_row = connection.execute("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id=? AND payload_sha256=?", (p["adapter_id"], p["adapter_digest"])).fetchone()
            if profile_row is None:
                raise ConfigurationError("adapter invocation profile binding is unavailable")
            import json
            profile = AssistantAdapterProfile.from_object({"schema_version": "1.0", "object_id": p["adapter_id"], "payload": json.loads(profile_row["payload_json"]), "payload_sha256": profile_row["payload_sha256"]}, structural_registry())
            if p["role"] not in profile.envelope.payload["roles"]:
                raise ConfigurationError("adapter invocation role is not declared by the bound profile")
            bound = profile.envelope.payload
            if any(p[name] != bound[name] for name in ("provider", "model", "build", "harness_digest", "configuration_digest", "credential_profile_id")) or p["effective_limits_digest"] != payload_sha256({"limits": profile.to_object()["payload"]["limits"]}):
                raise ConfigurationError("adapter invocation identity does not match the bound profile")
            if p["offline_policy"] == "OFFLINE" and (not bound["capabilities"]["offline"] or bound["network_policy"] not in {"DENY_EXTERNAL", "LOCAL_ONLY"}):
                raise ConfigurationError("adapter invocation offline policy does not match the bound profile")
            if p["fallback_from_invocation_id"] is not None:
                prior = connection.execute("SELECT event_type,failure_class FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id DESC LIMIT 1", (p["fallback_from_invocation_id"],)).fetchone()
                if prior is None or prior["event_type"] not in {"FAILED", "BLOCKED", "UNKNOWN"} or prior["failure_class"] not in {"UNAVAILABLE_RUNTIME", "UNAVAILABLE_INFERENCE_ENDPOINT", "PROVIDER_RATE_LIMIT", "TIMEOUT"}:
                    raise ConfigurationError("adapter invocation fallback source is not terminal")
            return self._append(connection, "assistant_invocation_intents", "invocation_id", p["invocation_id"], p, columns)

    def append_invocation_event(self, body: dict[str, Any], *, actor: str, reason: str, connection: Any | None = None) -> str:
        fields = {"event_id", "invocation_id", "event_type", "predecessor_event_id", "predecessor_event_digest", "output_digest", "failure_class", "failure_digest", "recorded_at"}
        p = _payload(body, fields)
        _id(p["event_id"], "event_id"); _id(p["invocation_id"], "invocation_id"); _aware(p["recorded_at"], "recorded_at")
        _id(p["predecessor_event_id"], "predecessor_event_id") if p["predecessor_event_id"] is not None else None
        _digest(p["predecessor_event_digest"], "predecessor_event_digest", nullable=True)
        _digest(p["output_digest"], "output_digest", nullable=True); _digest(p["failure_digest"], "failure_digest", nullable=True)
        _text(p["failure_class"], "failure_class", nullable=True)
        if p["event_type"] not in _EVENTS or (p["predecessor_event_id"] is None) != (p["predecessor_event_digest"] is None):
            raise ConfigurationError("adapter invocation predecessor or event is invalid")
        success = p["event_type"] in {"SUCCEEDED", "CLARIFICATION"}
        failed = p["event_type"] in _TERMINAL - {"SUCCEEDED", "CLARIFICATION"}
        if (p["event_type"] == "STARTED" and any(p[k] is not None for k in ("output_digest", "failure_class", "failure_digest"))) or (success and (p["output_digest"] is None or p["failure_class"] is not None or p["failure_digest"] is not None)) or (failed and (p["output_digest"] is not None or p["failure_class"] is None or p["failure_digest"] is None)):
            raise ConfigurationError("adapter invocation terminal evidence is invalid")
        columns = {name: p[name] for name in fields if name not in {"event_id", "recorded_at"}}
        columns.update(recorded_at=p["recorded_at"], recorded_by=_id(actor, "actor"), reason=_text(reason, "reason"))
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as connection:
            old = connection.execute("SELECT payload_sha256 FROM assistant_invocation_events WHERE event_id=?", (p["event_id"],)).fetchone()
            if old is None:
                tail = connection.execute("SELECT event_id,payload_sha256,event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id DESC LIMIT 1", (p["invocation_id"],)).fetchone()
                if tail is None:
                    if p["event_type"] != "STARTED" or p["predecessor_event_id"] is not None:
                        raise ConfigurationError("adapter invocation must begin with STARTED")
                elif p["event_type"] == "STARTED":
                    raise ConfigurationError("adapter invocation may have only one STARTED event")
                elif tail["event_type"] in _TERMINAL or (p["predecessor_event_id"], p["predecessor_event_digest"]) != (tail["event_id"], tail["payload_sha256"]):
                    raise ConfigurationError("adapter invocation events must be one unforked chain")
            return self._append(connection, "assistant_invocation_events", "event_id", p["event_id"], p, columns)

    def append_runtime_binding(self, body: dict[str, Any], *, actor: str, reason: str) -> str:
        fields = {"runner_id", "attempt_id", "runtime_adapter_id", "runtime_adapter_digest", "fleet_id", "manifest_digest", "capability_id", "activation_event_id", "activation_event_digest", "activation_epoch", "qualification_id", "qualification_digest", "qualification_expiry", "endpoint_id", "target_sha256", "catalog_observation_id", "catalog_observation_digest", "model_id", "configuration_digest", "harness_digest", "resource_digest", "task_id", "dispatch_id", "worktree_id", "base_sha", "read_scope_digest", "write_scope_digest", "checks_digest", "limits_digest", "lease_id", "recorded_at"}
        p = _payload(body, fields)
        for name in ("runner_id", "attempt_id", "runtime_adapter_id", "fleet_id", "capability_id", "activation_event_id", "qualification_id", "endpoint_id", "catalog_observation_id", "model_id", "task_id", "dispatch_id", "worktree_id", "lease_id"):
            _id(p[name], name)
        for name in ("runtime_adapter_digest", "manifest_digest", "activation_event_digest", "qualification_digest", "target_sha256", "catalog_observation_digest", "configuration_digest", "harness_digest", "resource_digest", "read_scope_digest", "write_scope_digest", "checks_digest", "limits_digest"):
            _digest(p[name], name)
        _git_sha(p["base_sha"], "base_sha")
        if isinstance(p["activation_epoch"], bool) or not isinstance(p["activation_epoch"], int) or p["activation_epoch"] < 0:
            raise ConfigurationError("runtime binding activation epoch is invalid")
        _aware(p["qualification_expiry"], "qualification_expiry"); _aware(p["recorded_at"], "recorded_at")
        columns = {name: p[name] for name in fields if name not in {"runner_id", "recorded_at"}}
        columns.update(recorded_at=p["recorded_at"], recorded_by=_id(actor, "actor"), reason=_text(reason, "reason"))
        with self.db.transaction() as connection:
            run = connection.execute("SELECT runner_id,attempt_id,task_id,dispatch_id,runtime_kind,state,pid,boot_id,process_start_ticks,control_socket_path,session_id FROM runtime_runs WHERE runner_id=? AND attempt_id=?", (p["runner_id"], p["attempt_id"])).fetchone()
            if run is None or run["task_id"] != p["task_id"] or run["dispatch_id"] != p["dispatch_id"] or run["runtime_kind"] != "omp-acp" or run["state"] != "PREPARED" or any(run[name] is not None for name in ("pid", "boot_id", "process_start_ticks", "control_socket_path", "session_id")):
                raise ConfigurationError("runtime binding requires the exact unlaunched PREPARED runtime run")
            fleet = connection.execute("SELECT 1 FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (p["fleet_id"], p["manifest_digest"])).fetchone()
            activation = connection.execute("SELECT 1 FROM fleet_activation_events WHERE event_id=? AND payload_sha256=? AND fleet_id=? AND manifest_digest=? AND event_type='ACTIVATED'", (p["activation_event_id"], p["activation_event_digest"], p["fleet_id"], p["manifest_digest"])).fetchone()
            qualification = connection.execute("SELECT 1 FROM qualification_records WHERE qualification_id=? AND payload_sha256=? AND manifest_digest=? AND capability_id=? AND endpoint_id=? AND result='PASS' AND expires_at=?", (p["qualification_id"], p["qualification_digest"], p["manifest_digest"], p["capability_id"], p["endpoint_id"], p["qualification_expiry"])).fetchone()
            worktree = connection.execute("SELECT 1 FROM worktrees WHERE worktree_id=? AND task_id=? AND attempt_id=? AND base_sha=?", (p["worktree_id"], p["task_id"], p["attempt_id"], p["base_sha"])).fetchone()
            lease = connection.execute("SELECT 1 FROM leases WHERE lease_id=? AND task_id=? AND attempt_id=? AND worktree_id=?", (p["lease_id"], p["task_id"], p["attempt_id"], p["worktree_id"])).fetchone()
            catalog = connection.execute("SELECT 1 FROM endpoint_catalog_observations WHERE observation_id=? AND payload_sha256=? AND endpoint_id=? AND target_sha256=? AND outcome='OBSERVED'", (p["catalog_observation_id"], p["catalog_observation_digest"], p["endpoint_id"], p["target_sha256"])).fetchone()
            if not all((fleet, activation, qualification, worktree, lease, catalog)):
                raise ConfigurationError("runtime binding tuple does not replay durable Fleet, endpoint, worktree, and lease evidence")
            return self._append(connection, "runtime_adapter_bindings", "runner_id", p["runner_id"], p, columns)

    def append_usage(self, body: dict[str, Any], *, actor: str, connection: Any | None = None) -> str:
        fields = {"observation_id", "invocation_id", "runner_id", "source", "observed_at", *_USAGE_NUMBERS, "currency", "utilization", "reason"}
        p = _payload(body, fields); _id(p["observation_id"], "observation_id"); _aware(p["observed_at"], "observed_at")
        if p["source"] not in {"CONTROLLER_OBSERVED", "ADAPTER_REPORTED", "PROVIDER_REPORTED"} or (p["invocation_id"] is None) == (p["runner_id"] is None):
            raise ConfigurationError("adapter usage binding or source is invalid")
        if p["invocation_id"] is not None: _id(p["invocation_id"], "invocation_id")
        if p["runner_id"] is not None: _id(p["runner_id"], "runner_id")
        for name in _USAGE_NUMBERS:
            if p[name] is not None and (isinstance(p[name], bool) or not isinstance(p[name], int) or p[name] < 0):
                raise ConfigurationError("adapter usage numeric value is invalid")
        if p["utilization"] is not None and (isinstance(p["utilization"], bool) or not isinstance(p["utilization"], (int, float)) or not math.isfinite(p["utilization"]) or not 0 <= p["utilization"] <= 1):
            raise ConfigurationError("adapter usage utilization is invalid")
        _text(p["currency"], "currency", nullable=True); _text(p["reason"], "reason", nullable=True)
        if p["currency"] is not None and (len(p["currency"]) != 3 or not p["currency"].isupper() or not p["currency"].isalpha()):
            raise ConfigurationError("adapter usage currency is invalid")
        if (p["cost_minor"] is None) != (p["currency"] is None) or (any(p[name] is None for name in (*_USAGE_NUMBERS, "utilization")) != (p["reason"] is not None)):
            raise ConfigurationError("adapter usage null provenance is invalid")
        columns = {name: p[name] for name in fields if name not in {"observation_id"}}
        columns.update(recorded_at=utc_now(), recorded_by=_id(actor, "actor"))
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as connection:
            return self._append(connection, "adapter_usage_observations", "observation_id", p["observation_id"], p, columns)

    def replay(self, *, connection: Any | None = None) -> dict[str, int]:
        """Verify canonical storage, projections, chains, and runtime usage bindings."""
        with (nullcontext(connection) if connection is not None else self.db.transaction(immediate=False)) as connection:
            self.db._verify_adapter_evidence_shape(connection)
            counts: dict[str, int] = {}
            for table, identity in (("assistant_adapter_profiles", "adapter_id"), ("runtime_adapter_profiles", "runtime_adapter_id"), ("assistant_invocation_intents", "invocation_id"), ("assistant_invocation_events", "event_id"), ("runtime_adapter_bindings", "runner_id"), ("adapter_usage_observations", "observation_id")):
                rows = connection.execute(f"SELECT * FROM {table} ORDER BY sequence_id").fetchall(); counts[table] = len(rows)
                for row in rows:
                    try:
                        import json
                        body = json.loads(row["payload_json"])
                    except Exception as exc:
                        raise ConfigurationError("adapter evidence payload cannot replay") from exc
                    if canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or payload_sha256(body) != row["payload_sha256"] or body.get(identity) != row[identity]:
                        raise ConfigurationError("adapter evidence canonical replay failed")
                    # Every frozen payload field which has a relational
                    # projection must agree byte-for-byte with that projection.
                    if any(name in row.keys() and row[name] != value for name, value in body.items()):
                        raise ConfigurationError("adapter evidence projection replay failed")
                    if table == "assistant_adapter_profiles":
                        parsed = AssistantAdapterProfile.from_object({"schema_version": "1.0", "object_id": row["adapter_id"], "payload": body, "payload_sha256": row["payload_sha256"]}, structural_registry())
                        if parsed.envelope.payload["adapter_kind"] != row["adapter_kind"] or parsed.envelope.payload["adapter_protocol"] != row["adapter_protocol"] or row["schema_version"] != "1.0":
                            raise ConfigurationError("assistant adapter profile projection replay failed")
                        self._validate_assistant_binding(connection, parsed)
                    if table == "runtime_adapter_profiles":
                        parsed = RuntimeAdapterProfile.from_object({"schema_version": "1.0", "object_id": row["runtime_adapter_id"], "payload": body, "payload_sha256": row["payload_sha256"]}, structural_registry())
                        if parsed.envelope.payload["adapter_kind"] != row["adapter_kind"] or parsed.envelope.payload["adapter_protocol"] != row["adapter_protocol"] or row["schema_version"] != "1.0":
                            raise ConfigurationError("runtime adapter profile projection replay failed")
                    if table in {"assistant_invocation_intents", "assistant_invocation_events", "runtime_adapter_bindings"}:
                        _aware(body["recorded_at"], "recorded_at")
                    if table == "assistant_invocation_intents" and (body["actor"] != row["recorded_by"] or body["reason"] != row["reason"]):
                        raise ConfigurationError("adapter invocation audit replay failed")
                    if table == "adapter_usage_observations":
                        _aware(body["observed_at"], "observed_at")
                        complete = all(body[name] is not None for name in (*_USAGE_NUMBERS, "utilization"))
                        if complete != (body["reason"] is None):
                            raise ConfigurationError("adapter usage null provenance replay failed")
            for invocation in connection.execute("SELECT invocation_id FROM assistant_invocation_intents"):
                events = connection.execute("SELECT event_id,payload_sha256,event_type,predecessor_event_id,predecessor_event_digest FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (invocation["invocation_id"],)).fetchall()
                if events and (events[0]["event_type"] != "STARTED" or events[0]["predecessor_event_id"] is not None): raise ConfigurationError("adapter invocation replay start failed")
                if len(events) > 2 or (len(events) == 2 and events[1]["event_type"] not in _TERMINAL): raise ConfigurationError("adapter invocation replay fork failed")
                for previous, current in zip(events, events[1:]):
                    if (current["predecessor_event_id"], current["predecessor_event_digest"]) != (previous["event_id"], previous["payload_sha256"]): raise ConfigurationError("adapter invocation replay chain failed")
            for row in connection.execute("SELECT * FROM assistant_invocation_intents"):
                import json
                body = json.loads(row["payload_json"])
                profile_row = connection.execute("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id=? AND payload_sha256=?", (body["adapter_id"], body["adapter_digest"])).fetchone()
                if profile_row is None: raise ConfigurationError("adapter invocation profile replay failed")
                profile = AssistantAdapterProfile.from_object({"schema_version":"1.0", "object_id":body["adapter_id"], "payload":json.loads(profile_row["payload_json"]), "payload_sha256":profile_row["payload_sha256"]}, structural_registry())
                bound = profile.envelope.payload
                if body["role"] not in bound["roles"] or any(body[name] != bound[name] for name in ("provider","model","build","harness_digest","configuration_digest","credential_profile_id")) or body["effective_limits_digest"] != payload_sha256({"limits":profile.to_object()["payload"]["limits"]}) or (body["offline_policy"] == "OFFLINE" and (not bound["capabilities"]["offline"] or bound["network_policy"] not in {"DENY_EXTERNAL","LOCAL_ONLY"})):
                    raise ConfigurationError("adapter invocation semantic replay failed")
                if body["fallback_from_invocation_id"] is not None:
                    prior = connection.execute("SELECT event_type,failure_class FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id DESC LIMIT 1", (body["fallback_from_invocation_id"],)).fetchone()
                    if prior is None or prior["event_type"] not in {"FAILED","BLOCKED","UNKNOWN"} or prior["failure_class"] not in {"UNAVAILABLE_RUNTIME","UNAVAILABLE_INFERENCE_ENDPOINT","PROVIDER_RATE_LIMIT","TIMEOUT"}: raise ConfigurationError("adapter invocation fallback replay failed")
            for row in connection.execute("SELECT * FROM runtime_adapter_bindings"):
                import json
                body = json.loads(row["payload_json"])
                checks = (
                    connection.execute("SELECT 1 FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (body["fleet_id"],body["manifest_digest"])).fetchone(),
                    connection.execute("SELECT 1 FROM fleet_activation_events WHERE event_id=? AND payload_sha256=? AND fleet_id=? AND manifest_digest=? AND event_type='ACTIVATED'", (body["activation_event_id"],body["activation_event_digest"],body["fleet_id"],body["manifest_digest"])).fetchone(),
                    connection.execute("SELECT 1 FROM qualification_records WHERE qualification_id=? AND payload_sha256=? AND manifest_digest=? AND capability_id=? AND endpoint_id=? AND result='PASS' AND expires_at=?", (body["qualification_id"],body["qualification_digest"],body["manifest_digest"],body["capability_id"],body["endpoint_id"],body["qualification_expiry"])).fetchone(),
                    connection.execute("SELECT 1 FROM worktrees WHERE worktree_id=? AND task_id=? AND attempt_id=? AND base_sha=?", (body["worktree_id"],body["task_id"],body["attempt_id"],body["base_sha"])).fetchone(),
                    connection.execute("SELECT 1 FROM leases WHERE lease_id=? AND task_id=? AND attempt_id=? AND worktree_id=?", (body["lease_id"],body["task_id"],body["attempt_id"],body["worktree_id"])).fetchone(),
                    connection.execute("SELECT 1 FROM endpoint_catalog_observations WHERE observation_id=? AND payload_sha256=? AND endpoint_id=? AND target_sha256=? AND outcome='OBSERVED'", (body["catalog_observation_id"],body["catalog_observation_digest"],body["endpoint_id"],body["target_sha256"])).fetchone(),
                )
                if not all(checks): raise ConfigurationError("runtime binding semantic replay failed")
            if connection.execute("PRAGMA foreign_key_check").fetchall(): raise ConfigurationError("adapter evidence foreign key replay failed")
            return counts
