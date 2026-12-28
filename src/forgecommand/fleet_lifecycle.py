"""Purely logical, immutable FleetManifest activation and override state.

This module intentionally has no runtime adapters.  In particular, appending
an activation event neither opens an endpoint nor changes worker_capabilities;
the only effect is durable controller evidence and a derived status view.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Callable, Mapping, Sequence

from . import carried_source, operator_commands as oc
from .capabilities import is_known_tier, tier_rank
from .contracts import TaskBrief
from .contract_ledger import ContractLedger
from .database import Database, utc_now
from .environment_contracts import (
    FleetManifest, QualificationEvent, QualificationRecord, canonical_json_bytes,
    effective_time_limits, payload_sha256, validate_qualification_binding,
)
from .errors import ConfigurationError
from .policy import RISK_ORDER
from .orchestration import PlanSpec


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _time(value: str, *, label: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise ConfigurationError(f"{label} must be ISO-8601") from exc
    if result.tzinfo is None:
        raise ConfigurationError(f"{label} must include timezone")
    return result.astimezone(UTC)


def _identifier(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 128 or any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise ConfigurationError(f"{label} is invalid")
    return value


def _as_refs(value: Any, *, label: str) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > 128:
        raise ConfigurationError(f"{label} must be a bounded array")
    refs: list[dict[str, str]] = []
    for raw in value:
        if not isinstance(raw, dict) or set(raw) != {"qualification_id", "payload_sha256"}:
            raise ConfigurationError(f"{label} reference is invalid")
        ident = _identifier(raw["qualification_id"], label=f"{label} qualification ID")
        digest = raw["payload_sha256"]
        if not isinstance(digest, str) or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ConfigurationError(f"{label} digest is invalid")
        refs.append({"qualification_id": ident, "payload_sha256": digest})
    if len({(item["qualification_id"], item["payload_sha256"]) for item in refs}) != len(refs):
        raise ConfigurationError(f"{label} must not duplicate references")
    return sorted(refs, key=lambda item: (item["qualification_id"], item["payload_sha256"]))


class FleetLifecycle:
    """Controller-private lifecycle; all decisions are repeatable from SQLite."""

    def __init__(self, database: Database, ledger: ContractLedger, *, audit: Callable[..., None], controller_version: str, policy_version: str, clock: Callable[[], datetime] | None = None,
                 dispatch_grade: Callable[[Any, QualificationRecord, FleetManifest, datetime], str | None] | None = None, settings_of: Callable[[], Any] | None = None):
        self.db, self.ledger, self._audit = database, ledger, audit
        self._settings_of = settings_of       # R22-ADD-ROLES: only to print each server's recorded telemetry source in the commands it suggests (None prints the example)
        self.controller_version, self.policy_version = controller_version, policy_version
        self._clock = clock or (lambda: datetime.now(UTC))
        # FC-48f1: the dispatch-grade check (connection, record, manifest, now) -> reason code or None.  The controller wires the real one (it knows the running build,
        # the state root and the configured runtime); without one nothing is dispatch-grade, so activation fails closed.
        self._dispatch_grade = dispatch_grade

    def _dispatch_refusal(self, record: QualificationRecord, manifest: FleetManifest, now: datetime) -> str | None:
        """Why dispatch would refuse this record (a reason code), or None when it would accept it."""
        if self._dispatch_grade is None:
            return "DISPATCH_GRADE_CHECK_UNAVAILABLE"
        try:
            with self.db.transaction(immediate=False) as connection:
                return self._dispatch_grade(connection, record, manifest, now)
        except Exception:  # noqa: BLE001 - fail closed
            return "DISPATCH_GRADE_CHECK_FAILED"

    def _now(self, value: datetime | None = None) -> datetime:
        now = value or self._clock()
        if now.tzinfo is None:
            raise ConfigurationError("fleet lifecycle clock must include timezone")
        return now.astimezone(UTC)

    def _fleet(self, fleet_id: str, manifest_digest: str | None = None) -> FleetManifest:
        """The NEWEST version of a Fleet id, or exactly the version with ``manifest_digest`` (any version of that id; D-016)."""
        identifier = _identifier(fleet_id, label="fleet ID")
        fleet = self.ledger.get_fleet(identifier, manifest_digest)
        if fleet is None:
            if manifest_digest is not None and self.ledger.get_fleet(identifier) is not None:
                raise ConfigurationError("fleet manifest digest is not exact")
            raise ConfigurationError("fleet manifest is unknown")
        return fleet

    @staticmethod
    def _payload(row: Any) -> dict[str, Any]:
        try:
            value = json.loads(str(row["payload_json"]))
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConfigurationError("fleet lifecycle ledger payload is malformed") from exc
        if not isinstance(value, dict) or payload_sha256(value) != row["payload_sha256"]:
            raise ConfigurationError("fleet lifecycle ledger payload digest is malformed")
        return value

    @staticmethod
    def _activation_row_valid(row: Any) -> dict[str, Any]:
        p = FleetLifecycle._payload(row)
        fields = {"event_id", "event_type", "fleet_id", "manifest_digest", "predecessor", "plan_digest", "plan_binding", "deployment_profile_id", "resource_snapshot", "resource_snapshot_digest", "qualification_snapshot", "qualification_snapshot_digest", "network_posture", "network_posture_digest", "confirmation_ids", "occurred_at", "actor", "reason"}
        if set(p) != fields or p["event_id"] != row["event_id"] or p["event_type"] != row["event_type"] or p["fleet_id"] != row["fleet_id"] or p["manifest_digest"] != row["manifest_digest"]:
            raise ConfigurationError("fleet activation projection is inconsistent")
        predecessor = p["predecessor"]
        expected = (None, None) if predecessor is None else (predecessor.get("event_id"), predecessor.get("payload_sha256")) if isinstance(predecessor, dict) and set(predecessor) == {"event_id", "payload_sha256"} else (object(), object())
        if expected != (row["predecessor_event_id"], row["predecessor_event_digest"]):
            raise ConfigurationError("fleet activation predecessor is inconsistent")
        if any(p[name] != row[name] for name in ("plan_digest", "deployment_profile_id", "resource_snapshot_digest", "qualification_snapshot_digest", "network_posture_digest", "occurred_at")):
            raise ConfigurationError("fleet activation projection is inconsistent")
        if canonical_json_bytes(p["confirmation_ids"]).decode("utf-8") != row["confirmation_ids_json"]:
            raise ConfigurationError("fleet activation confirmation evidence is inconsistent")
        if _digest(p["resource_snapshot"]) != p["resource_snapshot_digest"] or _digest(p["qualification_snapshot"]) != p["qualification_snapshot_digest"] or _digest(p["network_posture"]) != p["network_posture_digest"]:
            raise ConfigurationError("fleet activation evidence digest is inconsistent")
        _as_refs(p["qualification_snapshot"], label="activation qualification snapshot")
        if not isinstance(p["confirmation_ids"], list) or any(not isinstance(item, str) or not item for item in p["confirmation_ids"]):
            raise ConfigurationError("fleet activation confirmation IDs are invalid")
        _time(p["occurred_at"], label="activation occurred_at")
        if not isinstance(p["plan_binding"], dict) or p["plan_binding"].get("plan_digest") != p["plan_digest"]:
            raise ConfigurationError("fleet activation plan binding is inconsistent")
        expected_plan = {key: value for key, value in p["plan_binding"].items() if key not in {"plan_digest", "requires_confirmation", "logical_only"}}
        if _digest(expected_plan) != p["plan_digest"]:
            raise ConfigurationError("fleet activation plan digest is inconsistent")
        return p

    @staticmethod
    def _activation_plan_binding(plan: Mapping[str, Any]) -> dict[str, Any]:
        fields = {"fleet_id", "manifest_digest", "head", "controller_head", "selected_capability_roles", "deployment_profile_id", "resource_snapshot", "qualification_snapshot", "network_posture", "confirmation_ids", "plan_digest", "requires_confirmation", "logical_only"}
        if not isinstance(plan, Mapping) or set(plan) != fields:
            raise ConfigurationError("activation plan is malformed")
        binding = dict(plan)
        expected = {key: value for key, value in binding.items() if key not in {"plan_digest", "requires_confirmation", "logical_only"}}
        if binding["plan_digest"] != _digest(expected):
            raise ConfigurationError("activation plan digest is malformed")
        return binding

    def _activation_chain(self, fleet_id: str) -> list[tuple[Any, dict[str, Any]]]:
        rows = list(self.db.query("SELECT * FROM fleet_activation_events WHERE fleet_id=? ORDER BY sequence_id", (fleet_id,)))
        if not rows:
            return []
        by_id = {str(row["event_id"]): row for row in rows}
        if len(by_id) != len(rows):
            raise ConfigurationError("fleet activation chain has duplicate IDs")
        parsed = {key: self._activation_row_valid(row) for key, row in by_id.items()}
        roots = [row for row in rows if row["predecessor_event_id"] is None]
        children: dict[str, str] = {}
        for row in rows:
            parent = row["predecessor_event_id"]
            if parent is None:
                continue
            parent = str(parent)
            if parent not in by_id or str(by_id[parent]["payload_sha256"]) != str(row["predecessor_event_digest"]):
                raise ConfigurationError("fleet activation predecessor is unknown")
            if parent in children:
                raise ConfigurationError("fleet activation chain has a fork")
            children[parent] = str(row["event_id"])
        if len(roots) != 1:
            raise ConfigurationError("fleet activation chain must have one root")
        chain: list[tuple[Any, dict[str, Any]]] = []
        current = str(roots[0]["event_id"]); seen: set[str] = set()
        while current:
            if current in seen:
                raise ConfigurationError("fleet activation chain has a cycle")
            seen.add(current); chain.append((by_id[current], parsed[current])); current = children.get(current, "")
        if len(chain) != len(rows):
            raise ConfigurationError("fleet activation chain is disconnected")
        return chain

    def _controller_activation_head(self) -> dict[str, str] | None:
        """The newest immutable lifecycle event is the sole logical epoch."""
        rows = self.db.query("SELECT event_id,payload_sha256 FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")
        return None if not rows else {"event_id": str(rows[0]["event_id"]), "payload_sha256": str(rows[0]["payload_sha256"])}

    @staticmethod
    def _manifest_evidence(manifest: FleetManifest) -> tuple[dict[str, Any], dict[str, Any]]:
        p = manifest.envelope.payload
        # Preserve the historical snapshot byte-for-byte for ordinary
        # endpoints.  The only conditional extension is itself authority: the
        # account/host/byte envelope must survive confirmation and activation
        # replay rather than being reduced to generic capacity fields.
        resources = {
            entry["capability_id"]: {
                **{key: entry[key] for key in ("endpoint_id", "resource_profile", "context", "max_output", "slots", "tier", "max_risk", "roles", "tools", "supports_developer_role", "supports_multiple_system_messages")},
                **({"assistant_endpoint": entry["assistant_endpoint"]} if "assistant_endpoint" in entry else {}),
            }
            for entry in p["endpoints"]
        }
        posture = {key: p[key] for key in ("network", "tls", "auth", "lan_http_acknowledgement_digest")}
        return resources, posture

    def _qualification_events(self, qualification_id: str) -> list[QualificationEvent]:
        rows = self.db.query("SELECT event_id FROM qualification_events WHERE record_id=? ORDER BY sequence_id", (qualification_id,))
        return [event for row in rows if (event := self.ledger.get_event(str(row["event_id"]))) is not None]

    def _record_usable(self, record: QualificationRecord, manifest: FleetManifest, *, now: datetime) -> bool:
        try:
            validate_qualification_binding(record, manifest)
        except ConfigurationError:
            return False
        return carried_source.availability(self.db.query, record, manifest, self._qualification_events(record.envelope.object_id), now=now) == "AVAILABLE"

    def _best_records(self, manifest: FleetManifest, *, wanted: set[tuple[str, str, str, str]], now: datetime, strict: bool = True,
                      controller_build: str | None = None, dispatch_grade: bool = False) -> dict[tuple[str, str, str, str], QualificationRecord]:
        """The best usable PASS record bound to exactly this manifest version for each wanted (capability, role, suite, version).

        The newest observation of a key is authoritative: a later FAIL (or revocation, supersession, expiry) leaves the key without a record
        and never lets an older PASS stand in.  ``strict`` raises on an ambiguous equal-time PASS/FAIL; otherwise that key is simply left
        uncovered.  ``controller_build`` additionally requires the record to be bound to that controller build (the dispatch gate does)."""
        newest: dict[tuple[str, str, str, str], QualificationRecord] = {}
        tied: dict[tuple[str, str, str, str], list[QualificationRecord]] = {}
        for record in self.ledger.list_qualifications_for_manifest(manifest.digest):
            p = record.envelope.payload
            for role in p["roles"]:
                key = (p["capability_id"], role, p["suite_id"], p["suite_version"])
                if key not in wanted:
                    continue
                if key not in newest or _time(newest[key].envelope.payload["observed_at"], label="observed_at") < _time(p["observed_at"], label="observed_at"):
                    newest[key], tied[key] = record, [record]
                elif _time(newest[key].envelope.payload["observed_at"], label="observed_at") == _time(p["observed_at"], label="observed_at"):
                    tied.setdefault(key, [newest[key]]).append(record)
        ambiguous: set[tuple[str, str, str, str]] = set()
        for key, candidates in tied.items():
            if len(candidates) < 2 or len({item.envelope.payload["result"] for item in candidates}) < 2:
                continue
            # Equal-time PASS/FAIL is never resolved by incidental insertion
            # order.  Only an explicit immutable supersession edge chooses a
            # single authoritative observation.
            supersessions = {(event.envelope.payload["record_id"], event.envelope.payload["successor_record_id"])
                             for item in candidates for event in self._qualification_events(item.envelope.object_id) if event.envelope.payload["event_type"] == "SUPERSEDED"}
            heads = [item for item in candidates if not any((item.envelope.object_id, other.envelope.object_id) in supersessions for other in candidates)]
            if len(heads) != 1:
                if strict:
                    raise ConfigurationError("equal-time qualification PASS/FAIL is ambiguous")
                ambiguous.add(key)
                continue
            newest[key] = heads[0]
        found: dict[tuple[str, str, str, str], QualificationRecord] = {}
        for key, record in newest.items():
            if key in ambiguous or not self._record_usable(record, manifest, now=now):
                continue
            if controller_build is not None and record.envelope.payload.get("controller_build") != controller_build:
                continue
            if dispatch_grade and self._dispatch_refusal(record, manifest, now) is not None:
                continue   # FC-48f1: a record dispatch would refuse never covers a key (the activation plan would refuse it too)
            found[key] = record
        return found

    def usable_records_for_manifest(self, *, fleet_id: str, manifest_digest: str, now: datetime | None = None,
                                    controller_build: str | None = None) -> dict[tuple[str, str, str, str], QualificationRecord]:
        """Read-only: the best usable PASS record bound to this exact manifest version for every required (capability, role, suite, version) it
        holds one for.  A key without a record is simply absent; nothing here activates anything."""
        manifest = self._fleet(fleet_id, manifest_digest)
        wanted = {(entry["capability_id"], entry["role"], entry["suite_id"], entry["suite_version"]) for entry in manifest.envelope.payload["activation_policy"]["required_suites"]}
        return self._best_records(manifest, wanted=wanted, now=self._now(now), strict=False, controller_build=controller_build)

    def _snapshot_for_manifest(self, manifest: FleetManifest, *, wanted: set[tuple[str, str, str, str]], now: datetime) -> list[dict[str, str]]:
        found = self._best_records(manifest, wanted=wanted, now=now, dispatch_grade=True)
        if set(found) != wanted:
            missing = sorted("/".join(key) for key in wanted - set(found))
            raise ConfigurationError("activation requires fresh PASS qualification: " + ",".join(missing))
        # One exact QualificationRecord may intentionally cover several roles
        # in the same suite.  The activation snapshot binds records, not role
        # edges, so retain that immutable record once while ``covered`` below
        # expands all of its qualified roles.
        references = {
            (record.envelope.object_id, record.digest): {
                "qualification_id": record.envelope.object_id,
                "payload_sha256": record.digest,
            }
            for record in found.values()
        }
        return _as_refs(list(references.values()), label="activation qualification snapshot")

    def uncovered_message(self, manifest: FleetManifest, uncovered: set[tuple[str, str, str, str]]) -> str:
        """Plain words naming each model and role the snapshot leaves without a usable PASS qualification, and what to do."""
        endpoints = {str(item["capability_id"]): item for item in manifest.envelope.payload["endpoints"]}
        by_endpoint: dict[str, list[str]] = {}
        for capability, role, _suite, _version in sorted(uncovered):
            item = endpoints.get(capability)
            label = capability if item is None else f"{item['endpoint_id']} (model {item['model']})"
            by_endpoint.setdefault(label, [])
            if role not in by_endpoint[label]:
                by_endpoint[label].append(role)
        listed = "; ".join(f"{label}: {', '.join(roles)}" for label, roles in sorted(by_endpoint.items()))
        return (f"Fleet {manifest.envelope.object_id} was not activated because these models would be in the Fleet but could not take work, since no usable PASS "
                f"qualification for this Fleet version covers them: {listed}. Qualify each of them for this Fleet version ("
                + " and ".join(f"`{oc.qualification_run_command(self._settings_of() if self._settings_of else None, name, manifest.envelope.object_id)}`" for name in sorted({str(endpoints[cap]['endpoint_id']) for cap, *_ in uncovered if cap in endpoints}))
                + f"), then activate; or requalify the whole Fleet (`{oc.requalify_fleet_command()}`).")

    def plan_activation(self, *, fleet_id: str, manifest_digest: str | None = None, qualification_snapshot: Sequence[Mapping[str, str]] | None = None, confirmation_ids: Sequence[str] = (), selected_capability_roles: Sequence[Mapping[str, str]] | None = None, now: datetime | None = None) -> dict[str, Any]:
        current = self._now(now); manifest = self._fleet(fleet_id, manifest_digest)
        chain = self._activation_chain(manifest.envelope.object_id)
        head = None if not chain else {"event_id": str(chain[-1][0]["event_id"]), "payload_sha256": str(chain[-1][0]["payload_sha256"])}
        all_required = {(entry["capability_id"], entry["role"], entry["suite_id"], entry["suite_version"])
                        for entry in manifest.envelope.payload["activation_policy"]["required_suites"]}
        if selected_capability_roles is None:
            selected = sorted({(capability, role) for capability, role, _suite, _version in all_required})
        else:
            if not isinstance(selected_capability_roles, Sequence) or not selected_capability_roles:
                raise ConfigurationError("activation must select a non-empty capability/role subset")
            selected = []
            for item in selected_capability_roles:
                if not isinstance(item, Mapping) or set(item) != {"capability_id", "role"}:
                    raise ConfigurationError("activation selected capability/role is invalid")
                selected.append((_identifier(item["capability_id"], label="selected capability ID"), _identifier(item["role"], label="selected role")))
            if len(set(selected)) != len(selected): raise ConfigurationError("activation selected capability/role duplicates")
            selected.sort()
        wanted = {item for item in all_required if (item[0], item[1]) in set(selected)}
        if not wanted: raise ConfigurationError("activation selected capability/role has no required suite")
        snapshot = self._snapshot_for_manifest(manifest, wanted=wanted, now=current) if qualification_snapshot is None else _as_refs(list(qualification_snapshot), label="activation qualification snapshot")
        # Every caller-selected reference must be exact, fresh evidence; this
        # closes the plan/apply TOCTOU gap when activate re-runs the plan.
        for ref in snapshot:
            record = self.ledger.get_qualification(ref["qualification_id"])
            if record is None or record.digest != ref["payload_sha256"] or not self._record_usable(record, manifest, now=current):
                raise ConfigurationError("activation qualification snapshot is unavailable")
            refusal = self._dispatch_refusal(record, manifest, current)
            if refusal is not None:
                raise ConfigurationError(f"Fleet {manifest.envelope.object_id} was not activated: qualification record {record.envelope.object_id} would be refused when work is dispatched "
                                         f"({refusal}), so activating it would show models as ready that cannot take work. Requalify that model "
                                         f"(`{oc.requalify_fleet_command()}`) so the new record matches this controller build and its stored agent tool, then activate.")
        covered: set[tuple[str, str, str, str]] = set()
        for ref in snapshot:
            record = self.ledger.get_qualification(ref["qualification_id"])
            assert record is not None  # validated immediately above
            p = record.envelope.payload
            covered.update((p["capability_id"], role, p["suite_id"], p["suite_version"]) for role in p["roles"])
        # The whole manifest must be covered, not only the roles the caller selected: a model that is in the Fleet without a usable
        # qualification for one of its roles would take no work for that role while everything looks active (F-053).
        if not all_required <= covered:
            raise ConfigurationError(self.uncovered_message(manifest, all_required - covered))
        resources, posture = self._manifest_evidence(manifest)
        confirms = list(confirmation_ids)
        if len(set(confirms)) != len(confirms) or any(not isinstance(item, str) or not item for item in confirms):
            raise ConfigurationError("activation confirmation IDs are invalid")
        body = {"fleet_id": manifest.envelope.object_id, "manifest_digest": manifest.digest, "head": head, "controller_head": self._controller_activation_head(), "selected_capability_roles": [{"capability_id": capability, "role": role} for capability, role in selected],
                "deployment_profile_id": manifest.envelope.payload["deployment_profile_id"], "resource_snapshot": resources,
                "qualification_snapshot": snapshot, "network_posture": posture, "confirmation_ids": confirms}
        return {**body, "plan_digest": _digest(body), "requires_confirmation": manifest.envelope.payload["activation_policy"]["confirmation_required"], "logical_only": True}

    def record_confirmation(self, *, confirmation_id: str, confirmation_type: str, fleet_id: str,
                            plan_digest: str, deployment_profile_id: str,
                            network_posture_digest: str, expires_at: str, actor: str,
                            reason: str, manifest_digest: str | None = None) -> dict[str, Any]:
        """Append a controller-owned acknowledgement; activation never creates one."""
        confirmation_id = _identifier(confirmation_id, label="confirmation ID")
        actor = _identifier(actor, label="confirmation actor")
        if confirmation_type not in {"FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY", "PROFILE_CHANGE"}:
            raise ConfigurationError("confirmation type is invalid")
        manifest = self._fleet(fleet_id, manifest_digest)  # the plan's exact version; the newest when none is named
        if deployment_profile_id != manifest.envelope.payload["deployment_profile_id"]:
            raise ConfigurationError("confirmation deployment profile is not exact")
        for label, value in (("confirmation plan", plan_digest), ("confirmation network posture", network_posture_digest)):
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise ConfigurationError(label + " digest is invalid")
        if _time(expires_at, label="confirmation expiry") <= self._now():
            raise ConfigurationError("confirmation is expired")
        if not isinstance(reason, str) or not reason.strip():
            raise ConfigurationError("confirmation reason is required")
        payload = {"confirmation_id": confirmation_id, "confirmation_type": confirmation_type,
                   "fleet_id": fleet_id, "plan_digest": plan_digest,
                   "deployment_profile_id": deployment_profile_id,
                   "network_posture_digest": network_posture_digest,
                   "expires_at": expires_at, "actor": actor, "reason": reason.strip()}
        digest = _digest(payload)
        with self.db.transaction() as connection:
            old = connection.execute("SELECT * FROM fleet_confirmation_records WHERE confirmation_id=?", (confirmation_id,)).fetchone()
            if old is not None:
                try: stored = json.loads(str(old["payload_json"]))
                except json.JSONDecodeError as exc: raise ConfigurationError("confirmation evidence is malformed") from exc
                if stored != payload or str(old["payload_sha256"]) != digest or old["actor"] != actor:
                    raise ConfigurationError("immutable confirmation ID collision")
                return {"confirmation_id": confirmation_id, "payload_sha256": digest, "idempotent": True}
            connection.execute("INSERT INTO fleet_confirmation_records(confirmation_id,payload_sha256,payload_json,actor,confirmation_type,fleet_id,plan_digest,deployment_profile_id,network_posture_digest,expires_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (confirmation_id,digest,canonical_json_bytes(payload).decode("utf-8"),actor,confirmation_type,fleet_id,plan_digest,deployment_profile_id,network_posture_digest,expires_at,utc_now(),actor,reason.strip()))
            self._audit(connection, actor=actor, event_type="FLEET_CONFIRMATION", reason=reason.strip(), controller_version=self.controller_version, policy_version=self.policy_version, details={"confirmation_id": confirmation_id, "confirmation_type": confirmation_type, "fleet_id": fleet_id})
        return {"confirmation_id": confirmation_id, "payload_sha256": digest, "idempotent": False}

    def _required_confirmation_types(self, connection: Any, plan: Mapping[str, Any]) -> set[str]:
        """Every confirmation type this exact plan needs: always FLEET_ACTIVATION; LAN_HTTP_DATA_BOUNDARY for plain HTTP off loopback;
        PROFILE_CHANGE when the controller's current epoch belongs to another deployment profile."""
        manifest = self._fleet(str(plan["fleet_id"]), str(plan["manifest_digest"]))
        required = {"FLEET_ACTIVATION"}
        if manifest.envelope.payload["network"] in {"PRIVATE", "WIREGUARD"} and any(str(item["url"]).startswith("http://") for item in manifest.envelope.payload["endpoints"]):
            required.add("LAN_HTTP_DATA_BOUNDARY")
        global_head = plan["controller_head"]
        if global_head is not None:
            global_row = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=? AND payload_sha256=?", (global_head["event_id"], global_head["payload_sha256"])).fetchone()
            if global_row is None:
                raise ConfigurationError("activation controller epoch is unknown")
            prior = self._activation_row_valid(global_row)
            if prior["deployment_profile_id"] != plan["deployment_profile_id"]:
                required.add("PROFILE_CHANGE")
        return required

    def required_confirmation_types(self, plan: Mapping[str, Any]) -> list[str]:
        """Read-only: the confirmation types an activation of ``plan`` must be confirmed with (one `fleet confirm-activation` each)."""
        with self.db.transaction(immediate=False) as connection:
            return sorted(self._required_confirmation_types(connection, plan))

    def _validate_confirmations(self, connection: Any, *, plan: Mapping[str, Any], event_id: str, actor: str, now: datetime) -> None:
        required = self._required_confirmation_types(connection, plan)
        posture = plan["network_posture"]
        ids = plan["confirmation_ids"]
        if not ids:
            raise ConfigurationError("activation requires controller confirmation evidence")
        seen: set[str] = set()
        supplied: set[str] = set()
        for ident in ids:
            row = connection.execute("SELECT * FROM fleet_confirmation_records WHERE confirmation_id=?", (ident,)).fetchone()
            if row is None or ident in seen:
                raise ConfigurationError("activation confirmation evidence is missing")
            seen.add(ident)
            if connection.execute("SELECT 1 FROM fleet_confirmation_consumptions WHERE confirmation_id=?", (ident,)).fetchone():
                raise ConfigurationError("activation confirmation has already been consumed")
            try: evidence = json.loads(str(row["payload_json"]))
            except json.JSONDecodeError as exc: raise ConfigurationError("activation confirmation evidence is malformed") from exc
            if (_digest(evidence) != row["payload_sha256"] or evidence.get("actor") != row["actor"] or evidence.get("actor") != actor or evidence.get("fleet_id") != plan["fleet_id"]
                    or evidence.get("plan_digest") != plan["plan_digest"] or evidence.get("deployment_profile_id") != plan["deployment_profile_id"]
                    or evidence.get("network_posture_digest") != _digest(posture) or _time(evidence.get("expires_at"), label="confirmation expiry") <= now):
                raise ConfigurationError("activation confirmation is not exact/current")
            supplied.add(str(evidence.get("confirmation_type")))
        if not required <= supplied:
            raise ConfigurationError("activation confirmation type is missing")

    def activate(self, *, event_id: str, plan: Mapping[str, Any], confirmation: str | None, actor: str, reason: str, now: datetime | None = None,
                 guard: Callable[[Any], None] | None = None) -> dict[str, Any]:
        event_id = _identifier(event_id, label="activation event ID"); actor = _identifier(actor, label="activation actor")
        if not isinstance(reason, str) or not reason.strip(): raise ConfigurationError("activation reason is required")
        request_binding = self._activation_plan_binding(plan)
        # Event identity is checked before any current-state revalidation.
        # An exact retry must remain durable even after its one-time
        # confirmation has been consumed or a later epoch made its plan stale.
        with self.db.transaction() as connection:
            old = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=?", (event_id,)).fetchone()
            if old is not None:
                prior = self._activation_row_valid(old)
                if (prior["event_type"] == "ACTIVATED" and prior["actor"] == actor and prior["reason"] == reason.strip() and
                        prior["plan_binding"] == request_binding):
                    return {"event_id": event_id, "payload_sha256": str(old["payload_sha256"]), "idempotent": True, "logical_only": True}
                raise ConfigurationError("immutable activation event ID collision")
        # Do not treat an ID match as authority.  Its projection, immutable
        # payload and the manifest-derived snapshots are verified below while
        # holding the write lock.
        # Rebuild rather than trusting a client plan, then compare every bound
        # fact inside the write transaction.
        fleet_id = _identifier(plan.get("fleet_id"), label="fleet ID")
        rebuilt = self.plan_activation(fleet_id=fleet_id, manifest_digest=plan.get("manifest_digest"), qualification_snapshot=plan.get("qualification_snapshot"), confirmation_ids=plan.get("confirmation_ids", ()), selected_capability_roles=plan.get("selected_capability_roles"), now=now)
        if any(plan.get(key) != rebuilt[key] for key in ("plan_digest", "head", "controller_head", "deployment_profile_id", "resource_snapshot", "qualification_snapshot", "network_posture", "confirmation_ids")):
            raise ConfigurationError("activation plan is stale or malformed")
        if rebuilt["requires_confirmation"] and confirmation != rebuilt["plan_digest"]:
            raise ConfigurationError("activation confirmation does not match plan digest")
        occurred = self._now(now).isoformat(timespec="seconds")
        manifest = self._fleet(fleet_id, rebuilt["manifest_digest"])
        predecessor = rebuilt["head"]
        resources, posture = self._manifest_evidence(manifest)
        payload = {"event_id": event_id, "event_type": "ACTIVATED", "fleet_id": fleet_id, "manifest_digest": manifest.digest,
                   "predecessor": predecessor, "plan_digest": rebuilt["plan_digest"], "deployment_profile_id": manifest.envelope.payload["deployment_profile_id"],
                   "resource_snapshot": resources, "resource_snapshot_digest": _digest(resources), "qualification_snapshot": rebuilt["qualification_snapshot"], "qualification_snapshot_digest": _digest(rebuilt["qualification_snapshot"]),
                   "network_posture": posture, "network_posture_digest": _digest(posture), "confirmation_ids": rebuilt["confirmation_ids"], "plan_binding": request_binding, "occurred_at": occurred, "actor": actor, "reason": reason.strip()}
        digest = payload_sha256(payload)
        with self.db.transaction() as connection:
            old = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=?", (event_id,)).fetchone()
            if old is not None:
                prior = self._activation_row_valid(old)
                exact_resources, exact_posture = self._manifest_evidence(self._fleet(fleet_id, prior["manifest_digest"]))
                if (prior["event_type"] == "ACTIVATED" and prior["plan_binding"] == request_binding and prior["actor"] == actor and prior["reason"] == reason.strip()
                        and prior["resource_snapshot"] == exact_resources and prior["network_posture"] == exact_posture):
                    return {"event_id": event_id, "payload_sha256": str(old["payload_sha256"]), "idempotent": True, "logical_only": True}
                raise ConfigurationError("immutable activation event ID collision")
            # Rebuild after acquiring BEGIN IMMEDIATE so a qualification
            # revoke/fail cannot land between precheck and append.
            locked = self.plan_activation(fleet_id=fleet_id, manifest_digest=plan.get("manifest_digest"), qualification_snapshot=plan.get("qualification_snapshot"), confirmation_ids=plan.get("confirmation_ids", ()), selected_capability_roles=plan.get("selected_capability_roles"), now=now)
            if any(plan.get(key) != locked[key] for key in ("plan_digest", "head", "controller_head", "deployment_profile_id", "resource_snapshot", "qualification_snapshot", "network_posture", "confirmation_ids")):
                raise ConfigurationError("activation plan changed while waiting for controller lock")
            rebuilt = locked
            predecessor = rebuilt["head"]
            manifest = self._fleet(fleet_id, rebuilt["manifest_digest"])
            resources, posture = self._manifest_evidence(manifest)
            payload.update({"predecessor": predecessor, "plan_digest": rebuilt["plan_digest"], "plan_binding": request_binding, "deployment_profile_id": manifest.envelope.payload["deployment_profile_id"], "resource_snapshot": resources, "resource_snapshot_digest": _digest(resources), "qualification_snapshot": rebuilt["qualification_snapshot"], "qualification_snapshot_digest": _digest(rebuilt["qualification_snapshot"]), "network_posture": posture, "network_posture_digest": _digest(posture), "confirmation_ids": rebuilt["confirmation_ids"]})
            digest = payload_sha256(payload)
            # Exact revalidation while holding the writer lock.
            head_chain = self._activation_chain(fleet_id)
            actual_head = None if not head_chain else {"event_id": str(head_chain[-1][0]["event_id"]), "payload_sha256": str(head_chain[-1][0]["payload_sha256"])}
            if actual_head != predecessor:
                raise ConfigurationError("activation head changed; replan required")
            self._validate_confirmations(connection, plan=rebuilt, event_id=event_id, actor=actor, now=self._now(now))
            if guard is not None:       # FC-QT-ADMIN S4: the caller's own decisive check (and audit) inside this same write lock; it raises to refuse
                guard(connection)
            if connection.execute("SELECT 1 FROM fleet_activation_events WHERE payload_sha256=?", (digest,)).fetchone():
                raise ConfigurationError("immutable activation event digest collision")
            pred_id, pred_digest = (None, None) if predecessor is None else (predecessor["event_id"], predecessor["payload_sha256"])
            connection.execute("INSERT INTO fleet_activation_events(event_id,payload_sha256,schema_version,payload_json,event_type,fleet_id,manifest_digest,predecessor_event_id,predecessor_event_digest,plan_digest,deployment_profile_id,resource_snapshot_digest,qualification_snapshot_digest,network_posture_digest,confirmation_ids_json,occurred_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (event_id,digest,"1.0",canonical_json_bytes(payload).decode("utf-8"),"ACTIVATED",fleet_id,manifest.digest,pred_id,pred_digest,rebuilt["plan_digest"],manifest.envelope.payload["deployment_profile_id"],_digest(resources),_digest(rebuilt["qualification_snapshot"]),_digest(posture),canonical_json_bytes(rebuilt["confirmation_ids"]).decode("utf-8"),occurred,utc_now(),actor,reason.strip()))
            for confirmation_id in rebuilt["confirmation_ids"]:
                connection.execute("INSERT INTO fleet_confirmation_consumptions(confirmation_id,activation_event_id,plan_digest,consumed_at,consumed_by) VALUES(?,?,?,?,?)", (confirmation_id,event_id,rebuilt["plan_digest"],utc_now(),actor))
            self._audit(connection, actor=actor, event_type="FLEET_ACTIVATION", reason=reason.strip(), controller_version=self.controller_version, policy_version=self.policy_version, details={"fleet_id": fleet_id, "manifest_digest": manifest.digest, "plan_digest": rebuilt["plan_digest"], "logical_only": True})
            if manifest.envelope.payload["network"] in {"PRIVATE", "WIREGUARD"} and any(str(item["url"]).startswith("http://") for item in manifest.envelope.payload["endpoints"]):
                self._audit(connection, actor=actor, event_type="LAN_HTTP_DATA_BOUNDARY", reason=reason.strip(), controller_version=self.controller_version, policy_version=self.policy_version, details={"fleet_id": fleet_id, "acknowledgement_digest": manifest.envelope.payload["lan_http_acknowledgement_digest"]})
            if rebuilt["controller_head"] is not None:
                prior_row = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=? AND payload_sha256=?", (rebuilt["controller_head"]["event_id"], rebuilt["controller_head"]["payload_sha256"])).fetchone()
                assert prior_row is not None
                prior = self._activation_row_valid(prior_row)
                if prior["deployment_profile_id"] != manifest.envelope.payload["deployment_profile_id"]:
                    self._audit(connection, actor=actor, event_type="PROFILE_CHANGE", reason=reason.strip(), controller_version=self.controller_version, policy_version=self.policy_version, details={"fleet_id": fleet_id, "from": prior["deployment_profile_id"], "to": manifest.envelope.payload["deployment_profile_id"]})
        return {"event_id": event_id, "payload_sha256": digest, "idempotent": False, "logical_only": True}

    def deactivate(self, *, event_id: str, fleet_id: str, actor: str, reason: str, now: datetime | None = None) -> dict[str, Any]:
        event_id = _identifier(event_id, label="deactivation event ID")
        actor = _identifier(actor, label="deactivation actor")
        old = self.db.query("SELECT * FROM fleet_activation_events WHERE event_id=?", (event_id,))
        if old:
            prior = self._activation_row_valid(old[0])
            resources, posture = self._manifest_evidence(self._fleet(fleet_id, prior["manifest_digest"]))
            if prior["event_type"] == "DEACTIVATED" and prior["fleet_id"] == fleet_id and prior["actor"] == actor and prior["reason"] == reason.strip() and prior["resource_snapshot"] == resources and prior["network_posture"] == posture:
                return {"event_id": event_id, "payload_sha256": str(old[0]["payload_sha256"]), "idempotent": True, "logical_only": True}
            raise ConfigurationError("immutable activation event ID collision")
        self._fleet(fleet_id); chain = self._activation_chain(fleet_id)
        if not chain or chain[-1][1]["event_type"] != "ACTIVATED":
            raise ConfigurationError("fleet is not logically active")
        lastrow, last = chain[-1]
        manifest = self._fleet(fleet_id, last["manifest_digest"])  # the activated version, even if a newer one exists
        resources, posture = self._manifest_evidence(manifest)
        global_head = self._controller_activation_head()
        if global_head != {"event_id": str(lastrow["event_id"]), "payload_sha256": str(lastrow["payload_sha256"])}:
            raise ConfigurationError("fleet activation is not the current controller epoch")
        deactivate_plan = {"deactivate": fleet_id, "head": str(lastrow["payload_sha256"])}
        payload = {"event_id": _identifier(event_id, label="deactivation event ID"), "event_type": "DEACTIVATED", "fleet_id": fleet_id, "manifest_digest": manifest.digest,
                   "predecessor": {"event_id": str(lastrow["event_id"]), "payload_sha256": str(lastrow["payload_sha256"])}, "plan_digest": _digest(deactivate_plan), "plan_binding": {**deactivate_plan, "plan_digest": _digest(deactivate_plan), "requires_confirmation": False, "logical_only": True}, "deployment_profile_id": manifest.envelope.payload["deployment_profile_id"], "resource_snapshot": resources, "resource_snapshot_digest": _digest(resources), "qualification_snapshot": [], "qualification_snapshot_digest": _digest([]), "network_posture": posture, "network_posture_digest": _digest(posture), "confirmation_ids": [], "occurred_at": self._now(now).isoformat(timespec="seconds"), "actor": _identifier(actor, label="deactivation actor"), "reason": reason.strip()}
        return self._append_deactivation(payload)

    def _append_deactivation(self, p: dict[str, Any]) -> dict[str, Any]:
        digest = payload_sha256(p); predecessor = p["predecessor"]
        with self.db.transaction() as connection:
            chain = self._activation_chain(p["fleet_id"])
            if not chain or str(chain[-1][0]["event_id"]) != predecessor["event_id"] or str(chain[-1][0]["payload_sha256"]) != predecessor["payload_sha256"]:
                raise ConfigurationError("deactivation head changed; retry status first")
            if self._controller_activation_head() != predecessor:
                raise ConfigurationError("deactivation epoch changed; retry status first")
            old = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=?", (p["event_id"],)).fetchone()
            if old:
                if self._activation_row_valid(old) != p or old["payload_sha256"] != digest: raise ConfigurationError("immutable activation event ID collision")
                return {"event_id": p["event_id"], "payload_sha256": digest, "idempotent": True, "logical_only": True}
            connection.execute("INSERT INTO fleet_activation_events(event_id,payload_sha256,schema_version,payload_json,event_type,fleet_id,manifest_digest,predecessor_event_id,predecessor_event_digest,plan_digest,deployment_profile_id,resource_snapshot_digest,qualification_snapshot_digest,network_posture_digest,confirmation_ids_json,occurred_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (p["event_id"],digest,"1.0",canonical_json_bytes(p).decode("utf-8"),"DEACTIVATED",p["fleet_id"],p["manifest_digest"],predecessor["event_id"],predecessor["payload_sha256"],p["plan_digest"],p["deployment_profile_id"],p["resource_snapshot_digest"],p["qualification_snapshot_digest"],p["network_posture_digest"],"[]",p["occurred_at"],utc_now(),p["actor"],p["reason"]))
            self._audit(connection, actor=p["actor"], event_type="FLEET_DEACTIVATION", reason=p["reason"], controller_version=self.controller_version, policy_version=self.policy_version, details={"fleet_id": p["fleet_id"], "logical_only": True})
        return {"event_id": p["event_id"], "payload_sha256": digest, "idempotent": False, "logical_only": True}

    def active_activation(self) -> dict[str, Any] | None:
        """The ACTIVE Fleet's newest activation, or None.

        The newest lifecycle event is the sole logical epoch (the same rule ``status`` applies): its Fleet is active
        only when that event is an ACTIVATED one, so a later deactivation leaves no active Fleet.
        """
        rows = self.db.query("SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")
        if not rows or str(rows[0]["event_type"]) != "ACTIVATED":
            return None
        p = self._activation_row_valid(rows[0])
        return {"fleet_id": p["fleet_id"], "manifest_digest": p["manifest_digest"], "activation_event_id": p["event_id"],
                "activated_at": p["occurred_at"], "activated_by": p["actor"]}

    def previous_activation(self, fleet_id: str) -> dict[str, Any]:
        """The activation before the ACTIVE Fleet's newest one: its event, manifest version and qualification snapshot (FC-48f2).

        Evidence only; nothing here is validated again, because planning it (``plan_activation``) runs the one dispatch-grade check.
        Refuses plainly when the Fleet is not the active one or has no earlier activation.
        """
        active = self.active_activation()
        if active is None or active["fleet_id"] != fleet_id:
            raise ConfigurationError(f"Fleet {fleet_id} is not active, so there is no activation to roll back. Nothing was changed. See `forgecommand fleet list`.")
        activated = [payload for _row, payload in self._activation_chain(fleet_id) if payload["event_type"] == "ACTIVATED"]
        if len(activated) < 2:
            raise ConfigurationError(f"Fleet {fleet_id} has been activated only once, so there is no earlier activation to roll back to. Nothing was changed.")
        previous = activated[-2]
        return {"event_id": previous["event_id"], "manifest_digest": previous["manifest_digest"], "qualification_snapshot": [dict(ref) for ref in previous["qualification_snapshot"]]}

    def list_fleets(self) -> dict[str, Any]:
        """Every imported Fleet id once (oldest first) with its version count and newest manifest digest, and which one, if any, is ACTIVE.

        The ACTIVE entry's ``active_manifest_digest`` is the activated version, which may differ from the newest.  Read-only.
        """
        active = self.active_activation()
        fleets = []
        ids = [str(row["fleet_id"]) for row in self.db.query("SELECT fleet_id FROM fleet_manifests GROUP BY fleet_id ORDER BY MIN(sequence_id)")]
        counts = {str(row["fleet_id"]): int(row["n"]) for row in self.db.query("SELECT fleet_id,COUNT(*) AS n FROM fleet_manifests GROUP BY fleet_id")}
        for fleet_id in ids:
            newest = self._fleet(fleet_id)
            entry: dict[str, Any] = {"fleet_id": fleet_id, "versions": counts[fleet_id], "manifest_digest": newest.digest,
                                     "endpoint_count": len(newest.envelope.payload["endpoints"]), "state": "INACTIVE"}
            if active is not None and active["fleet_id"] == fleet_id:
                running = self._fleet(fleet_id, active["manifest_digest"])
                entry.update(state="ACTIVE", active_manifest_digest=running.digest, endpoint_count=len(running.envelope.payload["endpoints"]),
                             activation_event_id=active["activation_event_id"], activated_at=active["activated_at"])
                health_policy = running.envelope.payload["activation_policy"]["health_policy"]  # FC-QT-ADMIN A2.2: the limits this running version applies, and whose they are
                entry.update(time_limits=effective_time_limits(health_policy), time_limits_source="fleet" if "time_limits" in health_policy else "default")
            fleets.append(entry)
        return {"active_fleet_id": None if active is None else active["fleet_id"], "fleets": fleets}

    def status(self, *, fleet_id: str, manifest_digest: str | None = None, now: datetime | None = None) -> dict[str, Any]:
        """One Fleet version's logical state.  Without ``manifest_digest``: the activated version while this Fleet is ACTIVE, else the newest (D-016)."""
        current = self._now(now); self._fleet(fleet_id); chain = self._activation_chain(fleet_id)
        local_head = None if not chain else {"event_id": str(chain[-1][0]["event_id"]), "payload_sha256": str(chain[-1][0]["payload_sha256"])}
        controller_head = self._controller_activation_head()
        epoch = bool(chain and chain[-1][1]["event_type"] == "ACTIVATED" and local_head == controller_head)
        manifest = self._fleet(fleet_id, manifest_digest if manifest_digest is not None else (chain[-1][1]["manifest_digest"] if epoch else None))
        active = epoch and chain[-1][1]["manifest_digest"] == manifest.digest
        snapshot: dict[tuple[str, str, str, str], QualificationRecord] = {}
        reasons: dict[str, list[str]] = {}
        if active:
            for ref in chain[-1][1]["qualification_snapshot"]:
                record = self.ledger.get_qualification(ref["qualification_id"])
                if record is None or record.digest != ref["payload_sha256"] or not self._record_usable(record, manifest, now=current):
                    reasons.setdefault(ref["qualification_id"], []).append("QUALIFICATION_SNAPSHOT_UNAVAILABLE")
                    continue
                for role in record.envelope.payload["roles"]:
                    snapshot[(record.envelope.payload["capability_id"], role, record.envelope.payload["suite_id"], record.envelope.payload["suite_version"])] = record
        output: dict[str, Any] = {}
        for endpoint in manifest.envelope.payload["endpoints"]:
            capability = endpoint["capability_id"]; states: dict[str, Any] = {}
            for role in endpoint["roles"]:
                required = [item for item in manifest.envelope.payload["activation_policy"]["required_suites"] if item["capability_id"] == capability and item["role"] == role]
                if not active:
                    states[role] = {"availability": "UNAVAILABLE", "reason_codes": ["FLEET_INACTIVE"]}
                elif not required:
                    states[role] = {"availability": "UNAVAILABLE", "reason_codes": ["UNQUALIFIED_NO_REQUIRED_SUITE"]}
                else:
                    failures = []
                    for suite in required:
                        record = snapshot.get((capability, role, suite["suite_id"], suite["suite_version"]))
                        if record is None:
                            failures.append("MISSING_FRESH_PASS:" + suite["suite_id"] + ":" + suite["suite_version"])
                    states[role] = {"availability": "AVAILABLE" if not failures else "UNAVAILABLE", "reason_codes": failures}
            output[capability] = {"endpoint_id": endpoint["endpoint_id"], "availability": "AVAILABLE" if states and all(item["availability"] == "AVAILABLE" for item in states.values()) else "UNAVAILABLE", "roles": states, "capacity_recorded": False, "dispatch_effective": False}
        activation = "ACTIVE" if active else ("INVALIDATED" if chain and chain[-1][1]["event_type"] == "ACTIVATED" and not epoch else "INACTIVE")
        return {"fleet_id": fleet_id, "manifest_digest": manifest.digest, "deployment_profile_id": manifest.envelope.payload["deployment_profile_id"], "activation": activation, "activation_head": local_head, "controller_activation_head": controller_head, "capabilities": output, "logical_only": True, "reasons": reasons}

    @staticmethod
    def _requirement(requirement: Mapping[str, Any]) -> dict[str, Any]:
        fields = {"role", "tools", "minimum_tier", "risk_class", "minimum_context", "minimum_output", "slots", "resource_profile", "supports_developer_role", "supports_multiple_system_messages"}
        if not isinstance(requirement, Mapping) or set(requirement) != fields:
            raise ConfigurationError("override requirement is invalid")
        value = dict(requirement)
        if not isinstance(value["role"], str) or not value["role"] or not isinstance(value["tools"], list) or len(set(value["tools"])) != len(value["tools"]) or any(not isinstance(tool, str) or not tool for tool in value["tools"]):
            raise ConfigurationError("override role/tools requirement is invalid")
        if not is_known_tier(value["minimum_tier"]) or value["risk_class"] not in RISK_ORDER or not isinstance(value["resource_profile"], str) or not value["resource_profile"]:
            raise ConfigurationError("override tier/risk/resource requirement is invalid")
        if any(not isinstance(value[key], int) or isinstance(value[key], bool) or value[key] < 1 for key in ("minimum_context", "minimum_output", "slots")) or any(not isinstance(value[key], bool) for key in ("supports_developer_role", "supports_multiple_system_messages")):
            raise ConfigurationError("override capacity/compatibility requirement is invalid")
        return value

    def _override_eligible(self, manifest: FleetManifest, status: Mapping[str, Any], requested: str, selected: str, requirement: Mapping[str, Any], loads: Mapping[str, int] | None) -> list[str]:
        p = manifest.envelope.payload; req = self._requirement(requirement)
        endpoints = {item["capability_id"]: item for item in p["endpoints"]}
        if requested not in endpoints: return ["REQUESTED_CAPABILITY_UNKNOWN"]
        if selected not in endpoints: return ["SELECTED_CAPABILITY_UNKNOWN"]
        endpoint = endpoints[selected]; baseline = endpoints[requested]
        # The native reviewer has deliberately null provider capacity metadata.
        # It is selectable only by the exact environment-review owner, never by
        # generic compatibility/override arithmetic.
        if "assistant_endpoint" in endpoint or "assistant_endpoint" in baseline:
            return ["ASSISTANT_ENDPOINT_REVIEW_ONLY", "LOAD_UNKNOWN"]
        reasons: list[str] = []
        selected_role = status["capabilities"].get(selected, {}).get("roles", {}).get(req["role"], {})
        if selected_role.get("availability") != "AVAILABLE": reasons.append("SELECTED_CAPABILITY_UNAVAILABLE")
        if req["role"] not in endpoint["roles"]: reasons.append("ROLE_MISMATCH")
        missing = sorted(set(req["tools"]) - set(endpoint["tools"]))
        if missing: reasons.append("MISSING_TOOLS:" + ",".join(missing))
        if tier_rank(endpoint["tier"]) < tier_rank(req["minimum_tier"]): reasons.append("TIER_DOWNGRADE")
        if RISK_ORDER[endpoint["max_risk"]] < RISK_ORDER[req["risk_class"]]: reasons.append("RISK_EXCEEDS_CAPABILITY")
        if endpoint["context"] < req["minimum_context"]: reasons.append("CONTEXT_TOO_SMALL")
        if endpoint["max_output"] < req["minimum_output"]: reasons.append("OUTPUT_TOO_SMALL")
        if endpoint["slots"] < req["slots"]: reasons.append("SLOTS_TOO_SMALL")
        if endpoint["resource_profile"] != req["resource_profile"]: reasons.append("RESOURCE_PROFILE_MISMATCH")
        if req["supports_developer_role"] and not endpoint["supports_developer_role"]: reasons.append("DEVELOPER_ROLE_UNSUPPORTED")
        if req["supports_multiple_system_messages"] and not endpoint["supports_multiple_system_messages"]: reasons.append("MULTI_SYSTEM_UNSUPPORTED")
        # The caller may describe a load, but it is not controller evidence;
        # Slice-4 records intent only and never turns untrusted JSON into
        # capacity authority.
        if tier_rank(endpoint["tier"]) < tier_rank(baseline["tier"]): reasons.append("REQUESTED_TIER_DOWNGRADE")
        if RISK_ORDER[endpoint["max_risk"]] < RISK_ORDER[baseline["max_risk"]]: reasons.append("REQUESTED_RISK_DOWNGRADE")
        if endpoint["context"] < baseline["context"] or endpoint["max_output"] < baseline["max_output"] or endpoint["slots"] < baseline["slots"]: reasons.append("REQUESTED_CAPACITY_DOWNGRADE")
        if not set(baseline["tools"]).issubset(endpoint["tools"]): reasons.append("REQUESTED_TOOLS_DOWNGRADE")
        reasons.append("LOAD_UNKNOWN")
        return reasons

    # Schema-20 task-scoped override authority.  The schema-19 fleet-scoped
    # override methods were removed in the Fable review: old rows are
    # immutable, unbound legacy evidence and are never consulted as task
    # routing authority.
    def _task_override_snapshot(self, *, task_id: str, fleet_id: str,
                                requested_capability_id: str,
                                selected_capability_id: str,
                                now: datetime | None = None) -> dict[str, Any]:
        task_id = _identifier(task_id, label="task ID")
        fleet_id = _identifier(fleet_id, label="fleet ID")
        requested = _identifier(requested_capability_id, label="requested capability ID")
        selected = _identifier(selected_capability_id, label="selected capability ID")
        rows = self.db.query(
            """SELECT t.task_id,t.repository_id AS task_repository_id,t.risk_class,
                      pn.plan_id,pn.node_id,pn.capability_requirement_json,
                      op.brief_id,op.brief_digest,op.plan_spec_id,op.plan_spec_digest,
                      op.repository_id AS plan_repository_id,
                      tb.canonical_json AS brief_json,ps.canonical_json AS plan_spec_json,
                      r.policy_profile,pp.version AS policy_version,pp.body_json AS policy_json
                 FROM tasks t JOIN plan_nodes pn ON pn.task_id=t.task_id
                 JOIN objective_plans op ON op.plan_id=pn.plan_id
                 JOIN task_briefs tb ON tb.brief_id=op.brief_id
                 JOIN repositories r ON r.repository_id=t.repository_id
                 JOIN policy_profiles pp ON pp.policy_id=r.policy_profile
                 LEFT JOIN plan_specs ps ON ps.plan_spec_id=op.plan_spec_id
                WHERE t.task_id=?""", (task_id,))
        if len(rows) != 1:
            raise ConfigurationError("task has no controller-owned plan-node requirement")
        row = rows[0]
        try:
            raw = json.loads(str(row["capability_requirement_json"]))
            brief = json.loads(str(row["brief_json"]))
            policy = json.loads(str(row["policy_json"]))
            plan_spec = None if row["plan_spec_json"] is None else json.loads(str(row["plan_spec_json"]))
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConfigurationError("task override source snapshot is malformed") from exc
        expected_raw = {"repository_id", "model_role", "required_tools", "minimum_context", "risk_class", "slots", "minimum_tier"}
        if not isinstance(raw, dict) or set(raw) != expected_raw:
            raise ConfigurationError("task capability requirement is incomplete")
        if (not isinstance(raw["model_role"], str) or not raw["model_role"] or
                not isinstance(raw["required_tools"], list) or
                any(not isinstance(value, str) or not value for value in raw["required_tools"]) or
                len(set(raw["required_tools"])) != len(raw["required_tools"]) or
                not is_known_tier(raw["minimum_tier"]) or raw["risk_class"] not in RISK_ORDER or
                any(not isinstance(raw[key], int) or isinstance(raw[key], bool) or raw[key] < 1 for key in ("minimum_context", "slots"))):
            raise ConfigurationError("task capability requirement is invalid")
        # Stored digests are projections, never authority.  Recreate the
        # canonical contracts and recompute their real digests before using a
        # task requirement to bind an override.
        try:
            brief_contract = TaskBrief.from_object(brief)
        except ConfigurationError as exc:
            raise ConfigurationError("task override TaskBrief is malformed") from exc
        if (brief_contract.brief_id != row["brief_id"] or brief_contract.digest != row["brief_digest"] or
                brief_contract.canonical_bytes().decode("utf-8") != row["brief_json"] or
                brief_contract.repository_id != row["task_repository_id"]):
            raise ConfigurationError("task override TaskBrief binding is inconsistent")
        if raw["repository_id"] != row["task_repository_id"] or row["plan_repository_id"] != row["task_repository_id"] or raw["risk_class"] != row["risk_class"]:
            raise ConfigurationError("task override task/repository/risk binding is inconsistent")
        if plan_spec is None:
            if row["plan_spec_id"] is not None or row["plan_spec_digest"] is not None:
                raise ConfigurationError("task override minimal plan binding is inconsistent")
            plan_binding = {"representation": "CONTROLLER_MINIMAL", "plan_spec_id": None,
                            "plan_spec_digest": None, "minimal_requirement_digest": _digest(raw)}
        else:
            try:
                plan_contract = PlanSpec.from_object(plan_spec)
            except ConfigurationError as exc:
                raise ConfigurationError("task override PlanSpec is malformed") from exc
            if (row["plan_spec_id"] is None or row["plan_spec_digest"] is None or
                    plan_contract.digest != row["plan_spec_digest"] or
                    plan_contract.canonical_bytes().decode("utf-8") != row["plan_spec_json"] or
                    plan_contract.repository_id != row["task_repository_id"] or
                    plan_contract.brief_digest != brief_contract.digest):
                raise ConfigurationError("task override PlanSpec binding is inconsistent")
            plan_binding = {"representation": "PLAN_SPEC", "plan_spec_id": row["plan_spec_id"],
                            "plan_spec_digest": row["plan_spec_digest"], "canonical_digest": plan_contract.digest}
        self._fleet(fleet_id)
        chain = self._activation_chain(fleet_id)
        if not chain or chain[-1][1]["event_type"] != "ACTIVATED":
            raise ConfigurationError("task override requires an active fleet")
        manifest = self._fleet(fleet_id, chain[-1][1]["manifest_digest"])  # the activated version, never a newer unactivated one (D-016)
        endpoints = {item["capability_id"]: item for item in manifest.envelope.payload["endpoints"]}
        if requested not in endpoints:
            raise ConfigurationError("requested capability is unknown in active fleet")
        if selected not in endpoints:
            raise ConfigurationError("selected capability is unknown in active fleet")
        if "assistant_endpoint" in endpoints[requested] or "assistant_endpoint" in endpoints[selected]:
            raise ConfigurationError("assistant reviewer endpoint is ineligible for generic task override")
        activation_row, activation = chain[-1]
        status = self.status(fleet_id=fleet_id, manifest_digest=manifest.digest, now=now)
        if status["activation"] != "ACTIVE":
            raise ConfigurationError("task override fleet activation epoch is unavailable")
        baseline = {key: endpoints[requested][key] for key in (
            "capability_id", "endpoint_id", "roles", "tools", "tier", "max_risk", "context",
            "max_output", "slots", "resource_profile", "supports_developer_role",
            "supports_multiple_system_messages")}
        requirement = {
            "role": raw["model_role"], "tools": sorted(raw["required_tools"]),
            "minimum_tier": raw["minimum_tier"], "risk_class": raw["risk_class"],
            "minimum_context": raw["minimum_context"],
            # Plan nodes do not grant output authority.  The requested endpoint
            # is the conservative lower bound, not a caller-selected default.
            "minimum_output": baseline["max_output"], "slots": raw["slots"],
            "resource_profile": baseline["resource_profile"],
            "supports_developer_role": baseline["supports_developer_role"],
            "supports_multiple_system_messages": baseline["supports_multiple_system_messages"],
        }
        qualification_snapshot = activation["qualification_snapshot"]
        payload = {
            "task_id": task_id,
            "repository_id": row["task_repository_id"], "risk_class": row["risk_class"],
            "task_binding": {"plan_id": row["plan_id"], "node_id": row["node_id"]},
            "brief": {"brief_id": row["brief_id"], "brief_digest": row["brief_digest"], "canonical_digest": brief_contract.digest},
            "plan_spec": plan_binding,
            "policy_profile": {"policy_id": row["policy_profile"], "version": row["policy_version"], "body_digest": _digest(policy)},
            "fleet": {"fleet_id": fleet_id, "manifest_digest": manifest.digest,
                      "activation_epoch": {"event_id": activation_row["event_id"], "payload_sha256": activation_row["payload_sha256"]},
                      "qualification_snapshot": qualification_snapshot,
                      "requested_baseline": baseline},
            "requested_capability_id": requested, "selected_capability_id": selected,
            "requirement": requirement,
        }
        snapshot_digest = _digest(payload)
        snapshot_id = "task-override-" + snapshot_digest[:48]
        envelope = {"schema_version": "1.0", "object_id": snapshot_id,
                    "payload": payload, "payload_sha256": snapshot_digest}
        return {"snapshot_id": snapshot_id, "snapshot": envelope,
                "snapshot_digest": snapshot_digest, "task_id": task_id, "fleet_id": fleet_id,
                "manifest_digest": manifest.digest, "requested_capability_id": requested,
                "selected_capability_id": selected, "requirement_digest": _digest(requirement),
                "requested_baseline_digest": _digest(baseline),
                "policy_profile_digest": _digest(policy), "activation_head": payload["fleet"]["activation_epoch"]}

    @staticmethod
    def _task_override_reasons(snapshot: Mapping[str, Any], status: Mapping[str, Any]) -> list[str]:
        source = snapshot["snapshot"]["payload"]
        fleet = source["fleet"]
        baseline, requirement = fleet["requested_baseline"], source["requirement"]
        selected = snapshot["selected_capability_id"]
        endpoint = next((item for item in status.get("_endpoints", []) if item["capability_id"] == selected), None)
        if endpoint is None:
            return ["SELECTED_CAPABILITY_UNKNOWN", "LOAD_UNKNOWN"]
        if "assistant_endpoint" in endpoint or "assistant_endpoint" in baseline:
            return ["ASSISTANT_ENDPOINT_REVIEW_ONLY", "LOAD_UNKNOWN"]
        reasons: list[str] = []
        role = requirement["role"]
        selected_role = status["capabilities"].get(selected, {}).get("roles", {}).get(role, {})
        if selected_role.get("availability") != "AVAILABLE": reasons.append("SELECTED_CAPABILITY_UNAVAILABLE")
        if role not in endpoint["roles"]: reasons.append("ROLE_MISMATCH")
        if not set(requirement["tools"]).issubset(endpoint["tools"]): reasons.append("MISSING_TOOLS")
        if tier_rank(endpoint["tier"]) < tier_rank(requirement["minimum_tier"]): reasons.append("TIER_DOWNGRADE")
        if RISK_ORDER[endpoint["max_risk"]] < RISK_ORDER[requirement["risk_class"]]: reasons.append("RISK_EXCEEDS_CAPABILITY")
        if endpoint["context"] < requirement["minimum_context"]: reasons.append("CONTEXT_TOO_SMALL")
        if endpoint["max_output"] < requirement["minimum_output"]: reasons.append("OUTPUT_TOO_SMALL")
        if endpoint["slots"] < requirement["slots"]: reasons.append("SLOTS_TOO_SMALL")
        if endpoint["resource_profile"] != requirement["resource_profile"]: reasons.append("RESOURCE_PROFILE_MISMATCH")
        if requirement["supports_developer_role"] and not endpoint["supports_developer_role"]: reasons.append("DEVELOPER_ROLE_UNSUPPORTED")
        if requirement["supports_multiple_system_messages"] and not endpoint["supports_multiple_system_messages"]: reasons.append("MULTI_SYSTEM_UNSUPPORTED")
        if not set(baseline["roles"]).issubset(endpoint["roles"]): reasons.append("REQUESTED_ROLE_DOWNGRADE")
        if tier_rank(endpoint["tier"]) < tier_rank(baseline["tier"]): reasons.append("REQUESTED_TIER_DOWNGRADE")
        if RISK_ORDER[endpoint["max_risk"]] < RISK_ORDER[baseline["max_risk"]]: reasons.append("REQUESTED_RISK_DOWNGRADE")
        if not set(baseline["tools"]).issubset(endpoint["tools"]): reasons.append("REQUESTED_TOOLS_DOWNGRADE")
        if endpoint["context"] < baseline["context"]: reasons.append("REQUESTED_CONTEXT_DOWNGRADE")
        if endpoint["max_output"] < baseline["max_output"]: reasons.append("REQUESTED_OUTPUT_DOWNGRADE")
        if endpoint["slots"] < baseline["slots"]: reasons.append("REQUESTED_SLOTS_DOWNGRADE")
        if endpoint["resource_profile"] != baseline["resource_profile"]: reasons.append("REQUESTED_RESOURCE_PROFILE_DOWNGRADE")
        if baseline["supports_developer_role"] and not endpoint["supports_developer_role"]: reasons.append("REQUESTED_DEVELOPER_ROLE_DOWNGRADE")
        if baseline["supports_multiple_system_messages"] and not endpoint["supports_multiple_system_messages"]: reasons.append("REQUESTED_MULTI_SYSTEM_DOWNGRADE")
        return reasons + ["LOAD_UNKNOWN"]

    def plan_override(self, *, task_id: str, fleet_id: str, requested_capability_id: str,
                      selected_capability_id: str, now: datetime | None = None, **rejected: Any) -> dict[str, Any]:
        if rejected:
            raise ConfigurationError("caller capability requirements, loads, and profiles are not authority")
        snapshot = self._task_override_snapshot(task_id=task_id, fleet_id=fleet_id,
                                                requested_capability_id=requested_capability_id,
                                                selected_capability_id=selected_capability_id, now=now)
        manifest = self._fleet(fleet_id, snapshot["manifest_digest"])  # the exact version the snapshot was derived from
        status = self.status(fleet_id=fleet_id, manifest_digest=manifest.digest, now=now)
        status = {**status, "_endpoints": manifest.envelope.payload["endpoints"]}
        reasons = self._task_override_reasons(snapshot, status)
        body = {key: snapshot[key] for key in ("snapshot_id", "snapshot", "snapshot_digest", "task_id", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "requirement_digest", "requested_baseline_digest", "policy_profile_digest", "activation_head")}
        return {**body, "plan_digest": _digest(body), "availability": "UNKNOWN",
                "reason_codes": reasons, "capacity_recorded": False, "dispatch_effective": False}

    def _task_override_chain(self, task_id: str, fleet_id: str, requested: str) -> list[tuple[Any, dict[str, Any]]]:
        rows = list(self.db.query("SELECT * FROM task_override_events WHERE task_id=? AND fleet_id=? AND requested_capability_id=? ORDER BY sequence_id", (task_id, fleet_id, requested)))
        if not rows: return []
        by_id = {str(row["event_id"]): row for row in rows}; parsed: dict[str, dict[str, Any]] = {}; children: dict[str, str] = {}; roots: list[Any] = []
        for row in rows:
            payload = self._payload(row)
            fields = {"event_id", "event_type", "task_id", "snapshot_id", "snapshot_digest", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "predecessor", "occurred_at", "actor", "reason"}
            if payload.get("event_type") == "SET":
                fields.add("plan_binding")
            if set(payload) != fields or any(payload[key] != row[key] for key in ("event_id", "event_type", "task_id", "snapshot_id", "snapshot_digest", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id")):
                raise ConfigurationError("task override projection is inconsistent")
            snapshots = self.db.query("SELECT * FROM task_override_requirement_snapshots WHERE task_id=? AND snapshot_id=? AND payload_sha256=?", (task_id, payload["snapshot_id"], payload["snapshot_digest"]))
            if len(snapshots) != 1:
                raise ConfigurationError("task override snapshot binding is inconsistent")
            snapshot_row = snapshots[0]
            try:
                snapshot_envelope = json.loads(str(snapshot_row["payload_json"]))
            except (TypeError, json.JSONDecodeError) as exc:
                raise ConfigurationError("task override snapshot is malformed") from exc
            if (set(snapshot_envelope) != {"schema_version", "object_id", "payload", "payload_sha256"} or
                    snapshot_envelope.get("schema_version") != "1.0" or
                    snapshot_envelope.get("object_id") != payload["snapshot_id"] or
                    snapshot_envelope.get("payload_sha256") != payload["snapshot_digest"] or
                    snapshot_row["schema_version"] != "1.0" or
                    canonical_json_bytes(snapshot_envelope).decode("utf-8") != snapshot_row["payload_json"] or
                    _digest(snapshot_envelope.get("payload")) != payload["snapshot_digest"]):
                raise ConfigurationError("task override snapshot envelope is inconsistent")
            snapshot_body = snapshot_envelope["payload"]
            if (snapshot_body.get("task_id") != task_id or
                    snapshot_body.get("requested_capability_id") != requested or
                    snapshot_body.get("fleet", {}).get("fleet_id") != fleet_id or
                    snapshot_body.get("fleet", {}).get("manifest_digest") != payload["manifest_digest"]):
                raise ConfigurationError("task override snapshot projection is inconsistent")
            if payload["event_type"] == "SET":
                bound = payload["plan_binding"]
                if (not isinstance(bound, dict) or bound.get("snapshot") != snapshot_envelope or
                        bound.get("snapshot_digest") != payload["snapshot_digest"] or
                        bound.get("task_id") != task_id or bound.get("fleet_id") != fleet_id or
                        bound.get("requested_capability_id") != requested or
                        bound.get("selected_capability_id") != payload["selected_capability_id"]):
                    raise ConfigurationError("task override event plan binding is inconsistent")
            parsed[str(row["event_id"])] = payload; parent = row["predecessor_event_id"]
            if parent is None: roots.append(row); continue
            if str(parent) not in by_id or str(by_id[str(parent)]["payload_sha256"]) != str(row["predecessor_event_digest"]) or str(parent) in children:
                raise ConfigurationError("task override chain has an invalid predecessor or fork")
            children[str(parent)] = str(row["event_id"])
        if len(roots) != 1: raise ConfigurationError("task override chain must have one root")
        chain: list[tuple[Any, dict[str, Any]]] = []; current = str(roots[0]["event_id"]); seen: set[str] = set()
        while current:
            if current in seen: raise ConfigurationError("task override chain has a cycle")
            seen.add(current); chain.append((by_id[current], parsed[current])); current = children.get(current, "")
        if len(chain) != len(rows): raise ConfigurationError("task override chain is disconnected")
        return chain

    def set_override(self, *, event_id: str, plan: Mapping[str, Any], actor: str, reason: str,
                     task_id: str | None = None, fleet_id: str | None = None,
                     requested_capability_id: str | None = None,
                     selected_capability_id: str | None = None,
                     now: datetime | None = None, **rejected: Any) -> dict[str, Any]:
        if rejected: raise ConfigurationError("caller loads and profiles are not authority")
        event_id = _identifier(event_id, label="override event ID"); actor = _identifier(actor, label="override actor")
        if not isinstance(reason, str) or not reason.strip(): raise ConfigurationError("override reason is required")
        keys = ("task_id", "fleet_id", "requested_capability_id", "selected_capability_id")
        if not isinstance(plan, Mapping) or any(not isinstance(plan.get(key), str) for key in keys): raise ConfigurationError("task override plan is malformed")
        supplied = (task_id, fleet_id, requested_capability_id, selected_capability_id)
        if any(value is not None for value in supplied) and tuple(plan[key] for key in keys) != supplied:
            raise ConfigurationError("task override identifiers are not exact")
        # BEGIN IMMEDIATE covers re-derivation, exact comparison, snapshot,
        # event, and audit as one fail-closed operation.
        with self.db.transaction() as connection:
            old = connection.execute("SELECT * FROM task_override_events WHERE event_id=?", (event_id,)).fetchone()
            if old is not None:
                prior = self._payload(old)
                if (prior["actor"] == actor and prior["reason"] == reason.strip() and prior["event_type"] == "SET" and
                        prior.get("plan_binding") == dict(plan)):
                    return {"event_id": event_id, "payload_sha256": str(old["payload_sha256"]), "idempotent": True, "capacity_recorded": False, "dispatch_effective": False}
                raise ConfigurationError("immutable override event ID collision")
            fresh = self.plan_override(task_id=str(plan["task_id"]), fleet_id=str(plan["fleet_id"]), requested_capability_id=str(plan["requested_capability_id"]), selected_capability_id=str(plan["selected_capability_id"]), now=now)
            exact = ("plan_digest", "snapshot_digest", "manifest_digest", "policy_profile_digest", "activation_head", "requirement_digest", "requested_baseline_digest")
            if any(plan.get(key) != fresh[key] for key in exact) or plan.get("snapshot") != fresh["snapshot"]:
                raise ConfigurationError("task override plan is stale or malformed")
            reasons = fresh["reason_codes"]
            if any(reason != "LOAD_UNKNOWN" for reason in reasons):
                raise ConfigurationError("task override is ineligible")
            snap = fresh["snapshot"]; source = snap["payload"]; snap_json = canonical_json_bytes(snap).decode("utf-8")
            existing = connection.execute("SELECT payload_sha256 FROM task_override_requirement_snapshots WHERE snapshot_id=?", (fresh["snapshot_id"],)).fetchone()
            if existing is None:
                connection.execute("""INSERT INTO task_override_requirement_snapshots(snapshot_id,payload_sha256,schema_version,payload_json,task_id,plan_id,node_id,brief_id,brief_digest,plan_spec_id,plan_spec_digest,policy_profile_id,policy_profile_digest,fleet_id,manifest_digest,activation_event_id,activation_event_digest,requested_capability_id,requested_baseline_digest,requirement_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (fresh["snapshot_id"], fresh["snapshot_digest"], "1.0", snap_json, fresh["task_id"], source["task_binding"]["plan_id"], source["task_binding"]["node_id"], source["brief"]["brief_id"], source["brief"]["brief_digest"], source["plan_spec"]["plan_spec_id"], source["plan_spec"]["plan_spec_digest"], source["policy_profile"]["policy_id"], fresh["policy_profile_digest"], fresh["fleet_id"], fresh["manifest_digest"], fresh["activation_head"]["event_id"], fresh["activation_head"]["payload_sha256"], fresh["requested_capability_id"], fresh["requested_baseline_digest"], fresh["requirement_digest"], utc_now(), actor, reason.strip()))
            elif str(existing["payload_sha256"]) != fresh["snapshot_digest"]:
                raise ConfigurationError("immutable task override snapshot collision")
            other = connection.execute("SELECT fleet_id,requested_capability_id FROM task_override_events WHERE task_id=? LIMIT 1", (fresh["task_id"],)).fetchone()
            if other is not None and (other["fleet_id"] != fresh["fleet_id"] or other["requested_capability_id"] != fresh["requested_capability_id"]):
                raise ConfigurationError("task already has a different immutable override chain")
            chain = self._task_override_chain(fresh["task_id"], fresh["fleet_id"], fresh["requested_capability_id"])
            predecessor = None if not chain else {"event_id": str(chain[-1][0]["event_id"]), "payload_sha256": str(chain[-1][0]["payload_sha256"])}
            payload = {"event_id": event_id, "event_type": "SET", "task_id": fresh["task_id"], "snapshot_id": fresh["snapshot_id"], "snapshot_digest": fresh["snapshot_digest"], "fleet_id": fresh["fleet_id"], "manifest_digest": fresh["manifest_digest"], "requested_capability_id": fresh["requested_capability_id"], "selected_capability_id": fresh["selected_capability_id"], "plan_binding": fresh, "predecessor": predecessor, "occurred_at": self._now(now).isoformat(timespec="seconds"), "actor": actor, "reason": reason.strip()}
            digest = payload_sha256(payload); pred_id, pred_digest = (None, None) if predecessor is None else (predecessor["event_id"], predecessor["payload_sha256"])
            connection.execute("INSERT INTO task_override_events(event_id,payload_sha256,schema_version,payload_json,event_type,task_id,snapshot_id,snapshot_digest,fleet_id,manifest_digest,requested_capability_id,selected_capability_id,predecessor_event_id,predecessor_event_digest,occurred_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (event_id, digest, "1.0", canonical_json_bytes(payload).decode("utf-8"), "SET", fresh["task_id"], fresh["snapshot_id"], fresh["snapshot_digest"], fresh["fleet_id"], fresh["manifest_digest"], fresh["requested_capability_id"], fresh["selected_capability_id"], pred_id, pred_digest, payload["occurred_at"], utc_now(), actor, reason.strip()))
            self._audit(connection, actor=actor, event_type="TASK_CAPABILITY_OVERRIDE", reason=reason.strip(), controller_version=self.controller_version, policy_version=self.policy_version, details={"task_id": fresh["task_id"], "fleet_id": fresh["fleet_id"], "requested_capability_id": fresh["requested_capability_id"], "selected_capability_id": fresh["selected_capability_id"], "dispatch_effective": False})
        return {"event_id": event_id, "payload_sha256": digest, "idempotent": False, "capacity_recorded": False, "dispatch_effective": False}

    def clear_override(self, *, event_id: str, task_id: str, fleet_id: str, requested_capability_id: str,
                       actor: str, reason: str, selected_capability_id: str | None = None, now: datetime | None = None, **rejected: Any) -> dict[str, Any]:
        if rejected: raise ConfigurationError("caller override authority is invalid")
        event_id = _identifier(event_id, label="override event ID"); task_id = _identifier(task_id, label="task ID"); fleet_id = _identifier(fleet_id, label="fleet ID"); requested = _identifier(requested_capability_id, label="requested capability ID"); actor = _identifier(actor, label="override actor")
        with self.db.transaction() as connection:
            old = connection.execute("SELECT * FROM task_override_events WHERE event_id=?", (event_id,)).fetchone()
            if old is not None:
                prior = self._payload(old)
                if prior["event_type"] == "CLEARED" and prior["task_id"] == task_id and prior["fleet_id"] == fleet_id and prior["requested_capability_id"] == requested and prior["actor"] == actor and prior["reason"] == reason.strip(): return {"event_id": event_id, "payload_sha256": str(old["payload_sha256"]), "idempotent": True, "capacity_recorded": False, "dispatch_effective": False}
                raise ConfigurationError("immutable override event ID collision")
            chain = self._task_override_chain(task_id, fleet_id, requested)
            if not chain or chain[-1][1]["event_type"] != "SET": raise ConfigurationError("no active task capability override exists")
            row, last = chain[-1]
            if selected_capability_id is not None and selected_capability_id != last["selected_capability_id"]: raise ConfigurationError("clear selected capability is not exact")
            payload = {"event_id": event_id, "event_type": "CLEARED", "task_id": task_id, "snapshot_id": last["snapshot_id"], "snapshot_digest": last["snapshot_digest"], "fleet_id": fleet_id, "manifest_digest": last["manifest_digest"], "requested_capability_id": requested, "selected_capability_id": None, "predecessor": {"event_id": str(row["event_id"]), "payload_sha256": str(row["payload_sha256"])}, "occurred_at": self._now(now).isoformat(timespec="seconds"), "actor": actor, "reason": reason.strip()}
            digest = payload_sha256(payload); predecessor = payload["predecessor"]
            connection.execute("INSERT INTO task_override_events(event_id,payload_sha256,schema_version,payload_json,event_type,task_id,snapshot_id,snapshot_digest,fleet_id,manifest_digest,requested_capability_id,selected_capability_id,predecessor_event_id,predecessor_event_digest,occurred_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (event_id,digest,"1.0",canonical_json_bytes(payload).decode("utf-8"),"CLEARED",task_id,last["snapshot_id"],last["snapshot_digest"],fleet_id,last["manifest_digest"],requested,None,predecessor["event_id"],predecessor["payload_sha256"],payload["occurred_at"],utc_now(),actor,reason.strip()))
            self._audit(connection, actor=actor, event_type="TASK_CAPABILITY_OVERRIDE", reason=reason.strip(), controller_version=self.controller_version, policy_version=self.policy_version, details={"task_id": task_id, "fleet_id": fleet_id, "requested_capability_id": requested, "selected_capability_id": None, "dispatch_effective": False})
        return {"event_id": event_id, "payload_sha256": digest, "idempotent": False, "capacity_recorded": False, "dispatch_effective": False}

    def resolve_override(self, *, task_id: str, fleet_id: str, requested_capability_id: str,
                         selected_capability_id: str | None = None, now: datetime | None = None, **rejected: Any) -> dict[str, Any]:
        if rejected: raise ConfigurationError("caller loads and profiles are not authority")
        task_id = _identifier(task_id, label="task ID"); fleet_id = _identifier(fleet_id, label="fleet ID"); requested = _identifier(requested_capability_id, label="requested capability ID")
        chain = self._task_override_chain(task_id, fleet_id, requested)
        if not chain or chain[-1][1]["event_type"] == "CLEARED":
            legacy = self.db.query("SELECT 1 FROM fleet_override_events WHERE fleet_id=? AND requested_capability_id=? LIMIT 1", (fleet_id, requested))
            return {"availability": "UNKNOWN", "reason_codes": ["LEGACY_UNSCOPED" if legacy else "NO_ACTIVE_OVERRIDE", "LOAD_UNKNOWN"], "capacity_recorded": False, "dispatch_effective": False}
        row, event = chain[-1]
        if selected_capability_id is not None and selected_capability_id != event["selected_capability_id"]: raise ConfigurationError("resolved selected capability is not exact")
        plan = self.plan_override(task_id=task_id, fleet_id=fleet_id, requested_capability_id=requested, selected_capability_id=event["selected_capability_id"], now=now)
        # Current controller task/policy/activation facts must recreate the
        # exact immutable requirement snapshot.  A historical override never
        # follows a task reassignment, policy edit, or invalidated epoch.
        if plan["snapshot_digest"] != event["snapshot_digest"] or plan["snapshot"] != event["plan_binding"]["snapshot"]:
            return {"event_id": str(row["event_id"]), "selected_capability_id": event["selected_capability_id"], "availability": "UNKNOWN", "reason_codes": ["SNAPSHOT_STALE", "LOAD_UNKNOWN"], "capacity_recorded": False, "dispatch_effective": False}
        return {"event_id": str(row["event_id"]), "selected_capability_id": event["selected_capability_id"], "availability": "UNKNOWN", "reason_codes": plan["reason_codes"], "capacity_recorded": False, "dispatch_effective": False}
