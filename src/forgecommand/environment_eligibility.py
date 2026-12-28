"""Read-only, controller-owned pre-dispatch selection for EnvironmentSpec work.

This is intentionally a decision boundary, not a dispatcher.  It creates no
attempt, capability claim, lease, worktree, runtime configuration, or process.
All routing, load and qualification data is re-derived from controller evidence.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .capabilities import normalize_requirement_tier, tier_rank
from .check_catalog import resolve, resolve_node_checks
from .config import Settings
from .contract_ledger import ContractLedger
from .database import CURRENT_SCHEMA_VERSION, Database, read_only_connection
from .build_identity import controller_build
from .environment_contracts import EnvironmentSpec, canonical_json_bytes
from .environment_preview import _checkout_git
from .errors import ConfigurationError
from .fleet_lifecycle import FleetLifecycle
from .machines import LOCAL_MACHINE_ID, load_machine_snapshot, machine_exclusion_reasons, machine_requirement
from .policy import RISK_ORDER
from .profiles import OperatingPolicyRefusal, effective_policy_for
from .qualification_gate import (DEFAULT_MIN_KIND, capability_endpoint, dispatch_capability_id, endpoint_identity_matches, exact_qualification, load_active_fleet, runtime_adapter_of,
                                 record_from_connection as _record_from_connection, record_usable_on_connection as _record_usable_on_connection)


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _machine_reason_code(code: str) -> str:
    """Environment reason codes are UPPER_SNAKE and always carry a MACHINE_ prefix."""
    name = code.upper().replace(":", "_").replace("-", "_")
    return name if name.startswith("MACHINE_") else "MACHINE_" + name


def _blocked(reasons: list[str], *, execution_id: str, node_id: str, evidence: dict[str, Any]) -> dict[str, Any]:
    decision = {"schema_version": "1.0", "execution_id": execution_id, "node_id": node_id,
                "availability": "BLOCKED", "reason_codes": sorted(set(reasons)), "evidence": evidence,
                "selection": None, "task_packet_context": None, "non_launching": True}
    return {**decision, "decision_digest": _digest(decision)}


def _health_projection(health: Any, configured: Any, current: datetime) -> dict[str, Any] | None:
    """Accept only timestamped controller-owned, non-probe health evidence."""
    try:
        evidence = json.loads(str(health["evidence_json"])) if health is not None else {}
        observed = datetime.fromisoformat(str(health["observed_at"]).replace("Z", "+00:00"))
        stale_after = datetime.fromisoformat(str(health["stale_after"]).replace("Z", "+00:00"))
        projection = {"capability_id": str(health["capability_id"]) if "capability_id" in health else "", "availability": str(health["availability"]), "dispatchable": int(health["dispatchable"]), "observed_at": str(health["observed_at"]), "stale_after": str(health["stale_after"]), "source": evidence.get("health_source"), "endpoint_id": evidence.get("inference_endpoint_id"), "harness": evidence.get("inference_harness"), "model_identity": evidence.get("inference_model_identity"), "evidence_digest": _digest(evidence)}
        return projection if (health is not None and projection["availability"] == "AVAILABLE" and projection["dispatchable"] == 1 and observed <= current < stale_after and projection["source"] == "controller-runtime-refresh-v1" and evidence.get("inference_endpoint_healthy") is True and projection["endpoint_id"] == configured.endpoint_id and projection["harness"] == configured.harness and projection["model_identity"] == configured.model_identity) else None
    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
        return None


def _remote_health_projection(health: Any, configured: Any, current: datetime) -> dict[str, Any] | None:
    """RC-E1: accept a capability on another machine only while its registry evidence is current and names the configured endpoint and model."""
    try:
        evidence = json.loads(str(health["evidence_json"]))
        observed = datetime.fromisoformat(str(health["observed_at"]).replace("Z", "+00:00"))
        stale_after = datetime.fromisoformat(str(health["stale_after"]).replace("Z", "+00:00"))
        projection = {"capability_id": str(health["capability_id"]), "machine_id": str(health["machine_id"]), "availability": str(health["availability"]),
                      "dispatchable": int(health["dispatchable"]), "observed_at": str(health["observed_at"]), "stale_after": str(health["stale_after"]),
                      "source": evidence.get("health_source"), "endpoint_id": evidence.get("inference_endpoint_id"), "model_identity": evidence.get("inference_model_identity"),
                      "evidence_digest": _digest(evidence)}
        return projection if (projection["availability"] == "AVAILABLE" and projection["dispatchable"] == 1 and observed <= current < stale_after
                              and projection["source"] == "machine-registry-v1" and projection["endpoint_id"] == configured.endpoint_id
                              and projection["model_identity"] == configured.model_identity == str(health["model_identity"])) else None
    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
        return None


def _health_is_current(health: Any, configured: Any, current: datetime) -> bool:
    return _health_projection(health, configured, current) is not None


def _override_on_connection(connection: Any, *, task_id: str, fleet_id: str, manifest_digest: str, plan_id: str, node_id: str, activation_event_id: str, activation_event_digest: str, requirement: dict[str, Any]) -> tuple[str | None, str | None]:
    """Replay the one task chain; a terminal clear means no override."""
    rows = list(connection.execute("SELECT * FROM task_override_events WHERE task_id=? ORDER BY sequence_id", (task_id,)))
    previous: dict[str, Any] | None = None
    for row in rows:
        payload = json.loads(str(row["payload_json"]))
        if (not isinstance(payload, dict) or _digest(payload) != row["payload_sha256"] or payload.get("event_id") != row["event_id"]
                or payload.get("task_id") != task_id or payload.get("fleet_id") != fleet_id or payload.get("manifest_digest") != manifest_digest):
            raise ConfigurationError("task override projection is corrupt")
        expected = None if previous is None else {"event_id": previous["event_id"], "payload_sha256": previous["digest"]}
        if payload.get("predecessor") != expected or payload.get("event_type") not in {"SET", "CLEARED"}:
            raise ConfigurationError("task override chain is corrupt")
        previous = {"event_id": str(row["event_id"]), "digest": str(row["payload_sha256"]), "payload": payload}
    if previous is None or previous["payload"]["event_type"] == "CLEARED":
        return None, None
    payload = previous["payload"]; selected = payload.get("selected_capability_id")
    snapshot = connection.execute("SELECT * FROM task_override_requirement_snapshots WHERE snapshot_id=? AND payload_sha256=? AND task_id=?", (payload.get("snapshot_id"), payload.get("snapshot_digest"), task_id)).fetchone()
    try:
        envelope = json.loads(str(snapshot["payload_json"])); body = envelope["payload"]
        policy = connection.execute("SELECT pp.policy_id,pp.body_json FROM tasks t JOIN repositories r ON r.repository_id=t.repository_id JOIN policy_profiles pp ON pp.policy_id=r.policy_profile WHERE t.task_id=?", (task_id,)).fetchone()
        valid = (snapshot is not None and isinstance(envelope, dict) and envelope.get("schema_version") == "1.0" and envelope.get("object_id") == snapshot["snapshot_id"] and envelope.get("payload_sha256") == snapshot["payload_sha256"] and _digest(body) == snapshot["payload_sha256"] and body["task_id"] == task_id and body["task_binding"] == {"plan_id": plan_id, "node_id": node_id} and body["fleet"]["fleet_id"] == fleet_id and body["fleet"]["manifest_digest"] == manifest_digest and body["fleet"]["activation_epoch"] == {"event_id": activation_event_id, "payload_sha256": activation_event_digest} and body["policy_profile"]["policy_id"] == policy["policy_id"] and body["policy_profile"]["body_digest"] == _digest(json.loads(str(policy["body_json"]))) and body["requirement"]["role"] == requirement["model_role"] and body["requirement"]["tools"] == requirement["required_tools"] and body["requirement"]["minimum_tier"] == requirement["minimum_tier"] and body["requirement"]["risk_class"] == requirement["risk_class"] and body["requirement"]["minimum_context"] == requirement["minimum_context"] and body["requirement"]["slots"] == requirement["slots"])
    except (TypeError, KeyError, json.JSONDecodeError, ConfigurationError):
        valid = False
    if not isinstance(selected, str) or not valid:
        raise ConfigurationError("task override is not recreatable")
    return selected, previous["event_id"]


class EnvironmentEligibility:
    """A narrow facade over immutable execution/fleet/configuration evidence."""

    def __init__(self, database: Database, ledger: ContractLedger, lifecycle: FleetLifecycle, settings: Settings,
                 *, policy_body: dict[str, Any]):
        self.db, self.ledger, self.lifecycle = database, ledger, lifecycle
        self.settings, self.policy_body = settings, policy_body

    def evaluate(self, execution_id: str, node_id: str, *, now: datetime | None = None) -> dict[str, Any]:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        with read_only_connection(self.db.path, expected_schema_version=CURRENT_SCHEMA_VERSION) as connection:
            # Pin every authority read to one SQLite snapshot.  Closing this
            # query-only connection rolls the read transaction back harmlessly.
            connection.execute("BEGIN")
            execution = connection.execute("SELECT * FROM environment_executions WHERE execution_id=?", (execution_id,)).fetchone()
            node = connection.execute("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND node_id=?", (execution_id, node_id)).fetchone()
            if execution is None or node is None:
                raise ConfigurationError("environment execution node is unknown")
            saga = connection.execute("SELECT payload_json FROM environment_sagas WHERE saga_id=? AND payload_sha256=?", (execution["saga_id"], execution["saga_digest"])).fetchone()
            try:
                spec = EnvironmentSpec.from_object(json.loads(str(saga["payload_json"]))["preview"]["payload"]["environment_spec"])
                self.ledger._validate_execution_composite(connection, execution, spec)
                events = list(connection.execute("SELECT * FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id", (execution_id,)))
                nodes = list(connection.execute("SELECT node_id,member_id,task_id,node_kind FROM environment_execution_nodes WHERE execution_id=? ORDER BY node_id", (execution_id,)))
                status = self.ledger._derive_execution_status(execution, events, nodes)
            except (ConfigurationError, KeyError, TypeError, json.JSONDecodeError) as exc:
                raise ConfigurationError("environment execution replay is invalid") from exc
            evidence: dict[str, Any] = {"execution_digest": str(execution["payload_sha256"]),
                                        "event_head": status["event_head"], "facts": []}
            if node["task_id"] is None or node["node_kind"] != "repository":
                return _blocked(["NON_EXECUTABLE_NODE"], execution_id=execution_id, node_id=node_id, evidence=evidence)
            member = connection.execute("SELECT * FROM saga_members WHERE saga_id=? AND member_id=?", (execution["saga_id"], node["member_id"])).fetchone()
            repository = connection.execute("SELECT * FROM repositories WHERE repository_id=?", (node["repository_id"],)).fetchone()
            if member is None or repository is None:
                return _blocked(["MISSING_CONTROLLER_PROJECTION"], execution_id=execution_id, node_id=node_id, evidence=evidence)
            try:
                path = Path(str(member["path"])).resolve(strict=True)
                stat = path.stat(); facts = _checkout_git(path)
                checkout_exact = (stat.st_dev == member["device"] and stat.st_ino == member["inode"] and
                                  facts["head_ref"] == member["ref"] and facts["head_sha"] == member["head_sha"] == member["base_sha"] == node["base_sha"] and
                                  not facts["dirty"] and str(path) == str(repository["local_checkout"]))
            except (OSError, ConfigurationError):
                checkout_exact = False
            # Paths are deliberately used only for controller reinspection and
            # never escape in evidence or a packet.
            evidence["facts"].append({"checkout": "EXACT" if checkout_exact else "MISMATCH"})
            if not checkout_exact or node["ref"] != member["ref"] or node["repository_id"] != member["repository_id"]:
                return _blocked(["CHECKOUT_FACTS_MISMATCH"], execution_id=execution_id, node_id=node_id, evidence=evidence)
            node_checks = json.loads(str(connection.execute("SELECT payload_json FROM environment_execution_nodes WHERE execution_id=? AND node_id=?", (execution_id, node_id)).fetchone()[0]))["node"]["checks"]
            catalog_digest, _ = resolve(self.policy_body, [])
            if catalog_digest != execution["check_catalog_digest"]:
                return _blocked(["CHECK_CATALOG_MISMATCH"], execution_id=execution_id, node_id=node_id, evidence=evidence)
            try:      # each spec check is the catalog check <node repository id>/<name>, which must bind to the node's repository (P8-04 14.6, R7-3)
                resolve_node_checks(self.policy_body, node_checks, {str(node["member_id"]): str(node["repository_id"])})
            except ConfigurationError:
                return _blocked(["CHECK_OWNER_MISMATCH"], execution_id=execution_id, node_id=node_id, evidence=evidence)
            evidence["facts"].append({"catalog": "EXACT", "policy": "EXACT" if member["policy_digest"] == execution["policy_digest"] else "MISMATCH"})
            if member["policy_digest"] != execution["policy_digest"]:
                return _blocked(["POLICY_MISMATCH"], execution_id=execution_id, node_id=node_id, evidence=evidence)
            # One shared rule (qualification_gate): the ACTIVE Fleet epoch, its manifest, and its qualification snapshot.
            fleet, fleet_reason = load_active_fleet(connection)
            if fleet is None:
                return _blocked([fleet_reason or "NO_ACTIVE_FLEET_EPOCH"], execution_id=execution_id, node_id=node_id, evidence=evidence)
            activation, manifest = fleet.activation, fleet.manifest
            fleet_binding = fleet.binding
            node_body = json.loads(str(node["payload_json"]))["node"]
            task = connection.execute("SELECT risk_class FROM tasks WHERE task_id=?", (node["task_id"],)).fetchone()
            plan_node = connection.execute("SELECT capability_requirement_json FROM plan_nodes WHERE plan_id=? AND node_id=? AND task_id=?", (node["plan_id"], node["node_id"], node["task_id"])).fetchone()
            try:
                requirement = json.loads(str(plan_node["capability_requirement_json"]))
            except (TypeError, KeyError, json.JSONDecodeError):
                return _blocked(["PLAN_REQUIREMENT_CORRUPT"], execution_id=execution_id, node_id=node_id, evidence={**evidence, "fleet": fleet_binding})
            expected_requirement = {"repository_id":str(node["repository_id"]),"model_role":"implementation","required_tools":["acp"],"minimum_context":1,"risk_class":str(task["risk_class"]),"slots":1,"minimum_tier":"basic"}
            if normalize_requirement_tier(requirement) != expected_requirement:
                return _blocked(["PLAN_REQUIREMENT_CORRUPT"], execution_id=execution_id, node_id=node_id, evidence={**evidence, "fleet": fleet_binding})
            requirement_digest = _digest(requirement)
            qualification_requirements_digest = _digest(spec.envelope.payload["qualification_requirements"])
            candidates: list[dict[str, Any]] = []
            reasons: list[str] = []
            endpoints = fleet.endpoints
            # D-013: the policy's weakest acceptable qualification kind, and the running build every record must be bound to.  An
            # unresolvable policy selects nothing new here (the writer re-composes the policy at claim time and refuses on it), so the
            # default kind applies to this read-only selection.
            try:
                min_kind = effective_policy_for(self.policy_body, str(repository["policy_profile"])).min_qualification_kind
            except OperatingPolicyRefusal:
                min_kind = DEFAULT_MIN_KIND
            running_build = controller_build()
            for configured in self.settings.inference_endpoints:
                if not configured.environment_eligible:
                    continue
                endpoint = endpoints.get(configured.endpoint_id)
                if endpoint is None:
                    reasons.append("CONFIGURED_ENDPOINT_NOT_IN_FLEET"); continue
                # Assistant reviewer endpoints intentionally have null generic
                # capacity metadata and are never implementation candidates.
                # Reject before any capacity comparison or runtime arithmetic.
                if "assistant_endpoint" in endpoint:
                    reasons.append("ASSISTANT_ENDPOINT_REVIEW_ONLY"); continue
                identity = configured.environment_identity()
                if not endpoint_identity_matches(configured, endpoint):
                    reasons.append("RUNTIME_IDENTITY_MISMATCH"); continue
                capability_id = dispatch_capability_id(self.settings, configured.endpoint_id)
                health = connection.execute("SELECT * FROM worker_capabilities WHERE capability_id=?", (capability_id,)).fetchone()
                health_projection = _health_projection(health, configured, current)
                if health_projection is None:
                    reasons.append("RUNTIME_HEALTH_EVIDENCE_MISSING_OR_STALE"); continue
                # The machine hosting this capability must be eligible on the same
                # pinned snapshot; unknown machine evidence is never eligible.
                machine_id = str(health["machine_id"]) if "machine_id" in health.keys() else LOCAL_MACHINE_ID
                machine_reasons = machine_exclusion_reasons(
                    load_machine_snapshot(connection, machine_id),
                    machine_requirement(repository_id=str(requirement["repository_id"]), runtime_adapter_id=str(health["runtime_adapter"]), slots=int(requirement["slots"])),
                    current,
                )
                if machine_reasons:
                    reasons.extend(_machine_reason_code(code) for code in machine_reasons); continue
                if ("implementation" not in endpoint["roles"] or "acp" not in endpoint["tools"] or
                    tier_rank(endpoint["tier"]) < 0 or
                    RISK_ORDER[endpoint["max_risk"]] < RISK_ORDER[requirement["risk_class"]] or
                    endpoint["context"] < 1 or endpoint["max_output"] < 1 or endpoint["slots"] < 1):
                    reasons.append("CAPABILITY_REQUIREMENT_MISMATCH"); continue
                record, qualification_reason = exact_qualification(connection, fleet, endpoint, role="implementation", now=current, min_kind=min_kind, controller_build=running_build,
                                                                  runtime_adapter=runtime_adapter_of(capability_id))
                if record is None:
                    reasons.append(qualification_reason); continue
                candidates.append({"capability_id": endpoint["capability_id"], "endpoint_id": endpoint["endpoint_id"],
                                   "qualification_id": record.envelope.object_id, "qualification_digest": record.digest,
                                   "profile_id": endpoint["resource_profile"], "runtime_identity": identity, "health_evidence": health_projection,
                                   "cost_rank": configured.cost_rank})
            # RC-E1: a capability registered on another machine serves a configured endpoint too.  It is judged on the same pinned snapshot, by the same machine
            # reasons and by the endpoint's exact qualification; only its selection names the machine and the capability row, so a local decision is unchanged.
            for remote in connection.execute("SELECT * FROM worker_capabilities WHERE machine_id IS NOT NULL AND machine_id<>? ORDER BY capability_id", (LOCAL_MACHINE_ID,)).fetchall():
                remote_id = str(remote["capability_id"])
                configured = next((item for item in self.settings.inference_endpoints if item.endpoint_id == capability_endpoint(remote_id)), None)
                if configured is None or not configured.environment_eligible:
                    continue
                endpoint = endpoints.get(configured.endpoint_id)
                if endpoint is None or "assistant_endpoint" in endpoint:
                    reasons.append("CONFIGURED_ENDPOINT_NOT_IN_FLEET" if endpoint is None else "ASSISTANT_ENDPOINT_REVIEW_ONLY")
                    continue
                if not endpoint_identity_matches(configured, endpoint):
                    reasons.append("RUNTIME_IDENTITY_MISMATCH")
                    continue
                health_projection = _remote_health_projection(remote, configured, current)
                if health_projection is None:
                    reasons.append("RUNTIME_HEALTH_EVIDENCE_MISSING_OR_STALE")
                    continue
                machine_id = str(remote["machine_id"])
                machine_reasons = machine_exclusion_reasons(
                    load_machine_snapshot(connection, machine_id),
                    machine_requirement(repository_id=str(requirement["repository_id"]), runtime_adapter_id=str(remote["runtime_adapter"]), slots=int(requirement["slots"])),
                    current,
                )
                if machine_reasons:
                    reasons.extend(_machine_reason_code(code) for code in machine_reasons)
                    continue
                if ("implementation" not in endpoint["roles"] or "acp" not in endpoint["tools"] or tier_rank(endpoint["tier"]) < 0 or
                    RISK_ORDER[endpoint["max_risk"]] < RISK_ORDER[requirement["risk_class"]] or RISK_ORDER.get(str(remote["max_risk"]), -1) < RISK_ORDER[requirement["risk_class"]] or
                    endpoint["context"] < 1 or endpoint["max_output"] < 1 or endpoint["slots"] < 1):
                    reasons.append("CAPABILITY_REQUIREMENT_MISMATCH")
                    continue
                record, qualification_reason = exact_qualification(connection, fleet, endpoint, role="implementation", now=current, min_kind=min_kind, controller_build=running_build,
                                                                  runtime_adapter=runtime_adapter_of(remote_id))
                if record is None:
                    reasons.append(qualification_reason)
                    continue
                candidates.append({"capability_id": endpoint["capability_id"], "endpoint_id": endpoint["endpoint_id"],
                                   "qualification_id": record.envelope.object_id, "qualification_digest": record.digest,
                                   "profile_id": endpoint["resource_profile"], "runtime_identity": configured.environment_identity(), "health_evidence": health_projection,
                                   "machine_id": machine_id, "runtime_capability_id": remote_id, "cost_rank": int(remote["cost_rank"])})
            if not candidates:
                return _blocked(reasons or ["NO_ENVIRONMENT_ELIGIBLE_RUNTIME"], execution_id=execution_id, node_id=node_id, evidence={**evidence, "fleet": fleet_binding, "qualification_requirements_digest": qualification_requirements_digest})
            # Existing override evidence is only considered by the controller's
            # task-scoped resolver; no caller can inject a selected target.
            try:
                override_capability, override_event = _override_on_connection(connection, task_id=str(node["task_id"]), fleet_id=manifest.envelope.object_id, manifest_digest=manifest.digest, plan_id=str(node["plan_id"]), node_id=str(node["node_id"]), activation_event_id=str(activation["event_id"]), activation_event_digest=str(activation["payload_sha256"]), requirement=requirement)
            except ConfigurationError:
                return _blocked(["TASK_OVERRIDE_CORRUPT"], execution_id=execution_id, node_id=node_id, evidence={**evidence, "fleet": fleet_binding})
            if override_capability is not None:
                overridden = [item for item in candidates if item["capability_id"] == override_capability]
                if len(overridden) != 1:
                    return _blocked(["TASK_OVERRIDE_NOT_RECREATABLE"], execution_id=execution_id, node_id=node_id, evidence={**evidence, "fleet": fleet_binding})
                selected = overridden[0]
                selected["task_override_event_id"] = override_event
            else:
                selected = sorted(candidates, key=lambda item: (item["cost_rank"], item["capability_id"]))[0]
            context = {"execution_id": str(execution["execution_id"]), "saga_id": str(execution["saga_id"]), "environment_id": str(execution["environment_id"]), "spec_digest": str(execution["spec_digest"]), "preview_id": str(execution["preview_id"]), "preview_digest": str(execution["preview_digest"]), "confirmation_digest": str(execution["confirmation_digest"]), "node_id": str(node["node_id"]), "node_digest": str(node["node_digest"]), "member_id": str(node["member_id"]), "repository_id": str(node["repository_id"]), "ref": str(node["ref"]), "base_sha": str(node["base_sha"]), "dependency_evidence": [], "declared_inputs": node_body["inputs"], "declared_outputs": node_body["outputs"], "qualification_requirement_digest": qualification_requirements_digest, "event_head": status["event_head"]}
            decision = {"schema_version": "1.0", "execution_id": execution_id, "node_id": node_id, "availability": "AVAILABLE", "reason_codes": [], "evidence": {**evidence, "fleet": fleet_binding, "qualification_requirements_digest": qualification_requirements_digest}, "selection": {key: value for key, value in selected.items() if key != "cost_rank"}, "requirement": requirement, "requirement_digest": requirement_digest, "task_packet_context": context, "non_launching": True}
            return {**decision, "decision_digest": _digest(decision)}
