"""Bounded, read-only planning and review projections.

These functions deliberately do not construct ``Controller``.  The controller
constructor migrates and synchronizes SQLite state, which would violate the
read-only contract for planning, validation, and review exports.
"""

from __future__ import annotations

import hashlib
import json
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .beta_execution_policy import PROFILE_PATH
from .capabilities import WorkerCapability
from .config import Settings
from .contracts import TaskBrief
from .database import CURRENT_SCHEMA_VERSION, read_only_connection
from .errors import ConfigurationError, ConductorError
from .evidence import bounded_redacted, immutable_artifact_reference, json_or_none
from .gitops import GitCoordinator
from .legacy_translation import legacy_routing
from .network import endpoint_healthy
from .orchestration import PlanSpec, PlanNodeSpec, validate_plan_spec
from .policy_store import policy_engine, retry_policy
from .repositories import RepositoryRegistry
from .repository_context import scan_repository
from .runtime.herdr import HerdrRuntime
from .runtime.omp import adapter_ids_equal, transport_adapter_id
from .states import TaskState, legal_operator_actions


BRIDGE_SCHEMA_VERSION = "1.0"
READ_ONLY_SCHEMA_VERSION = CURRENT_SCHEMA_VERSION
MAX_BUNDLE_BYTES = 262_144
MAX_BRIEF_BYTES = 65_536
MAX_CAPABILITIES = 16
MAX_TASKS = 32
MAX_ATTEMPTS = 20
MAX_CHANGED_FILES = 100
MAX_CHECKS = 100
MAX_LIST_ITEMS = 50
MAX_PREVIEW_CHARACTERS = 1_000


class ReadOnlyBridgeError(ConductorError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message[:MAX_PREVIEW_CHARACTERS]
        super().__init__(self.message)

    def to_object(self) -> dict[str, Any]:
        return {
            "schema_version": BRIDGE_SCHEMA_VERSION,
            "error": {"code": self.code, "message": self.message},
        }


def _root_path(root: str | Path) -> Path:
    return Path(root).expanduser().resolve()


def _schema_path(root: Path, name: str) -> Path | Traversable:
    """The schema under ``<root>/schemas``, else the copy shipped inside the package (an installed controller root has no ``schemas`` folder)."""
    local = root / "schemas" / name
    return local if local.is_file() else files("forgecommand").joinpath("schemas", name)


def _profile_path(root: Path) -> Path | Traversable:
    """The root's deployment profile, else the execution-policy profile shipped with the package (the same text setup writes)."""
    local = root / PROFILE_PATH
    return local if local.exists() else files("forgecommand").joinpath("data", "beta-2.0-execution-policy.json")


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _load_json(path: Path | Traversable, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReadOnlyBridgeError("CONFIG_INVALID", f"cannot load {label}") from exc
    if not isinstance(value, dict):
        raise ReadOnlyBridgeError("CONFIG_INVALID", f"{label} must be a JSON object")
    return value


def _validate_schema(root: Path, schema_name: str, value: Any) -> None:
    schema = _load_json(_schema_path(root, schema_name), schema_name)
    try:
        Draft202012Validator(schema).validate(value)
    except ValidationError as exc:
        path = ".".join(str(item) for item in exc.absolute_path) or "document"
        raise ReadOnlyBridgeError("CONTRACT_INVALID", f"{schema_name} rejected {path}") from exc


def _assert_bundle_bound(root: Path, schema_name: str, value: dict[str, Any]) -> dict[str, Any]:
    rendered = _canonical_bytes(value)
    if len(rendered) > MAX_BUNDLE_BYTES:
        raise ReadOnlyBridgeError("BUNDLE_BOUND_EXCEEDED", "bounded bundle exceeds 262144 bytes")
    _validate_schema(root, schema_name, value)
    return value


def _loopback_url(value: str) -> bool:
    parsed = urlsplit(value)
    return parsed.scheme in {"http", "https"} and parsed.hostname in {"127.0.0.1", "::1", "localhost"}


def _normalized_endpoint(value: str) -> tuple[str, str, int | None]:
    parsed = urlsplit(value)
    return parsed.scheme, parsed.hostname or "", parsed.port


def load_deployment_profile(root: str | Path, settings: Settings | None = None) -> tuple[dict[str, Any], str]:
    """Load and cross-check the fixed local profile without writes.

    A profile that holds only the execution policy (what setup writes, and what ships with the package) names no endpoint, model or role, so
    there is nothing in it to cross-check; a profile with the deployment sections must match the controller configuration exactly."""
    project_root = _root_path(root)
    settings = settings or Settings.from_root(project_root)
    profile = _load_json(_profile_path(project_root), "deployment profile")
    _validate_schema(project_root, "deployment-profile.schema.json", profile)
    if "local_inference" not in profile:
        return profile, _sha256(profile)
    local = profile["local_inference"]
    if not _loopback_url(local["base_url"]) or urlsplit(local["base_url"]).path.rstrip("/") != "/v1":
        raise ReadOnlyBridgeError("PROFILE_MISMATCH", "deployment profile local endpoint must be loopback")
    profile_endpoint = _normalized_endpoint(local["base_url"])
    configured_endpoint = _normalized_endpoint(settings.inference_primary_url)
    configured_primary = settings.endpoint(settings.inference_primary_endpoint_id)
    expected = {
        "rollout_mode": settings.rollout_mode,
        "harness": settings.inference_primary_harness,
        "endpoint_id": settings.inference_primary_endpoint_id,
        "model_identity": settings.inference_primary_model_identity,
        "served_model_id": settings.inference_primary_served_model_id,
        "context_capacity": settings.inference_primary_context_capacity,
        "supports_developer_role": configured_primary.supports_developer_role,
        "supports_multiple_system_messages": configured_primary.supports_multiple_system_messages,
        "max_output_tokens": configured_primary.max_output_tokens,
        "slots": configured_primary.slots,
    }
    actual = {
        "rollout_mode": profile["controller"]["rollout_mode"],
        "harness": local["harness"],
        "endpoint_id": local["endpoint_id"],
        "model_identity": local["model_identity"],
        "served_model_id": local["served_model_id"],
        "context_capacity": local["context_capacity"],
        "supports_developer_role": local["supports_developer_role"],
        "supports_multiple_system_messages": local["supports_multiple_system_messages"],
        "max_output_tokens": local["max_output_tokens"],
        "slots": local["slots"],
    }
    if expected != actual or profile_endpoint != configured_endpoint:
        raise ReadOnlyBridgeError("PROFILE_MISMATCH", "deployment profile does not match controller configuration")
    pool = profile["endpoint_pool"]
    configured_pool = [
        {
            "endpoint_id": endpoint.endpoint_id,
            "url": endpoint.url,
            "harness": endpoint.harness,
            "model_identity": endpoint.model_identity,
            "served_model_id": endpoint.served_model_id,
            "model_roles": list(endpoint.model_roles),
            "context_capacity": endpoint.context_capacity,
            "supports_developer_role": endpoint.supports_developer_role,
            "supports_multiple_system_messages": endpoint.supports_multiple_system_messages,
            "max_output_tokens": endpoint.max_output_tokens,
            "slots": endpoint.slots,
            "capability_tier": endpoint.capability_tier,
            "cost_rank": endpoint.cost_rank,
            "max_risk": endpoint.max_risk,
            "optional": endpoint.optional,
        }
        for endpoint in settings.inference_endpoints
    ]
    if pool["schema_version"] != "1.1" or pool["endpoints"] != configured_pool:
        raise ReadOnlyBridgeError("PROFILE_MISMATCH", "deployment profile endpoint pool does not match controller configuration")
    # The schema gives only the shape of a role; which fields each class needs is checked here, against the configuration.
    expected_adapter = transport_adapter_id(settings.omp_execution_transport)      # ECO-D-252: a profile naming the legacy id still matches (adapter_ids_equal)
    for role, definition in profile["roles"].items():
        execution_class = definition["execution_class"]
        if execution_class == "external_codex":
            if definition.get("automatic") is not False or "reasoning" not in definition or "runtime_adapter" in definition:
                raise ReadOnlyBridgeError("PROFILE_MISMATCH", f"external role {role} must not be automatic")
        elif execution_class == "local_worker":
            if (set(definition) & {"automatic", "reasoning"} or not adapter_ids_equal(definition.get("runtime_adapter"), expected_adapter)
                    or definition["model"] != settings.inference_primary_model_identity):
                raise ReadOnlyBridgeError("PROFILE_MISMATCH", f"local role {role} does not match the configured worker")
        else:
            raise ReadOnlyBridgeError("PROFILE_MISMATCH", f"role {role} has an unknown execution class")
    return profile, _sha256(profile)


def _cached_context(
    database: Path, repository_id: str, base_sha: str, now: str,
) -> tuple[dict[str, Any], str, str] | None:
    if not database.is_file():
        return None
    with suppress(ConfigurationError):
        with read_only_connection(database, expected_schema_version=READ_ONLY_SCHEMA_VERSION) as connection:
            row = connection.execute(
                """SELECT context_id,digest,summary_json,stale_after FROM repository_contexts
                   WHERE repository_id=? AND base_sha=? AND valid=1 AND stale_after>?
                   ORDER BY created_at DESC LIMIT 1""",
                (repository_id, base_sha, now),
            ).fetchone()
            if row is not None:
                summary = json.loads(row["summary_json"])
                if isinstance(summary, dict):
                    return summary, row["context_id"], row["stale_after"]
    return None


def _capability_view(
    capability: WorkerCapability,
    repository_id: str,
    exclusions: list[str],
    *,
    current_load: int | None,
) -> dict[str, Any]:
    return {
        "capability_id": capability.capability_id,
        "runtime_adapter": capability.runtime_adapter,
        "model_identity": capability.model_identity,
        "model_roles": sorted(capability.model_roles),
        "availability": capability.availability,
        "dispatchable": bool(capability.dispatchable and not exclusions),
        "slot_count": capability.slot_count,
        "current_load": current_load,
        "context_capacity": capability.context_capacity,
        "tool_permissions": sorted(capability.tool_permissions),
        "repository_eligible": repository_id in capability.repository_access,
        "max_risk": capability.max_risk,
        "cost_rank": capability.cost_rank,
        "stale_after": capability.stale_after,
        "exclusions": sorted(exclusions),
    }


def capabilities_for_bundle(
    settings: Settings, repository_id: str, *, external_models: set[str],
) -> tuple[str, str, list[dict[str, Any]]]:
    now = datetime.now(UTC)
    now_text = now.isoformat(timespec="seconds")
    entries: list[WorkerCapability] = []
    source = "ephemeral_probe"
    database = settings.database
    current_load: int | None = None
    if database.is_file():
        with suppress(ConfigurationError):
            with read_only_connection(database, expected_schema_version=READ_ONLY_SCHEMA_VERSION) as connection:
                rows = connection.execute(
                    "SELECT * FROM worker_capabilities ORDER BY cost_rank,capability_id LIMIT ?",
                    (MAX_CAPABILITIES,),
                ).fetchall()
                try:
                    entries = [WorkerCapability.from_row(row) for row in rows]
                except (KeyError, TypeError, ValueError) as exc:
                    raise ReadOnlyBridgeError(
                        "CAPABILITY_INVALID", "persisted capability evidence is malformed",
                    ) from exc
                current_load = int(connection.execute(
                    "SELECT COUNT(*) FROM workers WHERE state IN ('LEASED','RUNNING','WAITING_INFERENCE')"
                ).fetchone()[0])
                if entries:
                    source = "persisted_read_only"
    if not entries and settings.inference_primary_configured:      # an unconfigured primary has no address: it is not probed and has no capability row
        endpoint_ready = endpoint_healthy(
            settings.inference_primary_url,
            expected_model_id=settings.inference_primary_served_model_id,
            **settings.network_policy_options(),
        )
        try:
            runtime_ready = bool(HerdrRuntime(settings.herdr_session).health().get("healthy")) if settings.legacy_pane_runtime_enabled else settings.omp_execution_transport == "acp"
        except Exception:
            runtime_ready = False
        availability = "AVAILABLE" if endpoint_ready and runtime_ready else "UNAVAILABLE"
        runtime_adapter = transport_adapter_id(settings.omp_execution_transport)
        entries = [WorkerCapability(
            capability_id=f"{runtime_adapter}:{settings.inference_primary_endpoint_id}",
            runtime_adapter=runtime_adapter,
            model_identity=settings.inference_primary_model_identity,
            model_roles=settings.inference_primary_model_roles,
            availability=availability,
            dispatchable=availability == "AVAILABLE" and current_load is not None,
            slot_count=min(settings.worker_limit, settings.inference_slots),
            context_capacity=settings.inference_primary_context_capacity,
            tool_permissions=("read", "grep", "glob", "edit", "write", "bash", "lsp", "todo"),
            repository_access=(repository_id,),
            max_risk="HIGH",
            current_load=current_load if current_load is not None else 0,
            cost_rank=10,
            reliability_successes=0,
            reliability_failures=0,
            observed_at=now_text,
            stale_after=(now + timedelta(seconds=60)).isoformat(timespec="seconds"),
            evidence={"ephemeral": True},
        )]
    rendered: list[dict[str, Any]] = []
    for capability in entries[:MAX_CAPABILITIES]:
        if capability.model_identity in external_models:
            raise ReadOnlyBridgeError(
                "PROFILE_MISMATCH", f"external {legacy_routing().label} role appeared in the worker capability registry",
            )
        exclusions: list[str] = []
        with suppress(ConfigurationError):
            capability.validate()
        if capability.availability != "AVAILABLE":
            exclusions.append(f"availability={capability.availability}")
        if capability.stale_after <= now_text:
            exclusions.append("stale")
        if repository_id not in capability.repository_access:
            exclusions.append("repository_ineligible")
        if current_load is None and source == "ephemeral_probe":
            exclusions.append("current_load_unknown")
        observed_load = current_load
        if observed_load is not None and observed_load >= capability.slot_count:
            exclusions.append("capacity_exhausted")
        rendered.append(_capability_view(
            capability, repository_id, exclusions, current_load=observed_load,
        ))
    rendered.sort(key=lambda item: (
        item["cost_rank"],
        item["current_load"] if item["current_load"] is not None else float("inf"),
        item["capability_id"],
    ))
    return source, now_text, rendered


def planning_bundle(root: str | Path, brief_path: str | Path) -> dict[str, Any]:
    project_root = _root_path(root)
    try:
        brief = TaskBrief.from_path(brief_path)
    except ConfigurationError as exc:
        raise ReadOnlyBridgeError("BRIEF_INVALID", str(exc)) from exc
    if len(brief.canonical_bytes()) > MAX_BRIEF_BYTES:
        raise ReadOnlyBridgeError("BUNDLE_BOUND_EXCEEDED", "canonical TaskBrief exceeds 65536 bytes")
    settings = Settings.from_root(project_root)
    profile, profile_digest = load_deployment_profile(project_root, settings)
    try:
        repository = RepositoryRegistry(settings.registry).get(brief.repository_id)
    except ConfigurationError as exc:
        raise ReadOnlyBridgeError("REPOSITORY_INVALID", str(exc)) from exc
    git = GitCoordinator()
    try:
        base_sha = git.resolve_branch(repository.local_checkout, repository.default_branch)
    except Exception as exc:
        raise ReadOnlyBridgeError("REPOSITORY_INVALID", "configured repository default ref is unavailable") from exc
    observed = datetime.now(UTC).isoformat(timespec="seconds")
    cached = _cached_context(settings.database, brief.repository_id, base_sha, observed)
    if cached is None:
        try:
            scanned_sha, summary = scan_repository(
                brief.repository_id, repository.local_checkout, repository.default_branch, git=git,
            )
        except Exception as exc:
            raise ReadOnlyBridgeError("REPOSITORY_INVALID", "repository structural scan failed") from exc
        if scanned_sha != base_sha:
            raise ReadOnlyBridgeError("REPOSITORY_CHANGED", "repository changed during structural scan")
        context_id, stale_after, cache_status = None, None, "MISS_READ_ONLY"
    else:
        summary, context_id, stale_after = cached
        cache_status = "HIT"
    context_digest = _sha256(summary)
    external_models = {
        role["model"] for role in profile.get("roles", {}).values()
        if role["execution_class"] == "external_codex"
    }
    source, capability_observed_at, capabilities = capabilities_for_bundle(
        settings, brief.repository_id, external_models=external_models,
    )
    policy = policy_engine(settings)
    retry = retry_policy(settings)
    plan_schema = _load_json(_schema_path(project_root, "plan-spec.schema.json"), "PlanSpec schema")
    brief_view = bounded_redacted({
        "brief_id": brief.brief_id, "brief_digest": brief.digest, "title": brief.title,
        "goal": brief.goal, "acceptance_criteria": list(brief.acceptance_criteria),
        "non_goals": list(brief.non_goals), "context_sources": list(brief.context_sources),
        "documentation_references": list(brief.documentation_references),
        "asset_references": list(brief.asset_references),
        "requested_write_scope": list(brief.requested_write_scope),
        "requested_checks": list(brief.requested_checks),
    })
    value = {
        "schema_version": BRIDGE_SCHEMA_VERSION,
        "bundle_kind": "planning",
        "generated_at": observed,
        "deployment_profile": {"profile_id": profile["profile_id"], "sha256": profile_digest},
        "brief": brief_view,
        "repository": {
            "repository_id": brief.repository_id, "default_ref": repository.default_branch,
            "base_sha": base_sha, "dirty": summary["dirty"], "context_id": context_id,
            "context_digest": context_digest, "cache_status": cache_status,
            "stale_after": stale_after, "summary": summary,
        },
        "capabilities": {"source": source, "observed_at": capability_observed_at, "entries": capabilities},
        "constraints": {
            "rollout_mode": settings.rollout_mode, "controller_owns_state": True,
            "model_self_approval_forbidden": True, "remote_actions_forbidden": True,
            "maximum_plan_nodes": 32, "policy_version": policy.version,
            "retry_policy_version": retry.version,
        },
        "unresolved_questions": list(brief.open_questions),
        "plan_spec_contract": {
            "schema_version": "1.0", "schema_path": "schemas/plan-spec.schema.json",
            "schema_sha256": _sha256(plan_schema),
            "required_validations": [
                "brief_digest_and_repository_match", "acyclic_dependencies",
                "unique_node_and_artifact_ids", "write_scopes_within_brief",
                "parallel_write_scopes_do_not_overlap", "artifact_inputs_have_ancestor_producers",
                "one_to_32_nodes",
            ],
        },
        "bounds": {
            "maximum_bundle_bytes": MAX_BUNDLE_BYTES, "maximum_brief_bytes": MAX_BRIEF_BYTES,
            "tracked_file_preview": 200, "maximum_capabilities": MAX_CAPABILITIES,
        },
        "warnings": [],
    }
    return _assert_bundle_bound(project_root, "planning-bundle.schema.json", value)


def _parallel_groups(nodes: tuple[PlanNodeSpec, ...]) -> list[list[str]]:
    remaining = {node.node_id: set(node.dependencies) for node in nodes}
    result: list[list[str]] = []
    while remaining:
        ready = sorted(node_id for node_id, dependencies in remaining.items() if not dependencies)
        if not ready:
            raise ConfigurationError("PlanSpec dependency graph contains a cycle")
        result.append(ready)
        for node_id in ready:
            del remaining[node_id]
        for dependencies in remaining.values():
            dependencies.difference_update(ready)
    return result


def plan_validation(root: str | Path, brief_path: str | Path, plan_path: str | Path) -> dict[str, Any]:
    project_root = _root_path(root)
    try:
        brief = TaskBrief.from_path(brief_path)
    except ConfigurationError as exc:
        return _plan_validation_error(project_root, "BRIEF_INVALID", str(exc))
    try:
        spec = PlanSpec.from_path(plan_path)
    except ConfigurationError as exc:
        return _plan_validation_error(project_root, "PLAN_INVALID", str(exc))
    if spec.brief_digest != brief.digest:
        return _plan_validation_error(project_root, "DIGEST_MISMATCH", "PlanSpec does not match the immutable TaskBrief digest")
    if spec.repository_id != brief.repository_id:
        return _plan_validation_error(project_root, "REPOSITORY_MISMATCH", "PlanSpec repository does not match the TaskBrief")
    try:
        ordered = validate_plan_spec(spec, brief)
    except ConfigurationError as exc:
        return _plan_validation_error(project_root, "PLAN_INVALID", str(exc))
    value = {
        "schema_version": BRIDGE_SCHEMA_VERSION, "valid": True,
        "brief_id": brief.brief_id, "brief_digest": brief.digest,
        "repository_id": brief.repository_id, "planner_identity": spec.planner_identity,
        "plan_spec_digest": spec.digest, "node_count": len(spec.nodes),
        "topological_order": [node.node_id for node in ordered],
        "parallel_groups": _parallel_groups(spec.nodes),
        "required_model_roles": sorted({node.model_role for node in spec.nodes}),
        "required_tools": sorted({tool for node in spec.nodes for tool in node.required_tools}),
        "requested_write_scope": sorted(brief.requested_write_scope),
        "planned_write_scope": sorted({scope for node in spec.nodes for scope in node.write_scope}),
        "required_checks": sorted({check for node in spec.nodes for check in node.checks}),
    }
    _validate_schema(project_root, "plan-validation.schema.json", value)
    return value


def _plan_validation_error(root: Path, code: str, message: str) -> dict[str, Any]:
    value = {
        "schema_version": BRIDGE_SCHEMA_VERSION, "valid": False,
        "error": {"code": code, "message": message[:MAX_PREVIEW_CHARACTERS]},
    }
    _validate_schema(root, "plan-validation.schema.json", value)
    return value


def _bounded_list(value: Any, maximum: int) -> list[Any] | None:
    if not isinstance(value, list):
        return None
    return [bounded_redacted(item, maximum_items=MAX_LIST_ITEMS, maximum_string=MAX_PREVIEW_CHARACTERS) for item in value[:maximum]]


def _result_claim(raw: str | None, attempt_id: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    parsed = json_or_none(raw)
    if not isinstance(parsed, dict):
        return {
            "status": None, "summary_preview": None, "diffstat": None,
            "changed_files": None, "assumptions": None, "warnings": None,
            "blockers": None, "resource_usage": None, "trust": "runtime_claim",
        }, immutable_artifact_reference(raw, storage="controller_sqlite", record_type="attempt_result", record_id=attempt_id)
    return {
        "status": parsed.get("status") if isinstance(parsed.get("status"), str) else None,
        "summary_preview": bounded_redacted(parsed.get("summary"), maximum_string=MAX_PREVIEW_CHARACTERS),
        "diffstat": bounded_redacted(parsed.get("diffstat"), maximum_string=MAX_PREVIEW_CHARACTERS),
        "changed_files": _bounded_list(parsed.get("changed_files"), MAX_CHANGED_FILES),
        "assumptions": _bounded_list(parsed.get("assumptions"), MAX_LIST_ITEMS),
        "warnings": _bounded_list(parsed.get("warnings"), MAX_LIST_ITEMS),
        "blockers": _bounded_list(parsed.get("blockers"), MAX_LIST_ITEMS),
        "resource_usage": bounded_redacted(parsed.get("resource_usage"), maximum_string=MAX_PREVIEW_CHARACTERS),
        "trust": "runtime_claim",
    }, immutable_artifact_reference(raw, storage="controller_sqlite", record_type="attempt_result", record_id=attempt_id)


def _controller_evidence(connection: Any, task_state: str, attempt: Any) -> dict[str, Any]:
    event = connection.execute(
        """SELECT 1 FROM audit_events WHERE attempt_id=?
           AND event_type IN ('RESULT_INGESTED','LATE_RESULT_RECOVERED') LIMIT 1""",
        (attempt["attempt_id"],),
    ).fetchone()
    branch = connection.execute(
        """SELECT b.base_sha,b.head_sha,b.state,w.worktree_path,t.required_checks_json
           FROM branches b
           JOIN worktrees w ON w.attempt_id=b.attempt_id
           JOIN tasks t ON t.task_id=w.task_id
           WHERE b.attempt_id=?""",
        (attempt["attempt_id"],),
    ).fetchone()
    verified = bool(branch and branch["state"] == "VERIFIED")
    verification = json_or_none(attempt["verification_json"])
    verification = verification if isinstance(verification, dict) else {}
    changed_files = _bounded_list(verification.get("changed_files"), MAX_CHANGED_FILES)
    checks = _bounded_list(verification.get("checks"), MAX_CHECKS)
    if verified and branch is not None:
        if changed_files is None:
            try:
                changed_files = list(GitCoordinator().changed_files(
                    Path(branch["worktree_path"]), branch["base_sha"], branch["head_sha"],
                ))[:MAX_CHANGED_FILES]
            except Exception:
                changed_files = None
        if checks is None:
            try:
                required_checks = json.loads(branch["required_checks_json"])
                if isinstance(required_checks, list) and not required_checks:
                    checks = []
            except (TypeError, json.JSONDecodeError):
                checks = None
    return {
        "identity_bound": True if event else None,
        "lineage_verified": True if verified else None,
        "write_scope_verified": True if verified else None,
        "changed_files": changed_files,
        "checks": checks,
        "trust": "acceptance_evidence",
    }


def _integration_view(row: Any) -> dict[str, Any]:
    if row is None:
        return {
            "integration_job_id": None, "status": None, "expected_head_sha": None,
            "candidate_sha": None, "integration_sha": None, "changed_files": None,
            "diffstat": None, "stale_base": None, "real_branch_mutated": None,
            "remote_mutated": None, "checks": None, "evidence_artifact": None,
        }
    evidence = json_or_none(row["verification_json"])
    evidence = evidence if isinstance(evidence, dict) else {}
    return {
        "integration_job_id": row["integration_job_id"], "status": row["status"],
        "expected_head_sha": row["expected_head_sha"], "candidate_sha": row["candidate_sha"],
        "integration_sha": row["integration_sha"],
        "changed_files": _bounded_list(evidence.get("changed_files"), MAX_CHANGED_FILES),
        "diffstat": bounded_redacted(evidence.get("diffstat"), maximum_string=MAX_PREVIEW_CHARACTERS),
        "stale_base": evidence.get("stale_base") if isinstance(evidence.get("stale_base"), bool) else None,
        "real_branch_mutated": evidence.get("real_branch_mutated") if isinstance(evidence.get("real_branch_mutated"), bool) else None,
        "remote_mutated": evidence.get("remote_mutated") if isinstance(evidence.get("remote_mutated"), bool) else None,
        "checks": _bounded_list(evidence.get("checks"), MAX_CHECKS),
        "evidence_artifact": immutable_artifact_reference(
            row["verification_json"], storage="controller_sqlite", record_type="integration_verification",
            record_id=row["integration_job_id"],
        ),
    }


def _documentation_view(row: Any) -> dict[str, Any]:
    if row is None:
        return {"required": False, "impact": None, "status": None, "result_commit_sha": None, "evidence_artifact": None}
    return {
        "required": row["status"] != "SKIPPED", "impact": row["impact"], "status": row["status"],
        "result_commit_sha": row["result_commit_sha"],
        "evidence_artifact": immutable_artifact_reference(
            row["verification_json"], storage="controller_sqlite", record_type="documentation_verification",
            record_id=row["documentation_job_id"],
        ),
    }


def review_bundle(root: str | Path, plan_id: str) -> dict[str, Any]:
    project_root = _root_path(root)
    settings = Settings.from_root(project_root)
    profile, _ = load_deployment_profile(project_root, settings)
    policy = policy_engine(settings)
    retry = retry_policy(settings)
    try:
        connection_context = read_only_connection(
            settings.database, expected_schema_version=READ_ONLY_SCHEMA_VERSION,
        )
        connection = connection_context.__enter__()
    except ConfigurationError as exc:
        raise ReadOnlyBridgeError("DATABASE_UNAVAILABLE", str(exc)) from exc
    try:
        plan = connection.execute("SELECT * FROM objective_plans WHERE plan_id=?", (plan_id,)).fetchone()
        if plan is None:
            raise ReadOnlyBridgeError("PLAN_NOT_FOUND", "objective plan does not exist")
        switches = {
            row["key"]: row["value"] for row in connection.execute(
                "SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')"
            ).fetchall()
        }
        node_rows = connection.execute(
            """SELECT pn.node_id,pn.task_id,pn.task_type,pn.title,pn.dependencies_json,
                      pn.assigned_capability_id,pn.execution_profile_id,t.state,t.allowed_write_scope_json
               FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id
               WHERE pn.plan_id=? ORDER BY pn.position,pn.node_id LIMIT ?""",
            (plan_id, MAX_TASKS + 1),
        ).fetchall()
        if len(node_rows) > MAX_TASKS:
            raise ReadOnlyBridgeError("BUNDLE_BOUND_EXCEEDED", "objective has more than 32 task nodes")
        tasks: list[dict[str, Any]] = []
        for node in node_rows:
            dependency_rows = connection.execute(
                "SELECT depends_on_task_id,accepted_sha FROM dependencies WHERE task_id=? ORDER BY depends_on_task_id",
                (node["task_id"],),
            ).fetchall()
            attempt_rows = connection.execute(
                """SELECT attempt_id,attempt_number,dispatch_id,status,base_sha,result_commit_sha,
                          started_at,completed_at,result_packet_json,verification_json FROM attempts WHERE task_id=?
                   ORDER BY attempt_number DESC LIMIT ?""",
                (node["task_id"], MAX_ATTEMPTS + 1),
            ).fetchall()
            omissions: list[dict[str, Any]] = []
            if len(attempt_rows) > MAX_ATTEMPTS:
                omissions.append({
                    "field": "attempts", "omitted_count": len(attempt_rows) - MAX_ATTEMPTS,
                    "artifact": {"storage": "controller_sqlite", "record_type": "attempt_history", "record_id": node["task_id"]},
                })
                attempt_rows = attempt_rows[:MAX_ATTEMPTS]
            attempts: list[dict[str, Any]] = []
            for attempt in reversed(attempt_rows):
                claim, artifact = _result_claim(attempt["result_packet_json"], attempt["attempt_id"])
                attempts.append({
                    "attempt_id": attempt["attempt_id"], "attempt_number": attempt["attempt_number"],
                    "dispatch_id": attempt["dispatch_id"], "status": attempt["status"],
                    "base_sha": attempt["base_sha"], "candidate_sha": attempt["result_commit_sha"],
                    "started_at": attempt["started_at"], "completed_at": attempt["completed_at"],
                    "worker_claim": claim,
                    "controller_evidence": _controller_evidence(connection, node["state"], attempt),
                    "result_artifact": artifact,
                })
            integration = connection.execute(
                """SELECT * FROM integration_jobs WHERE task_id=? ORDER BY created_at DESC LIMIT 1""",
                (node["task_id"],),
            ).fetchone()
            documentation = connection.execute(
                """SELECT * FROM documentation_jobs WHERE task_id=? ORDER BY created_at DESC LIMIT 1""",
                (node["task_id"],),
            ).fetchone()
            retries = connection.execute(
                """SELECT decision_id,attempt_id,failure_class,action,reason,policy_version,
                          retry_count,deferred_until,approval_required,status,created_at
                   FROM retry_decisions WHERE task_id=?
                   ORDER BY created_at DESC,decision_id LIMIT ?""",
                (node["task_id"], MAX_LIST_ITEMS),
            ).fetchall()
            retry_views = [
                bounded_redacted({
                    "decision_id": item["decision_id"], "attempt_id": item["attempt_id"],
                    "failure_class": item["failure_class"], "action": item["action"],
                    "reason": item["reason"], "policy_version": item["policy_version"],
                    "retry_count": item["retry_count"], "deferred_until": item["deferred_until"],
                    "approval_required": bool(item["approval_required"]),
                    "status": item["status"], "created_at": item["created_at"],
                }, maximum_string=MAX_PREVIEW_CHARACTERS)
                for item in retries
            ]
            try:
                actions = legal_operator_actions(node["state"], settings.rollout_mode)
            except ValueError as exc:
                raise ReadOnlyBridgeError("UNKNOWN_STATE", "task state is not recognized") from exc
            tasks.append({
                "node_id": node["node_id"], "task_id": node["task_id"],
                "task_type": node["task_type"], "title": node["title"], "state": node["state"],
                "dependencies": [dict(item) for item in dependency_rows],
                "assigned_capability_id": node["assigned_capability_id"],
                "execution_profile_id": node["execution_profile_id"],
                "write_scope": json_or_none(node["allowed_write_scope_json"]),
                "attempts": attempts, "integration": _integration_view(integration),
                "documentation": _documentation_view(documentation),
                "failure_and_rework": {
                    "retry_decisions": retry_views,
                    "failure_classes": [item["failure_class"] for item in retries],
                    "rework_count": sum(1 for item in retries if item["failure_class"]),
                },
                "legal_next_actions": actions,
                "omissions": omissions,
            })
    finally:
        try:
            connection_context.__exit__(None, None, None)
        except ConfigurationError as exc:
            raise ReadOnlyBridgeError("DATABASE_UNAVAILABLE", str(exc)) from exc
    value = {
        "schema_version": BRIDGE_SCHEMA_VERSION, "bundle_kind": "objective_review",
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "plan": {
            "plan_id": plan["plan_id"], "status": plan["status"],
            "repository_id": plan["repository_id"], "brief_id": plan["brief_id"],
            "brief_digest": plan["brief_digest"], "plan_spec_digest": plan["plan_spec_digest"],
            "planner_identity": plan["planner_identity"], "context_id": plan["context_id"],
            "context_digest": plan["context_digest"],
        },
        "controller": {
            "rollout_mode": settings.rollout_mode, "paused": switches.get("paused") == "true",
            "workers_drain": switches.get("workers_drain") == "true",
            "policy_version": policy.version, "retry_policy_version": retry.version,
        },
        "tasks": tasks,
        "objective_legal_next_actions": [
            {"action": "wait", "command": None, "effect": "review evidence before changing controller state", "requires_human": True}
        ],
        "review_instructions": {
            "reviewer_model": profile.get("roles", {}).get("reviewer", {}).get("model"), "reviewer_may_approve": False,
            "required_output": ["recommendation", "release_blockers", "required_rework", "evidence_gaps", "human_decision_summary"],
        },
        "bounds": {
            "maximum_bundle_bytes": MAX_BUNDLE_BYTES, "maximum_tasks": MAX_TASKS,
            "maximum_attempts_per_task": MAX_ATTEMPTS, "maximum_changed_files": MAX_CHANGED_FILES,
            "maximum_checks": MAX_CHECKS, "maximum_list_items": MAX_LIST_ITEMS,
            "maximum_preview_characters": MAX_PREVIEW_CHARACTERS,
        },
        "warnings": [],
    }
    return _assert_bundle_bound(project_root, "review-bundle.schema.json", value)
