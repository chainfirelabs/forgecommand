from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .assessment_steps import AssessmentStep, steps_from
from .capabilities import CapabilityRequirement
from .contracts import TaskBrief
from .errors import ConfigurationError
from .repository_context import RepositoryContext
from .scheduler import conflict_score
from .scope import scope_within


PLAN_SCHEMA_VERSION = "1.0"
PLAN_SPEC_SCHEMA_VERSION = "1.0"
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_BUILTIN_ARTIFACTS = {"brief", "repository_context"}


def minimum_tier_for(task_type: str, model_role: str) -> str:
    """Controller-owned minimum model tier; planners cannot request a downgrade."""
    if task_type in {"bounded-repair", "repair", "complex-implementation"}:
        return "advanced"
    if task_type in {"analysis", "diagnostic", "investigation", "planning", "review"} or model_role in {
        "planning", "review", "advisor", "diagnostic",
    }:
        return "standard"
    return "basic"


def _strings(value: Any, field: str, *, required: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise ConfigurationError(f"{field} must be an array of non-empty strings")
    result = tuple(item.strip() for item in value)
    if required and not result:
        raise ConfigurationError(f"{field} must not be empty")
    if len(result) != len(set(result)):
        raise ConfigurationError(f"{field} contains duplicates")
    return result


@dataclass(frozen=True)
class ArtifactContract:
    artifact_id: str
    media_type: str
    description: str

    @classmethod
    def from_object(cls, value: Any, field: str) -> "ArtifactContract":
        if not isinstance(value, dict):
            raise ConfigurationError(f"{field} must be an object")
        required = {"artifact_id", "media_type", "description"}
        missing, extra = sorted(required - value.keys()), sorted(value.keys() - required)
        if missing or extra:
            raise ConfigurationError(f"{field} fields mismatch missing={missing} extra={extra}")
        for name in required:
            if not isinstance(value[name], str) or not value[name].strip():
                raise ConfigurationError(f"{field}.{name} must be a non-empty string")
        if not _ID_PATTERN.fullmatch(value["artifact_id"]):
            raise ConfigurationError(f"{field}.artifact_id has an invalid format")
        return cls(value["artifact_id"], value["media_type"].strip(), value["description"].strip())

    def to_object(self) -> dict[str, str]:
        return {
            "artifact_id": self.artifact_id,
            "media_type": self.media_type,
            "description": self.description,
        }


@dataclass(frozen=True)
class PlanNodeSpec:
    node_id: str
    task_type: str
    title: str
    objective: str
    dependencies: tuple[str, ...]
    read_scope: tuple[str, ...]
    write_scope: tuple[str, ...]
    required_tools: tuple[str, ...]
    model_role: str
    minimum_context: int
    slots: int
    checks: tuple[str, ...]
    required_inputs: tuple[str, ...]
    outputs: tuple[ArtifactContract, ...]
    assessments: tuple[AssessmentStep, ...] = ()      # FC-27.2 (D-077): optional; omitted from the canonical form when empty, so no existing plan's digest changes

    @classmethod
    def from_object(cls, value: Any, position: int) -> "PlanNodeSpec":
        field = f"PlanSpec.nodes[{position}]"
        if not isinstance(value, dict):
            raise ConfigurationError(f"{field} must be an object")
        required = {
            "node_id", "task_type", "title", "objective", "dependencies",
            "read_scope", "write_scope", "required_tools", "model_role",
            "minimum_context", "slots", "checks", "required_inputs", "outputs",
        }
        missing, extra = sorted(required - value.keys()), sorted(value.keys() - required - {"assessments"})
        if missing or extra:
            raise ConfigurationError(f"{field} fields mismatch missing={missing} extra={extra}")
        for name in ("node_id", "task_type", "title", "objective", "model_role"):
            if not isinstance(value[name], str) or not value[name].strip():
                raise ConfigurationError(f"{field}.{name} must be a non-empty string")
        if not _ID_PATTERN.fullmatch(value["node_id"]):
            raise ConfigurationError(f"{field}.node_id has an invalid format")
        if not _ID_PATTERN.fullmatch(value["task_type"]):
            raise ConfigurationError(f"{field}.task_type has an invalid format")
        try:
            minimum_context, slots = int(value["minimum_context"]), int(value["slots"])
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(f"{field} context and slots must be integers") from exc
        if minimum_context < 1 or slots < 1:
            raise ConfigurationError(f"{field} context and slots must be positive")
        outputs_value = value["outputs"]
        if not isinstance(outputs_value, list) or not outputs_value:
            raise ConfigurationError(f"{field}.outputs must be a non-empty array")
        return cls(
            node_id=value["node_id"], task_type=value["task_type"],
            title=value["title"].strip(), objective=value["objective"].strip(),
            dependencies=_strings(value["dependencies"], f"{field}.dependencies"),
            read_scope=_strings(value["read_scope"], f"{field}.read_scope"),
            write_scope=_strings(value["write_scope"], f"{field}.write_scope", required=True),
            required_tools=_strings(value["required_tools"], f"{field}.required_tools", required=True),
            model_role=value["model_role"].strip(), minimum_context=minimum_context,
            slots=slots, checks=_strings(value["checks"], f"{field}.checks"),
            required_inputs=_strings(value["required_inputs"], f"{field}.required_inputs", required=True),
            outputs=tuple(
                ArtifactContract.from_object(item, f"{field}.outputs[{index}]")
                for index, item in enumerate(outputs_value)
            ),
            assessments=steps_from(value["assessments"], f"{field}.assessments") if "assessments" in value else (),
        )

    def to_object(self) -> dict[str, Any]:
        body = {
            "node_id": self.node_id, "task_type": self.task_type,
            "title": self.title, "objective": self.objective,
            "dependencies": list(self.dependencies), "read_scope": list(self.read_scope),
            "write_scope": list(self.write_scope), "required_tools": list(self.required_tools),
            "model_role": self.model_role, "minimum_context": self.minimum_context,
            "slots": self.slots, "checks": list(self.checks),
            "required_inputs": list(self.required_inputs),
            "outputs": [item.to_object() for item in self.outputs],
        }
        if self.assessments:
            body["assessments"] = [item.to_object() for item in self.assessments]
        return body


@dataclass(frozen=True)
class PlanSpec:
    planner_identity: str
    brief_digest: str
    repository_id: str
    nodes: tuple[PlanNodeSpec, ...]
    schema_version: str = PLAN_SPEC_SCHEMA_VERSION

    @classmethod
    def from_object(cls, value: Any) -> "PlanSpec":
        if not isinstance(value, dict):
            raise ConfigurationError("PlanSpec must be a JSON object")
        required = {"schema_version", "planner_identity", "brief_digest", "repository_id", "nodes"}
        missing, extra = sorted(required - value.keys()), sorted(value.keys() - required)
        if missing or extra:
            raise ConfigurationError(f"PlanSpec fields mismatch missing={missing} extra={extra}")
        if value["schema_version"] != PLAN_SPEC_SCHEMA_VERSION:
            raise ConfigurationError("unsupported PlanSpec schema_version")
        for name in ("planner_identity", "repository_id"):
            if not isinstance(value[name], str) or not value[name].strip():
                raise ConfigurationError(f"PlanSpec.{name} must be a non-empty string")
        digest = value["brief_digest"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ConfigurationError("PlanSpec.brief_digest must be a lowercase SHA-256 digest")
        raw_nodes = value["nodes"]
        if not isinstance(raw_nodes, list) or not raw_nodes or len(raw_nodes) > 32:
            raise ConfigurationError("PlanSpec.nodes must contain 1..32 nodes")
        spec = cls(
            planner_identity=value["planner_identity"].strip(), brief_digest=digest,
            repository_id=value["repository_id"].strip(),
            nodes=tuple(PlanNodeSpec.from_object(item, index) for index, item in enumerate(raw_nodes)),
        )
        validate_plan_spec(spec)
        return spec

    @classmethod
    def from_path(cls, path: str | Path) -> "PlanSpec":
        source = Path(path).expanduser().resolve()
        try:
            value = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigurationError(f"cannot load PlanSpec {source}: {exc}") from exc
        return cls.from_object(value)

    def to_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version, "planner_identity": self.planner_identity,
            "brief_digest": self.brief_digest, "repository_id": self.repository_id,
            "nodes": [item.to_object() for item in self.nodes],
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.to_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


def _scope_within(candidate: str, allowed: str) -> bool:
    # P6-04: containment is decided segment by segment (scope.scope_within), never by string prefix.  An identical
    # pattern widens nothing; an unsafe shape (absolute, '..') is refused by the execution-profile check, which
    # sends it back to the planner with feedback instead of failing the plan as malformed here.
    return candidate == allowed or scope_within(candidate, allowed)


def _topological_nodes(spec: PlanSpec) -> tuple[PlanNodeSpec, ...]:
    positions = {node.node_id: index for index, node in enumerate(spec.nodes)}
    remaining = {node.node_id: set(node.dependencies) for node in spec.nodes}
    ordered: list[PlanNodeSpec] = []
    by_id = {node.node_id: node for node in spec.nodes}
    while remaining:
        ready = sorted(
            (node_id for node_id, dependencies in remaining.items() if not dependencies),
            key=positions.__getitem__,
        )
        if not ready:
            raise ConfigurationError("PlanSpec dependency graph contains a cycle")
        for node_id in ready:
            ordered.append(by_id[node_id])
            del remaining[node_id]
        for dependencies in remaining.values():
            dependencies.difference_update(ready)
    return tuple(ordered)


def validate_plan_spec(spec: PlanSpec, brief: TaskBrief | None = None) -> tuple[PlanNodeSpec, ...]:
    node_ids = [node.node_id for node in spec.nodes]
    if len(node_ids) != len(set(node_ids)):
        raise ConfigurationError("PlanSpec node IDs must be unique")
    known = set(node_ids)
    for node in spec.nodes:
        unknown = sorted(set(node.dependencies) - known)
        if unknown:
            raise ConfigurationError(f"PlanSpec node {node.node_id} has unknown dependencies: {unknown}")
        if node.node_id in node.dependencies:
            raise ConfigurationError(f"PlanSpec node {node.node_id} cannot depend on itself")
    ordered = _topological_nodes(spec)
    if brief is not None:
        if spec.brief_digest != brief.digest or spec.repository_id != brief.repository_id:
            raise ConfigurationError("PlanSpec does not match the immutable TaskBrief")
        for node in spec.nodes:
            violations = [
                scope for scope in node.write_scope
                if not any(_scope_within(scope, allowed) for allowed in brief.requested_write_scope)
            ]
            if violations:
                raise ConfigurationError(
                    f"PlanSpec node {node.node_id} exceeds requested write scope: {violations}"
                )

    output_owner: dict[str, str] = {}
    for node in spec.nodes:
        for output in node.outputs:
            if output.artifact_id in _BUILTIN_ARTIFACTS or output.artifact_id in output_owner:
                raise ConfigurationError(f"PlanSpec artifact ID is duplicated: {output.artifact_id}")
            output_owner[output.artifact_id] = node.node_id
    ancestors: dict[str, set[str]] = {}
    by_id = {node.node_id: node for node in ordered}
    for node in ordered:
        inherited: set[str] = set(node.dependencies)
        for dependency in node.dependencies:
            inherited.update(ancestors[dependency])
        ancestors[node.node_id] = inherited
        for artifact_id in node.required_inputs:
            if artifact_id in _BUILTIN_ARTIFACTS:
                continue
            owner = output_owner.get(artifact_id)
            if owner is None:
                raise ConfigurationError(
                    f"PlanSpec node {node.node_id} requires unknown artifact: {artifact_id}"
                )
            if owner not in ancestors[node.node_id]:
                raise ConfigurationError(
                    f"PlanSpec node {node.node_id} requires artifact {artifact_id} without depending on producer {owner}"
                )
    for index, left in enumerate(spec.nodes):
        for right in spec.nodes[index + 1:]:
            serialized = left.node_id in ancestors[right.node_id] or right.node_id in ancestors[left.node_id]
            if not serialized and conflict_score(left.write_scope, right.write_scope) >= 2:
                raise ConfigurationError(
                    f"parallel PlanSpec nodes have overlapping write scopes: {left.node_id}, {right.node_id}"
                )
    return ordered


@dataclass(frozen=True)
class PlannedTask:
    node_id: str
    task_id: str
    task_type: str
    title: str
    objective: str
    dependencies: tuple[str, ...]
    requirement: CapabilityRequirement
    read_scope: tuple[str, ...]
    write_scope: tuple[str, ...]
    checks: tuple[str, ...]
    required_inputs: tuple[str, ...]
    outputs: tuple[ArtifactContract, ...]
    assessments: tuple[AssessmentStep, ...] = ()

    def to_object(self) -> dict[str, Any]:
        body = {
            "node_id": self.node_id,
            "task_id": self.task_id,
            "task_type": self.task_type,
            "title": self.title,
            "objective": self.objective,
            "dependencies": list(self.dependencies),
            "capability_requirement": self.requirement.to_object(),
            "read_scope": list(self.read_scope),
            "write_scope": list(self.write_scope),
            "checks": list(self.checks),
            "required_inputs": list(self.required_inputs),
            "outputs": [item.to_object() for item in self.outputs],
        }
        if self.assessments:
            body["assessments"] = [item.to_object() for item in self.assessments]
        return body


@dataclass(frozen=True)
class ObjectivePlan:
    plan_id: str
    brief_id: str
    brief_digest: str
    repository_id: str
    context_id: str
    context_digest: str
    tasks: tuple[PlannedTask, ...]
    planner_identity: str
    plan_spec_digest: str | None
    schema_version: str = PLAN_SCHEMA_VERSION


def create_minimal_plan(
    brief: TaskBrief,
    context: RepositoryContext,
    *,
    risk_class: str,
    run_intent_key: str | None = None,
) -> ObjectivePlan:
    """Create the smallest honest DAG: one bounded implementation node.

    This deliberately avoids speculative decomposition. Additional independent nodes
    can be added once their output contracts and non-overlapping scopes are explicit.
    """
    seed_body = {"brief": brief.digest, "context": context.digest, "version": PLAN_SCHEMA_VERSION}
    if run_intent_key is not None:
        seed_body["run_intent"] = run_intent_key   # FC-21.5 (D-066): a submission is its own work
    seed = json.dumps(seed_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    identity = hashlib.sha256(seed).hexdigest()[:20]
    plan_id = f"plan-{identity}"
    task_id = f"task-{identity}-implementation"
    node = PlannedTask(
        node_id="implementation",
        task_id=task_id,
        task_type="implementation",
        title=brief.title,
        objective=brief.goal,
        dependencies=(),
        requirement=CapabilityRequirement(
            repository_id=brief.repository_id,
            model_role="implementation",
            required_tools=("read", "edit", "write", "bash"),
            minimum_context=32768,
            risk_class=risk_class,
            minimum_tier=minimum_tier_for("implementation", "implementation"),
        ),
        read_scope=("**",),
        write_scope=brief.requested_write_scope,
        checks=brief.requested_checks,
        required_inputs=("brief", "repository_context"),
        outputs=(ArtifactContract("candidate", "application/vnd.git.commit", "candidate commit"),),
    )
    return ObjectivePlan(
        plan_id=plan_id, brief_id=brief.brief_id, brief_digest=brief.digest,
        repository_id=brief.repository_id, context_id=context.context_id,
        context_digest=context.digest, tasks=(node,),
        planner_identity="deterministic-minimal-planner", plan_spec_digest=None,
    )


def create_plan_from_spec(
    brief: TaskBrief,
    context: RepositoryContext,
    spec: PlanSpec,
    *,
    risk_class: str,
    run_intent_key: str | None = None,
) -> ObjectivePlan:
    ordered = validate_plan_spec(spec, brief)
    seed_body = {
        "brief": brief.digest, "context": context.digest,
        "plan_spec": spec.digest, "version": PLAN_SCHEMA_VERSION,
    }
    if run_intent_key is not None:
        seed_body["run_intent"] = run_intent_key   # FC-21.5 (D-066): a submission is its own work
    seed = json.dumps(seed_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    identity = hashlib.sha256(seed).hexdigest()[:20]
    tasks = tuple(
        PlannedTask(
            node_id=node.node_id,
            task_id=f"task-{identity}-{node.node_id}",
            task_type=node.task_type,
            title=node.title,
            objective=node.objective,
            dependencies=node.dependencies,
            requirement=CapabilityRequirement(
                repository_id=brief.repository_id, model_role=node.model_role,
                required_tools=node.required_tools, minimum_context=node.minimum_context,
                risk_class=risk_class, slots=node.slots,
                minimum_tier=minimum_tier_for(node.task_type, node.model_role),
            ),
            read_scope=node.read_scope,
            write_scope=node.write_scope, checks=node.checks,
            required_inputs=node.required_inputs, outputs=node.outputs, assessments=node.assessments,
        )
        for node in ordered
    )
    return ObjectivePlan(
        plan_id=f"plan-{identity}", brief_id=brief.brief_id,
        brief_digest=brief.digest, repository_id=brief.repository_id,
        context_id=context.context_id, context_digest=context.digest,
        tasks=tasks, planner_identity=spec.planner_identity,
        plan_spec_digest=spec.digest,
    )
