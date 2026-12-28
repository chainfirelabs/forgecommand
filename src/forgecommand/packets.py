from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Mapping

from .errors import PacketValidationError


TASK_PACKET_VERSION = "1.1"
TASK_PACKET_LEGACY_VERSION = "1.0"
RESULT_PACKET_VERSION = "1.0"

TASK_REQUIRED = {
    "schema_version", "task_id", "attempt_id", "dispatch_id", "repository_id",
    "base_sha", "dependencies", "objective", "allowed_write_scope",
    "prohibited_actions", "acceptance_criteria", "required_checks", "risk_class",
    "documentation_policy", "documentation_scope", "runtime_limit", "attempt_limit",
    "turn_limit", "context_limit_or_equivalent", "result_path", "controller_version",
    "policy_version", "task_template_version",
}

# Version 1.1 is deliberately an exact extension for EnvironmentSpec work.
# The context has no checkout/worktree/result path because packets may cross a
# runtime boundary; those facts remain controller evidence.
TASK_11_ENVIRONMENT_CONTEXT = {
    "execution_id", "saga_id", "environment_id", "spec_digest", "preview_id",
    "preview_digest", "confirmation_digest", "node_id", "node_digest", "member_id",
    "repository_id", "ref", "base_sha", "dependency_evidence", "declared_inputs",
    "declared_outputs", "qualification_requirement_digest", "event_head",
}

# Descriptive ResultPacket fields the controller owns.  A worker copying them
# wrongly (or omitting them) is a harmless slip: ingestion replaces them with
# the immutable template values and audits the replacement.  Identity fields
# (task, attempt, dispatch, base SHA, worker, model, schema) stay strict.
RESULT_CONTROLLER_FILLED = (
    "started_at", "controller_version", "policy_version",
    "task_template_version", "worker_configuration",
)
# FC-48d1b: the free-form result-packet field in which a remote worker service reports the agent tool ({adapter_id, version, sha256}) it launched.  It is untrusted evidence the
# controller compares with the tool it named; it is not controller-filled and grants nothing.
REPORTED_AGENT_TOOL_FIELD = "agent_tool_reported"
RESULT_STRICT_BINDING = (
    "schema_version", "task_id", "attempt_id", "dispatch_id", "base_sha",
    "worker_identity", "model_identity",
)

RESULT_REQUIRED = {
    "schema_version", "task_id", "attempt_id", "dispatch_id", "status", "summary",
    "base_sha", "result_commit_sha", "changed_files", "diffstat", "tests_run",
    "checks_run", "test_results", "check_results", "blockers", "assumptions",
    "warnings", "resource_usage", "worker_identity", "model_identity",
    "worker_configuration", "task_template_version", "controller_version",
    "policy_version", "started_at", "completed_at",
}


def _validate(packet: Mapping[str, Any], required: set[str], version: str, kind: str) -> None:
    missing = sorted(required - packet.keys())
    if missing:
        raise PacketValidationError(f"{kind} missing required fields: {', '.join(missing)}")
    if packet.get("schema_version") != version:
        raise PacketValidationError(
            f"unsupported {kind} schema_version {packet.get('schema_version')!r}; expected {version!r}"
        )
    for name in {"task_id", "attempt_id", "dispatch_id", "repository_id", "base_sha"} & required:
        if not isinstance(packet.get(name), str) or not packet[name].strip():
            raise PacketValidationError(f"{kind}.{name} must be a non-empty string")
    if kind == "result" and packet.get("status") not in {"SUCCESS", "FAILED", "BLOCKED", "NO_CHANGE"}:
        raise PacketValidationError("result.status must be SUCCESS, FAILED, BLOCKED, or NO_CHANGE")


def validate_task_packet(packet: Mapping[str, Any]) -> None:
    version = packet.get("schema_version")
    if version == TASK_PACKET_LEGACY_VERSION:
        _validate(packet, TASK_REQUIRED, TASK_PACKET_LEGACY_VERSION, "task")
    elif version == TASK_PACKET_VERSION:
        _validate(packet, TASK_REQUIRED | {"environment_context"}, TASK_PACKET_VERSION, "task")
        context = packet.get("environment_context")
        if not isinstance(context, Mapping) or set(context) != TASK_11_ENVIRONMENT_CONTEXT:
            raise PacketValidationError("task.environment_context must have the exact 1.1 shape")
        if any(name in context for name in ("path", "host_path", "worktree_path", "checkout_path")):
            raise PacketValidationError("task.environment_context must not contain host paths")
        for name in TASK_11_ENVIRONMENT_CONTEXT - {"dependency_evidence", "declared_inputs", "declared_outputs", "event_head"}:
            if not isinstance(context[name], str) or not context[name]:
                raise PacketValidationError(f"task.environment_context.{name} must be a non-empty string")
        for name in ("spec_digest", "preview_digest", "confirmation_digest", "node_digest", "qualification_requirement_digest"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(context[name])):
                raise PacketValidationError(f"task.environment_context.{name} must be a SHA-256 digest")
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", str(context["base_sha"])):
            raise PacketValidationError("task.environment_context.base_sha must be an exact SHA")
        if (context["repository_id"] != packet["repository_id"] or context["base_sha"] != packet["base_sha"]):
            raise PacketValidationError("task.environment_context does not bind outer repository/base task facts")
        if (not isinstance(context["dependency_evidence"], list) or not isinstance(context["declared_inputs"], list) or not isinstance(context["declared_outputs"], list)
                or any(not isinstance(value, str) or not value for name in ("dependency_evidence", "declared_inputs", "declared_outputs") for value in context[name])):
            raise PacketValidationError("task.environment_context evidence and declarations must be lists")
        head = context["event_head"]
        if (not isinstance(head, Mapping) or set(head) != {"event_id", "payload_sha256"}
                or not isinstance(head.get("event_id"), str) or not head["event_id"]
                or not isinstance(head.get("payload_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", head["payload_sha256"])):
            raise PacketValidationError("task.environment_context.event_head is invalid")
    else:
        raise PacketValidationError("unsupported task schema_version")
    for name in ("dependencies", "allowed_write_scope", "prohibited_actions", "acceptance_criteria", "required_checks"):
        if not isinstance(packet[name], list):
            raise PacketValidationError(f"task.{name} must be a list")


def validate_result_packet(packet: Mapping[str, Any]) -> None:
    # Controller-filled descriptive fields may be absent from a worker packet; ingestion supplies them.
    _validate(packet, RESULT_REQUIRED - set(RESULT_CONTROLLER_FILLED), RESULT_PACKET_VERSION, "result")
    for name in ("changed_files", "tests_run", "checks_run", "blockers", "assumptions", "warnings"):
        if not isinstance(packet[name], list):
            raise PacketValidationError(f"result.{name} must be a list")


def build_result_template(
    task_packet: Mapping[str, Any],
    *,
    started_at: str,
    worker_identity: str,
    model_identity: str,
    worker_configuration: Mapping[str, Any],
) -> dict[str, Any]:
    """Return a complete ResultPacket skeleton with controller-owned fields prefilled."""
    validate_task_packet(task_packet)
    return {
        "schema_version": RESULT_PACKET_VERSION,
        "task_id": task_packet["task_id"],
        "attempt_id": task_packet["attempt_id"],
        "dispatch_id": task_packet["dispatch_id"],
        "status": "",
        "summary": "",
        "base_sha": task_packet["base_sha"],
        "result_commit_sha": "",
        "changed_files": [],
        "diffstat": "",
        "tests_run": [],
        "checks_run": [],
        "test_results": {},
        "check_results": {},
        "blockers": [],
        "assumptions": [],
        "warnings": [],
        "resource_usage": {},
        "worker_identity": worker_identity,
        "model_identity": model_identity,
        "worker_configuration": dict(worker_configuration),
        "task_template_version": task_packet["task_template_version"],
        "controller_version": task_packet["controller_version"],
        "policy_version": task_packet["policy_version"],
        "started_at": started_at,
        "completed_at": "",
    }


def load_json(path: str | Path) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PacketValidationError(f"cannot load JSON packet {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise PacketValidationError(f"packet {path} must contain a JSON object")
    return value


def atomic_write_json(path: str | Path, value: Mapping[str, Any]) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
