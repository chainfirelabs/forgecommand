"""RC-P1: the packet a worker on another machine is given, built from fixed tables.

Every key of the packet is in exactly one table.  ``SEND`` keys go as they are, ``MANAGED_ONLY`` keys go only to a machine an administrator marked managed,
``REWRITE`` keys go with a fixed value in place of the controller's, and ``DROP`` keys stay on the controller.  A key in none of the four tables stops the
dispatch with ``ConductorError`` before anything is stored or staged, so a new packet field reaches another machine only after someone has put it in a table.

The tables are opened at four levels: the packet itself, its ``request_context``, its ``result_template`` and the template's ``worker_configuration``.
RC-S1 opens ``capabilities`` too, with each listed skill, its ``adapter`` record and each entry of its ``files``: only the skill fields a worker needs go, and tool
connections, their contexts, approved scripts and anything else stay on the controller.  Any other value is sent whole when its key is in ``SEND``.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .errors import ConductorError

# The result path a worker on another machine is told to use.  The worker writes its own path there, and the controller keeps its path in attempts.result_path.
REMOTE_RESULT_PATH = "result/result.json"

PACKET = "packet"
REQUEST_CONTEXT = "request_context"
RESULT_TEMPLATE = "result_template"
WORKER_CONFIGURATION = "worker_configuration"
CAPABILITIES = "capabilities"
SKILL = "skill"
SKILL_ADAPTER = "skill_adapter"
SKILL_FILE = "skill_file"
SNAPSHOT = "snapshot"

SEND: Mapping[str, frozenset[str]] = {
    PACKET: frozenset({
        "schema_version", "task_id", "attempt_id", "dispatch_id", "repository_id", "base_sha", "dependencies", "objective",
        "allowed_write_scope", "read_scope", "prohibited_actions", "acceptance_criteria", "required_checks", "risk_class",
        "documentation_policy", "documentation_scope", "runtime_limit", "attempt_limit", "turn_limit", "context_limit_or_equivalent",
        "result_agent_path", "controller_version", "policy_version", "task_template_version", "network_policy", "tool_policy",
        "brief_id", "brief_digest", "task_brief", "repository_context", "plan_context", "assigned_capability_id",
        "operator_directions", "request_context", "capabilities", "automated_rework_feedback",
        "agent_configuration", "started_at", "result_template",
    }),
    REQUEST_CONTEXT: frozenset({"request_id", "directions", "documents_note"}),
    RESULT_TEMPLATE: frozenset({
        "schema_version", "task_id", "attempt_id", "dispatch_id", "status", "summary", "base_sha", "result_commit_sha",
        "changed_files", "diffstat", "tests_run", "checks_run", "test_results", "check_results", "blockers", "assumptions",
        "warnings", "resource_usage", "worker_identity", "model_identity", "worker_configuration", "task_template_version",
        "controller_version", "policy_version", "started_at", "completed_at",
    }),
    WORKER_CONFIGURATION: frozenset({
        "runtime_kind", "runtime_adapter", "capability_id", "inference_endpoint_id", "inference_harness", "served_model_id",
        "tool_policy", "network_policy", "turn_limit", "runtime_limit",
    }),
    # RC-S1: what a worker reads to place and check the skill files (the frozen listing, as skill_loading._frozen_skills and _frozen_adapter read it), and the notice its prompt shows.
    CAPABILITIES: frozenset({"version", "skills", "skills_notice"}),
    SKILL: frozenset({"id", "name", "digest", "path", "adapter", "files"}),
    SKILL_ADAPTER: frozenset({"id", "version", "kind", "output_digest", "variant"}),
    SKILL_FILE: frozenset({"path", "digest", "size_bytes"}),
    # RC-F1: what a worker needs to place and check one folder snapshot (no path: the host path stays in directory_grants, which never goes).
    SNAPSHOT: frozenset({"grant_id", "name", "mount", "manifest_digest", "files", "bytes", "omitted", "partial_ok", "require_memory"}),
}

# D-044: the request's documents go only to a managed machine.  The dispatcher's document filter has already removed them for any other machine
# and left its note; this table keeps them out even if that filter is skipped.
MANAGED_ONLY: Mapping[str, frozenset[str]] = {
    PACKET: frozenset({"directory_snapshots"}),      # (RC-F1: folder snapshots go only to a managed machine; the dispatcher has already refused any other)
    REQUEST_CONTEXT: frozenset({"documents", "documents_notice"}),
    RESULT_TEMPLATE: frozenset(),
    WORKER_CONFIGURATION: frozenset(),
    CAPABILITIES: frozenset(),
    SKILL: frozenset(),
    SKILL_ADAPTER: frozenset(),
    SKILL_FILE: frozenset(),
    SNAPSHOT: frozenset(),
}

# R75: the controller's own result path becomes a fixed relative path.
REWRITE: Mapping[str, Mapping[str, Any]] = {
    PACKET: {"result_path": REMOTE_RESULT_PATH},
    REQUEST_CONTEXT: {},
    RESULT_TEMPLATE: {},
    WORKER_CONFIGURATION: {},
    CAPABILITIES: {},
    SKILL: {},
    SKILL_ADAPTER: {},
    SKILL_FILE: {},
    SNAPSHOT: {},
}

# R75: the schema path names the controller's install folder and only the local pane runtime reads it.  FC-27.2: the assessment summaries stay on the
# controller for every machine; the dispatcher's assessment filter has already removed them.  RC-S1: tool connections, the contexts their rules are asked with
# and the notes about them stay here (a callable connection already stops a remote step); so do approved scripts, which keep a skill on this machine, the
# reason a skill was given, and the tools and programs it declares (the controller's own check uses them).
DROP: Mapping[str, frozenset[str]] = {
    PACKET: frozenset({"result_schema_path", "assessments", "assessment_rework", "directory_grants"}),      # (RC-F1: the frozen grants hold host paths; a worker refuses the key)
    REQUEST_CONTEXT: frozenset(),
    RESULT_TEMPLATE: frozenset(),
    WORKER_CONFIGURATION: frozenset({"agent_tool"}),      # (a retried attempt's stored packet already carries the agent tool; remote dispatch adds the current one after the serializer)
    CAPABILITIES: frozenset({"context", "connections", "connections_note", "contexts", "account_unknown", "commands_notice"}),
    SKILL: frozenset({"reason", "declared_tools", "declared_executables", "commands"}),
    SKILL_ADAPTER: frozenset(),
    SKILL_FILE: frozenset(),
    SNAPSHOT: frozenset(),
}

# The levels opened below a level, by key.
_NESTED: Mapping[str, Mapping[str, str]] = {
    PACKET: {"request_context": REQUEST_CONTEXT, "result_template": RESULT_TEMPLATE, "capabilities": CAPABILITIES},
    RESULT_TEMPLATE: {"worker_configuration": WORKER_CONFIGURATION},
    SKILL: {"adapter": SKILL_ADAPTER},
}

# The levels opened for each entry of a list, by key: every entry must be a mapping.
_NESTED_LISTS: Mapping[str, Mapping[str, str]] = {
    PACKET: {"directory_snapshots": SNAPSHOT},
    CAPABILITIES: {"skills": SKILL},
    SKILL: {"files": SKILL_FILE},
}


def _unreadable(level: str, key: str) -> ConductorError:
    return ConductorError(f"The step packet {level} field {key} cannot be read, so the step was not sent.")


def _walk_value(level: str, key: str, value: Any, *, managed: bool) -> Any:
    inner = _NESTED.get(level, {}).get(key)
    if inner is not None:
        if isinstance(value, Mapping):
            return _walk(inner, value, managed=managed)
        if level != PACKET:      # (below the packet a nested record is always a mapping; the packet's own keys keep their old rule)
            raise _unreadable(level, key)
        return value
    entries = _NESTED_LISTS.get(level, {}).get(key)
    if entries is not None:
        if not isinstance(value, list) or not all(isinstance(item, Mapping) for item in value):
            raise _unreadable(level, key)
        return [_walk(entries, item, managed=managed) for item in value]
    return value


def _walk(level: str, body: Mapping[str, Any], *, managed: bool) -> dict[str, Any]:
    unknown = sorted(str(key) for key in body if not any(key in table[level] for table in (SEND, MANAGED_ONLY, REWRITE, DROP)))
    if unknown:
        where = "" if level == PACKET else f" {level}"
        raise ConductorError(f"The step packet{where} has fields that are not classified for another machine ({', '.join(unknown)}), "
                             "so the step was not sent. Add each field to a table in remote_packet.py first.")
    kept: dict[str, Any] = {}
    for key, value in body.items():
        if key in DROP[level] or (key in MANAGED_ONLY[level] and not managed):
            continue
        if key in REWRITE[level]:
            kept[key] = REWRITE[level][key]
            continue
        kept[key] = _walk_value(level, key, value, managed=managed)
    return kept


def remote_ordinary_packet(packet: Mapping[str, Any], *, managed: bool) -> dict[str, Any]:
    """The ordinary step packet for a worker on another machine, holding only the keys the tables allow.

    ``managed`` is whether an administrator marked the machine managed when approving it.  Raises ``ConductorError`` for a key in no table.
    """
    return _walk(PACKET, packet, managed=managed)


# RC-E1: an environment step packet (schema 1.1) has its own tables, one per level, from R73's classes: (a) SEND, (b) MANAGED_ONLY, (c) REWRITE, (d) DROP.
ENV_PACKET = "environment_packet"
ENV_CONTEXT = "environment_context"
ENV_REPAIR = "environment_repair_feedback"
ENV_RESULT_TEMPLATE = "environment_result_template"
ENV_WORKER_CONFIGURATION = "environment_worker_configuration"

# The note a machine that is not managed gets in place of the plan's description.
ENVIRONMENT_DESCRIPTION_NOTE = ("The plan has a description that stays on the controller, because this machine is not marked managed. "
                                "Work from the objective and the acceptance criteria.")

# The ordinary step's list (dispatch.py builds the same seven).  The environment list leaves out two of them, so a worker on another machine gets this one.
ORDINARY_PROHIBITED_ACTIONS = (
    "git push", "git pull", "git fetch --all", "git force-push", "merge unrelated branches", "access controller credentials", "modify controller state",
)

# The capability fields a class (c) key is rewritten from: the remote capability's model and the endpoint the machine reported serving.
_CAPABILITY_SOURCES: Mapping[str, Mapping[str, str]] = {
    ENV_RESULT_TEMPLATE: {"model_identity": "model_identity"},
    ENV_WORKER_CONFIGURATION: {"inference_endpoint_id": "inference_endpoint_id", "inference_harness": "inference_harness", "served_model_id": "served_model_id"},
}

ENVIRONMENT_SEND: Mapping[str, frozenset[str]] = {
    ENV_PACKET: frozenset({
        "schema_version", "task_id", "attempt_id", "dispatch_id", "repository_id", "base_sha", "dependencies", "objective",
        "allowed_write_scope", "read_scope", "prohibited_actions", "acceptance_criteria", "required_checks", "risk_class",
        "documentation_policy", "documentation_scope", "runtime_limit", "attempt_limit", "turn_limit", "context_limit_or_equivalent",
        "result_agent_path", "controller_version", "policy_version", "task_template_version", "assigned_capability_id", "started_at",
        "environment_context", "environment_repair_feedback", "result_template",
    }),
    ENV_CONTEXT: frozenset({
        "execution_id", "saga_id", "environment_id", "spec_digest", "preview_id", "preview_digest", "confirmation_digest", "node_id",
        "node_digest", "member_id", "repository_id", "ref", "base_sha", "dependency_evidence", "declared_inputs", "declared_outputs",
        "qualification_requirement_digest", "event_head",
    }),
    ENV_REPAIR: frozenset({"prior_attempt_id", "evidence_digest"}),
    ENV_RESULT_TEMPLATE: frozenset({
        "schema_version", "task_id", "attempt_id", "dispatch_id", "status", "summary", "base_sha", "result_commit_sha",
        "changed_files", "diffstat", "tests_run", "checks_run", "test_results", "check_results", "blockers", "assumptions",
        "warnings", "resource_usage", "worker_identity", "worker_configuration", "task_template_version",
        "controller_version", "policy_version", "started_at", "completed_at",
    }),
    ENV_WORKER_CONFIGURATION: frozenset({
        "runtime_kind", "runtime_adapter", "capability_id", "tool_policy", "network_policy", "turn_limit", "runtime_limit", "agent_tool",
    }),
}

# R73 class (b): the description is written about the whole plan and can describe sibling members.
ENVIRONMENT_MANAGED_ONLY: Mapping[str, frozenset[str]] = {
    ENV_PACKET: frozenset({"environment_description"}),
    ENV_CONTEXT: frozenset(), ENV_REPAIR: frozenset(), ENV_RESULT_TEMPLATE: frozenset(), ENV_WORKER_CONFIGURATION: frozenset(),
}

# R73 class (c): the controller's result path, and the model and endpoint that describe the controller's own endpoint.  The capability values are filled in per call.
ENVIRONMENT_REWRITE: Mapping[str, Mapping[str, Any]] = {
    ENV_PACKET: {"result_path": REMOTE_RESULT_PATH},
    ENV_CONTEXT: {}, ENV_REPAIR: {},
    ENV_RESULT_TEMPLATE: {"model_identity": None},
    ENV_WORKER_CONFIGURATION: {"inference_endpoint_id": None, "inference_harness": None, "served_model_id": None},
}

# R73 class (d): the controller's install path, which the worker never reads.
ENVIRONMENT_DROP: Mapping[str, frozenset[str]] = {
    ENV_PACKET: frozenset({"result_schema_path"}),
    ENV_CONTEXT: frozenset(), ENV_REPAIR: frozenset(), ENV_RESULT_TEMPLATE: frozenset(), ENV_WORKER_CONFIGURATION: frozenset(),
}

_ENV_NESTED: Mapping[str, Mapping[str, str]] = {
    ENV_PACKET: {"environment_context": ENV_CONTEXT, "environment_repair_feedback": ENV_REPAIR, "result_template": ENV_RESULT_TEMPLATE},
    ENV_RESULT_TEMPLATE: {"worker_configuration": ENV_WORKER_CONFIGURATION},
}


def _environment_walk(level: str, body: Any, *, managed: bool, capability: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(body, Mapping):
        raise _unreadable(level, "")
    tables = (ENVIRONMENT_SEND, ENVIRONMENT_MANAGED_ONLY, ENVIRONMENT_REWRITE, ENVIRONMENT_DROP)
    unknown = sorted(str(key) for key in body if not any(key in table[level] for table in tables))
    if unknown:
        raise ConductorError(f"The environment step packet {level} has fields that are not classified for another machine ({', '.join(unknown)}), "
                             "so the step was not sent. Add each field to a table in remote_packet.py first.")
    kept: dict[str, Any] = {}
    for key, value in body.items():
        if key in ENVIRONMENT_DROP[level] or (key in ENVIRONMENT_MANAGED_ONLY[level] and not managed):
            continue
        if key in ENVIRONMENT_REWRITE[level]:
            source = _CAPABILITY_SOURCES.get(level, {}).get(key)
            if source is None:
                kept[key] = ENVIRONMENT_REWRITE[level][key]
                continue
            if not capability.get(source):
                raise ConductorError(f"The remote capability does not say its {source}, so the environment step was not sent.")
            kept[key] = str(capability[source])
            continue
        inner = _ENV_NESTED.get(level, {}).get(key)
        kept[key] = _environment_walk(inner, value, managed=managed, capability=capability) if inner is not None else value
    return kept


def remote_environment_packet(packet: Mapping[str, Any], *, managed: bool, capability: Mapping[str, Any]) -> dict[str, Any]:
    """The environment step packet for a worker on another machine, holding only the keys the environment tables allow.

    ``managed`` is whether an administrator marked the machine managed.  ``capability`` gives the remote capability's ``model_identity`` and the endpoint the
    machine reported serving (``inference_endpoint_id``, ``inference_harness``, ``served_model_id``).  Raises ``ConductorError`` for a key in no table, before
    the caller stages or owns anything.
    """
    sent = _environment_walk(ENV_PACKET, packet, managed=managed, capability=capability)
    if "prohibited_actions" in sent:
        sent["prohibited_actions"] = list(ORDINARY_PROHIBITED_ACTIONS)
    if not managed and packet.get("environment_description"):
        sent["environment_description_note"] = ENVIRONMENT_DESCRIPTION_NOTE
    return sent
