"""Shipped built-in adapter implementations: descriptors and kind rules.

This is an adapter *implementation* module.  The Codex CLI implementation's
profile rules (its built-in compatibility profile IDs, the roles they may
serve, and which of them may carry the extended reviewer qualification
binding) live here instead of in the generic profile validation.  The other
shipped kinds use the generic rules unchanged.  Nothing here imports a
controller, performs I/O, or starts a process.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from .adapter_contracts import (
    ASSISTANT_PROTOCOL, RUNTIME_PROTOCOL, _RUNTIME_OPERATIONS, AdapterConformanceDescriptor, AssistantProfileRules,
    FakeAdapterObservation, ProfileRules, RuntimeProfileRules,
)
from .errors import ConfigurationError

CODEX_CLI_KIND = "codex-cli"
CLAUDE_CODE_CLI_KIND = "claude-code-cli"
GEMINI_CLI_KIND = "gemini-cli"
CODEX_PLANNER_PROFILE_ID = "codex-default-v1"
CODEX_REVIEW_PROFILE_IDS = frozenset({"codex-environment-review-v1", "codex-environment-review-v2"})
# Stage 17b.1 (D-027, D-038): a connection to an agent command-line tool gets its planner profile id from the exact configuration it runs (kind, model, effort, program and its
# build), because an adapter profile id may name one profile digest only.  The id never carries a model name.
TOOL_PLANNER_PROFILE_ID = re.compile(r"^tool-[0-9a-f]{20}-planner-v1$")


# The model name a tool is asked for.  It must start with a letter or a digit: a name that starts with "-" would be read by the tool as one of its own options.
TOOL_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")


@dataclass(frozen=True)
class ToolKind:
    """One kind of agent command-line tool a connection may use (the shipped kinds are the three below; the product assumes none of them)."""

    kind: str
    provider: str                 # the provider name an operating-profile allowlist matches
    program: str                  # the program name looked up on the controller's PATH when the connection sets no absolute path
    efforts: tuple[str, ...]      # the reasoning-effort levels the tool itself offers (empty: the tool has no such setting)
    version_arguments: tuple[str, ...] = ("--version",)
    isolated: bool = True         # False: the tool cannot be run without its own tools (shell, files, extensions), so the controller does not run it
    not_isolated_words: str = ""


TOOL_KINDS: Mapping[str, ToolKind] = {
    CODEX_CLI_KIND: ToolKind(CODEX_CLI_KIND, "openai", "codex", ("minimal", "low", "medium", "high", "xhigh")),
    CLAUDE_CODE_CLI_KIND: ToolKind(CLAUDE_CODE_CLI_KIND, "anthropic", "claude", ("low", "medium", "high", "xhigh", "max")),
    GEMINI_CLI_KIND: ToolKind(GEMINI_CLI_KIND, "google", "gemini", (), isolated=False,
                              not_isolated_words="This kind of tool offers no way to run it with its own tools, extensions and file access switched off, so the controller cannot make it a "
                                                 "read-only model call and does not use it. Use a kind that can be isolated, or a local model."),
}


@dataclass(frozen=True)
class HostedApi:
    """One wire format a hosted API connection may name (Stage 17b.2; the request and response mappings are in ``hosted_api``)."""

    api: str
    provider: str                      # the provider name an operating-profile allowlist matches
    words: str                         # how a person reads it
    efforts: tuple[str, ...]           # the reasoning-effort levels the API offers (empty: it has no such setting)
    structured: bool                   # the API can be asked for a JSON object; otherwise the instruction and the controller's own check do it
    official_hosts: tuple[str, ...] = ()   # the host names the API's own provider serves it from; any other host is a third party that merely speaks the same wire format
    default_base_url: str = ""             # the full base address a page may prefill: the host plus any path the wire format needs before the request paths hosted_api appends (empty: none offered)
    guided_label: str = ""                 # FC-ASSIST-KEY AK2b: how the guided "Connect an assistant" sheet names this API in its provider choice (empty: not offered there)
    guided_address_editable: bool = False  # the guided sheet lets a person change the prefilled address (a compatible server elsewhere); otherwise it shows the address read-only


OPENAI_CHAT_API = "openai-chat"
ANTHROPIC_MESSAGES_API = "anthropic-messages"
GOOGLE_GEMINI_API = "google-gemini"
HOSTED_APIS: Mapping[str, HostedApi] = {
    OPENAI_CHAT_API: HostedApi(OPENAI_CHAT_API, "openai", "a chat-completions API (OpenAI and any OpenAI-compatible hosted endpoint)", ("minimal", "low", "medium", "high"), True, ("api.openai.com",), "https://api.openai.com/v1", "OpenAI-compatible API", True),
    ANTHROPIC_MESSAGES_API: HostedApi(ANTHROPIC_MESSAGES_API, "anthropic", "a messages API", (), False, ("api.anthropic.com",), "https://api.anthropic.com", "Anthropic API", False),
    GOOGLE_GEMINI_API: HostedApi(GOOGLE_GEMINI_API, "google", "a generate-content API", (), True, ("generativelanguage.googleapis.com",)),
}
HOSTED_KIND = "hosted-api"


def codex_cli_rules() -> AssistantProfileRules:
    """Codex CLI rules: an executable, with two narrow, named exemptions.

    The built-in planner profile predates Fleet qualification bindings, so it
    alone may omit one (planner role only).  The two environment-review
    profiles alone may carry the ten-field binding (reviewer role only).
    """
    return AssistantProfileRules(
        executable="required", adapter_kind=CODEX_CLI_KIND,
        unbound_ids=frozenset({CODEX_PLANNER_PROFILE_ID}), unbound_roles=("planner",), unbound_id_pattern=TOOL_PLANNER_PROFILE_ID.pattern,
        extended_binding_ids=CODEX_REVIEW_PROFILE_IDS, extended_binding_roles=("reviewer",),
    )


def tool_cli_rules(kind: str) -> AssistantProfileRules:
    """Rules for the other agent command-line tool kinds: an executable, and a planner profile named for its exact configuration may omit the Fleet qualification binding
    (a connection is qualified for its job by the controller's own job qualification, which the routing checks before every call)."""
    return AssistantProfileRules(executable="required", adapter_kind=kind, unbound_roles=("planner",), unbound_id_pattern=TOOL_PLANNER_PROFILE_ID.pattern)


CODEX_CLI_V1 = AdapterConformanceDescriptor("codex-cli-v1", "assistant", "codex-cli", ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), False)
CLAUDE_CODE_CLI_V1 = AdapterConformanceDescriptor("claude-code-cli-v1", "assistant", CLAUDE_CODE_CLI_KIND, ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), False)
GEMINI_CLI_V1 = AdapterConformanceDescriptor("gemini-cli-v1", "assistant", GEMINI_CLI_KIND, ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), False)
OPENAI_COMPATIBLE_LOCAL_CATALOG_V1 = AdapterConformanceDescriptor("openai-compatible-local-v1", "assistant", "openai-compatible-local", ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), True)
OMP_ACP_V1 = AdapterConformanceDescriptor("omp-acp-v1", "runtime", "omp-acp", RUNTIME_PROTOCOL, _RUNTIME_OPERATIONS, True)


BUILTIN_DESCRIPTORS: tuple[AdapterConformanceDescriptor, ...] = (CODEX_CLI_V1, OMP_ACP_V1)
# The two adapter ids by job, so that a module that is not an adapter implementation names the job and not a product.
PLANNER_REVIEWER_ADAPTER_ID = CODEX_CLI_V1.implementation_id      # (the planner and the reviewer, run on the controller)
WORKER_ADAPTER_ID = OMP_ACP_V1.implementation_id                  # (a worker that runs a task)


@dataclass(frozen=True)
class ConfigurationSupport:
    """FC-34.1 (D-089): which fields of an agent configuration an adapter accepts.  Static: it is never discovered by asking a model or a program, and the table is the only place that
    says what a configuration may carry for an adapter (a field not listed here is refused at registration, never ignored)."""

    adapter_id: str
    roles: tuple[str, ...] | None       # the roles the adapter serves; None: the model roles the Fleet qualifies for (a free name)
    default_roles: tuple[str, ...]
    fields: frozenset[str]              # the keys of ``configuration`` the adapter accepts
    limits: frozenset[str]              # the limits a configuration may lower
    offline_capable: bool               # whether the adapter itself can run with no network (the route it is given decides in the end)
    words: str                          # how the configuration reaches the adapter, in plain words


CONFIGURATION_SUPPORT: Mapping[str, ConfigurationSupport] = {
    CODEX_CLI_V1.implementation_id: ConfigurationSupport(
        CODEX_CLI_V1.implementation_id, ("planner", "reviewer"), ("planner", "reviewer"), frozenset({"instructions", "mcp_refs", "model_ref"}), frozenset(), CODEX_CLI_V1.supports_offline,
        "the planner and the reviewer get the instructions as a labeled section of their input (lower priority than the repository's own instruction files and the policies); "
        "model_ref narrows the job list to that one connection; tool-server references are recorded and not applied; these roles are given no skills"),
    OMP_ACP_V1.implementation_id: ConfigurationSupport(
        OMP_ACP_V1.implementation_id, None, ("implementation",), frozenset({"instructions", "skills", "mcp_refs", "model_ref", "limits"}),
        frozenset({"runtime_limit_seconds", "turn_limit", "context_limit"}), OMP_ACP_V1.supports_offline,
        "the worker gets the instructions as a labeled section of its task, only a subset of the skills the skill rules already allow, lower limits, and only the model endpoint named by model_ref; "
        "tool-server references are recorded and not applied"),
}

# The conformance descriptor of the supervisor for each agent command-line tool kind (the implementation id is also the runtime name an operating profile's allowlist matches).
TOOL_DESCRIPTORS: Mapping[str, AdapterConformanceDescriptor] = {CODEX_CLI_KIND: CODEX_CLI_V1, CLAUDE_CODE_CLI_KIND: CLAUDE_CODE_CLI_V1, GEMINI_CLI_KIND: GEMINI_CLI_V1}

BUILTIN_PROFILE_RULES: Mapping[tuple[str, str], ProfileRules] = {
    ("assistant", CODEX_CLI_KIND): codex_cli_rules(),
    ("assistant", CLAUDE_CODE_CLI_KIND): tool_cli_rules(CLAUDE_CODE_CLI_KIND),
    ("assistant", GEMINI_CLI_KIND): tool_cli_rules(GEMINI_CLI_KIND),
    ("assistant", "openai-compatible-local"): AssistantProfileRules(executable="forbidden", local_only=True),
    ("runtime", "omp-acp"): RuntimeProfileRules(),
}


class DeterministicFakeAssistant:
    """No-I/O fixture implementation for common assistant conformance paths."""

    descriptor = AdapterConformanceDescriptor("fake-codex-cli-v1", "assistant", "codex-cli", ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), False)

    def complete(self, request: Mapping[str, Any]) -> FakeAdapterObservation:
        if not isinstance(request, Mapping) or set(request) != {"fixture"}:
            raise ConfigurationError("fake assistant request is malformed")
        fixture = request["fixture"]
        observations: dict[str, FakeAdapterObservation] = {
            "completion": FakeAdapterObservation("COMPLETED", {"kind": "fixture-completion"}),
            "no-change": FakeAdapterObservation("NO_CHANGE", None),
            "malformed": FakeAdapterObservation("MALFORMED", None),
            "missing": FakeAdapterObservation("MISSING", None),
        }
        if fixture not in observations:
            raise ConfigurationError("fake assistant fixture is unknown")
        return observations[fixture]

    def cancel(self, request: Mapping[str, Any]) -> FakeAdapterObservation:
        if not isinstance(request, Mapping) or request != {"fixture": "cancel"}:
            raise ConfigurationError("fake assistant cancel request is malformed")
        return FakeAdapterObservation("CANCELED", None)

    def telemetry(self, request: Mapping[str, Any]) -> FakeAdapterObservation:
        if not isinstance(request, Mapping) or request != {"fixture": "null-telemetry"}:
            raise ConfigurationError("fake assistant telemetry request is malformed")
        return FakeAdapterObservation("NOT_REPORTED", None)


class DeterministicFakeRuntime:
    """No-I/O fixture for the runtime operation surface, never a real runner."""

    descriptor = AdapterConformanceDescriptor("fake-omp-acp-v1", "runtime", "omp-acp", RUNTIME_PROTOCOL, _RUNTIME_OPERATIONS, True)

    def _invoke(self, operation: str, request: Mapping[str, Any]) -> FakeAdapterObservation:
        if not isinstance(request, Mapping) or set(request) != {"fixture"}:
            raise ConfigurationError("fake runtime request is malformed")
        if request["fixture"] == "cancel":
            return FakeAdapterObservation("CANCELED", None)
        if request["fixture"] == "missing":
            return FakeAdapterObservation("MISSING", None)
        if request["fixture"] == "malformed":
            return FakeAdapterObservation("MALFORMED", None)
        if request["fixture"] == "no-change":
            return FakeAdapterObservation("NO_CHANGE", None)
        if request["fixture"] == "completion":
            return FakeAdapterObservation("COMPLETED", {"operation": operation})
        raise ConfigurationError("fake runtime fixture is unknown")

    def validate(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("validate", request)
    def discover(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("discover", request)
    def readiness(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("readiness", request)
    def prepare(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("prepare", request)
    def start(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("start", request)
    def deliver(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("deliver", request)
    def observe(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("observe", request)
    def cancel(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("cancel", request)
    def reconcile(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("reconcile", request)
    def result(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("result", request)
    def usage(self, request: Mapping[str, Any]) -> FakeAdapterObservation: return self._invoke("usage", request)

    def invoke(self, operation: str, request: Mapping[str, Any]) -> FakeAdapterObservation:
        if operation not in self.descriptor.operations:
            raise ConfigurationError("fake runtime operation is unsupported")
        return getattr(self, operation)(request)
