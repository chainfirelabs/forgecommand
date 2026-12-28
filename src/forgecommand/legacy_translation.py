"""Legacy translation: the one place pre-ForgeCommand values that history and old configuration files still use live.

Before Stage 10 the controller carried provider, model, endpoint, and executable names directly.  Those names became data held here.  Since Stage 17b.1 (D-038) none of
them routes anything any more: the planner, reviewer, approval recommender and answerer are whatever the job lists name (``connections.py``, ``agent_routing.py``), and a fresh
installation has no connection and no job entry.  What remains here is only what reading history and the frozen, explicitly configured environment-reviewer form need
(the persisted mode spellings, the old configuration key names and the old settings defaults, the frozen reviewer contract values), plus lookups of implementation classes.

Everything below is classified for the neutrality scan as one of:

``LEGACY_ROUTING``     the translation values themselves (this module is the
                       data file the scan allows to hold them);
``LEGACY_PERSISTED``   values that already live in durable rows, CHECK
                       constraints, or capability IDs and therefore must keep
                       their spelling (the ``CODEX`` mode label, policy
                       executors);
``LEGACY_CONFIG_KEY``  key names existing configuration files already use.

New adapters never go through this module: they are registered through the
allowlist, the adapter lifecycle, and Fleet/qualification data.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping

# --- Capability tier vocabulary ----------------------------------------------
# The canonical names, lowest first (the old names are aliases kept in capabilities.py and read-only).
LEGACY_TIERS = ("basic", "standard", "advanced")
LEGACY_DEFAULT_TIER = "advanced"
# Stable IDs of the historical built-in planner profile and the runtime profile (adapter ledger rows keep naming them).
LEGACY_ASSISTANT_ADAPTER_ID = "codex-default-v1"
LEGACY_RUNTIME_ADAPTER_ID = "omp-acp-default-v1"
# Tiers an independent environment reviewer may hold.
LEGACY_REVIEW_TIERS = ("standard", "advanced")
# structured_invocations.mode / fallback_from and automated_reviews.mode values.
PERSISTED_PRIMARY_MODE = "CODEX"
PERSISTED_FALLBACK_MODE = "LOCAL_FALLBACK"
# Default actor recorded for the operator-side overseer decision.
LEGACY_OVERSEER_ACTOR = "codex-overseer"
# Operator-facing escalation hint recorded in task evidence.
LEGACY_REPEATED_FAILURE_HINT = "an advanced-tier reviewer or human escalation"

# --- LEGACY_CONFIG_KEY ------------------------------------------------------
# Policy-profile flag and operation names (FC-37.9, D-162).  The three flags below are the spellings earlier policy files, recorded effective
# policies and the policy document versions already hold.  They are frozen: a recorded effective policy is written, hashed and read back in this
# spelling (like ``PERSISTED_PRIMARY_MODE``), so every recorded digest and every rollback stays valid.  Everything in memory, in the shipped
# ``policies.json`` and in documentation uses the neutral name.
POLICY_FLAG_RENAMES: Mapping[str, str] = MappingProxyType({
    "codex_can_push": "assistant_can_push",
    "require_codex_review": "require_model_review",
    "codex_high_review": "model_review_high",
})
RECORDED_POLICY_FLAGS: Mapping[str, str] = MappingProxyType({neutral: recorded for recorded, neutral in POLICY_FLAG_RENAMES.items()})
# The push operation ``decide`` is asked about: the neutral name, and the earlier spelling accepted as an alias.
PUSH_OPERATION = "assistant_push"
LEGACY_PUSH_OPERATION = "codex_push"


def _same_value(left: Any, right: Any) -> bool:
    return type(left) is type(right) and left == right


def neutral_flags(body: Mapping[str, Any]) -> tuple[dict[str, Any], tuple[tuple[str, str], ...]]:
    """``body`` with the three earlier flag spellings read as their neutral names, and the (earlier, neutral) key pairs that are both present with different values.

    Pure: ``body`` is not changed.  Both spellings present with the same value read as one flag; with different values the pair is reported as a conflict
    and the neutral spelling's value is kept in the result, so a caller that does not refuse still never reads the earlier spelling by mistake."""
    neutral: dict[str, Any] = {}
    conflicts: list[tuple[str, str]] = []
    for key, value in body.items():
        name = POLICY_FLAG_RENAMES.get(key, key)
        if name != key and name in body:
            if not _same_value(value, body[name]):
                conflicts.append((key, name))
            continue          # the neutral spelling's own entry supplies the value
        neutral[name] = value
    return neutral, tuple(sorted(conflicts))


def recorded_flags(body: Mapping[str, Any]) -> dict[str, Any]:
    """``body`` in the recorded spelling, which is what layer digests are taken over: a neutral name becomes its earlier spelling, and a pair of equal spellings
    collapses to the earlier one.  A conflicting pair is left as it is (so it can never hash like either clean spelling); callers refuse a conflict before they hash."""
    recorded: dict[str, Any] = {}
    for key, value in body.items():
        earlier = RECORDED_POLICY_FLAGS.get(key)
        if earlier is None:
            recorded[key] = value
        elif earlier in body:
            if not _same_value(value, body[earlier]):
                recorded[key] = value
        else:
            recorded[earlier] = value
    return recorded


def neutral_operating(raw: Mapping[str, Any]) -> tuple[dict[str, Any], tuple[tuple[str, str], ...]]:
    """``neutral_flags`` for the ``requirements`` and ``permissions`` sections of an operating-profile entry (the rest is copied as it is)."""
    result = dict(raw)
    conflicts: list[tuple[str, str]] = []
    for section in ("requirements", "permissions"):
        if isinstance(raw.get(section), Mapping):
            result[section], found = neutral_flags(raw[section])
            conflicts.extend(found)
    return result, tuple(sorted(conflicts))


def recorded_operating(raw: Mapping[str, Any]) -> dict[str, Any]:
    """``recorded_flags`` for the ``requirements`` and ``permissions`` sections of an operating-profile entry."""
    result = dict(raw)
    for section in ("requirements", "permissions"):
        if isinstance(raw.get(section), Mapping):
            result[section] = recorded_flags(raw[section])
    return result


def document_holds_neutral_flag(policies: Mapping[str, Any]) -> bool:
    """Whether the policies document holds a neutral flag name anywhere: in a profile under ``profiles``, or in the ``requirements`` or ``permissions`` of an operating-profile entry.

    Pure.  It tells ``spellings_to_write`` whether the document already needs a release that knows the neutral names."""
    neutral_names = set(RECORDED_POLICY_FLAGS)
    sections: list[Any] = list((policies.get("profiles") or {}).values())
    for entry in (policies.get("operating_profiles") or {}).values():
        if isinstance(entry, Mapping):
            sections.extend(entry.get(name) for name in ("requirements", "permissions"))
    return any(isinstance(section, Mapping) and neutral_names & set(section) for section in sections)


def spellings_to_write(existing: Mapping[str, Any], neutral_name: str, *, neutral_elsewhere: bool = False) -> tuple[str, ...]:
    """The key(s) an edit of ``neutral_name`` writes in a stored section: the spelling the section already holds (earlier only: earlier; both: both).  With neither in the
    section, the recorded (earlier) spelling is written, unless ``neutral_elsewhere`` (the whole document already holds a neutral name, see ``document_holds_neutral_flag``),
    which writes the neutral one.  So an edit never turns a document an earlier release can read into one it refuses, and never creates a disagreement."""
    earlier = RECORDED_POLICY_FLAGS.get(neutral_name)
    if earlier is None:
        return (neutral_name,)
    if earlier in existing and neutral_name in existing:
        return (earlier, neutral_name)
    if earlier in existing:
        return (earlier,)
    if neutral_name in existing or neutral_elsewhere:
        return (neutral_name,)
    return (earlier,)


def conflict_words(conflicts: tuple[tuple[str, str], ...]) -> str:
    """Plain words for refusing a body that sets one flag under both spellings with different values."""
    pairs = "; ".join(f"{earlier!r} and {neutral!r}" for earlier, neutral in conflicts[:3])
    return (f"it sets the same flag under two spellings with different values ({pairs}). A file that disagrees with itself cannot be trusted to restrict anything, "
            "so it is refused. Keep one of the two keys, or give both the same value.")


LEGACY_SETTINGS_KEYS = {
    "model_identity": "qwen_main_model_identity",
    "model_roles": "qwen_main_model_roles",
    "context_capacity": "qwen_main_context_capacity",
    "primary_url": "qwen_main_url",
    "utility_url": "qwen_utility_url",
}

# --- Placeholder primary endpoint: what a configuration without the key falls back to ----
# These name no real model.  They keep a configuration that omits the primary-model keys loadable (the Fleet and qualification gates
# still refuse to route work to a model nothing has qualified); an installation sets its own values.  There is deliberately no default
# for the optional utility model: it is off unless ``inference_utility_enabled`` and ``inference_utility_url`` are both set.
LEGACY_SETTINGS_DEFAULTS: Mapping[str, Any] = {
    "model_identity": "example-provider/example-model",
    "model_roles": ("implementation", "test", "refactor", "documentation"),
    "context_capacity": 65536,
    "endpoint_id": "local-primary",
    "harness": "example-server",
    "primary_url": "http://127.0.0.1:8000",
}


@dataclass(frozen=True)
class LegacyRouting:
    """The frozen values of the one explicitly configured environment-reviewer form (configuration schema 1.1 / 2.0) and the names history uses.

    These are contract values for a form an operator enables in ``environment_review_adapter`` (or the workstation deployment profile enables); they are not defaults and they
    route nothing by themselves."""

    adapter_id: str = LEGACY_ASSISTANT_ADAPTER_ID
    adapter_kind: str = "codex-cli"
    provider: str = "openai"
    model: str = "gpt-5.6-sol"            # the frozen contract value of that one form (Fleet manifests, qualification records and the deployment profile name it); not a default
    harness: str = "codex-cli"
    label: str = "Codex"
    cli_label: str = "Codex CLI"
    reviewer_transport: str = "codex_cli"
    reviewer_reasoning_effort: str = "high"
    reviewer_endpoint_url: str = "codex-cli://local/existing-account"
    reviewer_tools: tuple[str, ...] = ("codex-review",)
    reviewer_v2_adapter_id: str = "codex-environment-review-v2"
    reviewer_fallback_chain_value: str = "human-only-v1"
    chain_key: str = "codex"
    # ``review`` tiers and the capability-ID prefixes the legacy router used.
    review_tiers: tuple[str, ...] = LEGACY_REVIEW_TIERS

    @property
    def reviewer_model_identity_prefix(self) -> str:
        return self.provider + "/"

    def reviewer_fallback_chain_digest_input(self) -> dict[str, str]:
        return {self.chain_key: "environment-reviewer", "fallback": self.reviewer_fallback_chain_value}


def legacy_routing(settings: Any = None) -> LegacyRouting:
    """Translate the installed configuration into today's routing.

    The existing configuration keys carry no routing choice, so every
    configuration translates to the same description; the parameter exists so a
    later configuration can override fields without touching callers.
    """
    return LegacyRouting()


def validate_environment_reviewer_form(config: Mapping[str, Any], routing: LegacyRouting | None = None) -> bool:
    """True when an enabled schema-1.1/2.0 reviewer block names the one supported execution form."""
    routing = routing or legacy_routing()
    return (config.get("transport") == routing.reviewer_transport and config.get("model") == routing.model
            and config.get("reasoning_effort") == routing.reviewer_reasoning_effort)


# --- implementation lookups (lazy: these import the adapter implementation modules) ---
def inspect_cli_identity(executable: str, **kwargs: Any) -> Any:
    from .structured_agents import inspect_codex_cli_identity
    return inspect_codex_cli_identity(executable, **kwargs)


def environment_reviewer_supervisor_type(schema_version: str) -> Any:
    from .assistant_process_supervisor import (
        CodexEnvironmentReviewProcessSupervisor, CodexEnvironmentReviewV2ProcessSupervisor,
    )
    return CodexEnvironmentReviewV2ProcessSupervisor if schema_version == "2.0" else CodexEnvironmentReviewProcessSupervisor


def environment_reviewer_supervisor_types() -> tuple[Any, ...]:
    from .assistant_process_supervisor import (
        CodexEnvironmentReviewProcessSupervisor, CodexEnvironmentReviewV2ProcessSupervisor,
    )
    return CodexEnvironmentReviewProcessSupervisor, CodexEnvironmentReviewV2ProcessSupervisor


def planner_supervisor_type() -> Any:
    from .assistant_process_supervisor import ToolPlannerProcessSupervisor
    return ToolPlannerProcessSupervisor


def primary_structured_response_schema() -> Any:
    from .structured_agents import CODEX_STRUCTURED_RESPONSE_SCHEMA
    return CODEX_STRUCTURED_RESPONSE_SCHEMA


def local_review_payload(*, model: str, request: Mapping[str, Any]) -> dict[str, Any]:
    from .structured_agents import local_review_body
    return local_review_body(model=model, request=request)


def parse_local_review_response(raw: bytes) -> Any:
    from .structured_agents import parse_local_review_reply
    return parse_local_review_reply(raw)
