"""Operating profiles and the effective policy they compose into (Stage 11A).

Pure and provider-neutral: nothing here reads a file, a database, or a clock.

Three layers are composed into one frozen ``EffectivePolicy``:

``repository profile``  the legacy policy-profile body a repository names in
                        ``config/policies.json``.  It accepts exactly the keys
                        shipped profiles already use plus the new
                        ``operating_profile`` reference.
``operating profile``   an optional catalog entry (``operating_profiles`` in the
                        same file) that can only *tighten* the repository
                        profile.  Names such as "economy" are data, never code.
``security floor``      invariants no layer can switch off: CRITICAL work needs
                        a human, changed work stops for human approval, and
                        SHADOW mode blocks remote writes.

Precedence (every rule moves toward the more restrictive side):

* allowlists intersect; an absent allowlist inherits, an empty one denies;
* numeric limits take the minimum;
* review mode and verification depth take the stricter;
* human gates and review requirements are ORed;
* push and publish permissions are ANDed, and a repository profile that does
  not grant a permission is "no", so an overlay can never enable one;
* retry rules take the lower count and the more conservative action;
* capacity overlay pools are added to the capacity policy's pools.

With no operating profile the composition is an identity overlay: every
decision matches what the repository profile alone gave before Stage 11.
"""
from __future__ import annotations

import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from importlib.resources import files
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from .capacity import validate_policy as validate_capacity_policy
from .environment_contracts import payload_sha256
from .errors import ConductorError, ConfigurationError
from .failures import RETRY_CONSERVATISM, FailureClass
from .legacy_translation import (
    LEGACY_PUSH_OPERATION, POLICY_FLAG_RENAMES, PUSH_OPERATION, RECORDED_POLICY_FLAGS, conflict_words, neutral_flags, neutral_operating, recorded_flags, recorded_operating,
)
from .policy import RISK_ORDER, PolicyDecision
from .review_policy import MODE_STRICTNESS as REVIEW_STRICTNESS, resolve_policy as resolve_review_policy

SCHEMA_VERSION = "1.0"
REFERENCE_KEY = "operating_profile"
CATALOG_KEY = "operating_profiles"
INVALID_CODE = "operating_profile_invalid"
DENIED_CODE = "operating_profile_denied"
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}-v[0-9]{1,6}$")

# Flags a layer may only remove (AND) versus only add (OR).
PERMISSION_FLAGS = (
    "workers_can_push", "assistant_can_push", "controller_can_push", "direct_main_push", "self_merge",
    "automatic_self_deployment", "allow_public_sync", "allow_no_model_review",
)
REQUIREMENT_FLAGS = (
    "require_secret_scan", "require_full_verification", "require_model_review", "require_publication_review",
    "require_sensitive_content_scan", "model_review_high", "human_approval_high", "human_approval",
    "restricted_parallelism", "simulation_required", "require_qualified_dispatch",
)
# Retired requirement flags.  A profile, stored document or recorded policy that still holds one keeps loading and keeps its digest,
# but the flag changes no decision, is not shown or set as a requirement, and has no entry in FLAG_ENFORCEMENT.
RETIRED_REQUIREMENT_FLAGS = frozenset({"model_review_high"})
ACTIVE_REQUIREMENT_FLAGS = tuple(name for name in REQUIREMENT_FLAGS if name not in RETIRED_REQUIREMENT_FLAGS)
# Requirement flags added after schema 37 shipped.  A policy recorded before one existed legitimately lacks it (read as false);
# every other flag must be present in a recorded policy.
LATE_REQUIREMENT_FLAGS = frozenset({"require_qualified_dispatch"})
QUALIFICATION_KINDS = ("QUICK", "STANDARD", "EXTENDED")  # weakest to strongest; the order is the policy order (D-013)
DEFAULT_MIN_QUALIFICATION_KIND = "QUICK"
MIN_KIND_KEY = "min_qualification_kind"
# Exactly the keys policy-profile bodies accept today, plus the new reference.
LEGACY_PROFILE_KEYS = frozenset((*PERMISSION_FLAGS, *REQUIREMENT_FLAGS, "review_policy", "environment"))
ASSESSMENT_GATE_KEY = "assessment_gate"      # FC-27.2 (D-077): {"enabled": false, "block_at_severity": "high"}; absent means off (checked by ``assessment_connections.gate_problem``)
# The three flags whose earlier spelling files, stored documents and recorded policies still hold are accepted too (``legacy_translation.POLICY_FLAG_RENAMES``).
PROFILE_KEYS = LEGACY_PROFILE_KEYS | {REFERENCE_KEY, MIN_KIND_KEY, ASSESSMENT_GATE_KEY} | frozenset(POLICY_FLAG_RENAMES)
# Allowlist dimension names are the capacity vocabulary's names for the same facts.
ALLOWLIST_DIMENSIONS = ("provider", "model", "runtime", "machine")
LIMIT_NAMES = ("runtime_limit_seconds", "turn_limit", "context_limit", "attempt_limit")
VERIFICATION_DEPTHS = ("STANDARD", "FULL")
REMOTE_WRITE_OPERATIONS = frozenset({"worker_push", PUSH_OPERATION, LEGACY_PUSH_OPERATION, "push", "publish", "merge", "direct_main_push", "public_sync", "self_merge"})
# Operations ``decide`` does not know a flag for; ``remote_write_refusal`` adds the flag check after the shared decision.
_EXTRA_OPERATION_FLAGS = {"direct_main_push": "direct_main_push", "public_sync": "allow_public_sync", "self_merge": "self_merge"}
PARALLELISM_POOL_ID = "restricted-parallelism"
MAX_POLICY_PAYLOAD_BYTES = 65_536
UNRESOLVABLE_REVIEW_POLICY = "UNRESOLVABLE"

# Every flag the controller enforces, and where (FR-05).  A flag that is not listed here is refused at policy load when it is
# set to true, so a profile can never claim a protection the controller does not provide.
FLAG_ENFORCEMENT: Mapping[str, str] = {
    "workers_can_push": "decide('worker_push'): workers never hold remote-write authority unless true; refused in SHADOW regardless",
    "assistant_can_push": "decide('assistant_push'): the assistant never holds remote-write authority unless true; refused in SHADOW regardless",
    "controller_can_push": "publication approval and the integration gate for any non-SHADOW merge (decide push/publish/merge)",
    "direct_main_push": "remote_write_refusal('direct_main_push'); any write to the default branch needs it",
    "self_merge": "integration gate: in a non-SHADOW mode the controller may merge on its own only when true (approve and integrate refuse otherwise)",
    "automatic_self_deployment": "upgrade apply with automatic=True is refused unless every profile permits it",
    "allow_public_sync": "remote_write_refusal('public_sync'); mirror synchronization of a public repository needs it",
    "allow_no_model_review": "review: NO_MODEL_REVIEW (and DETERMINISTIC_ONLY without size bounds) needs it",
    "require_secret_scan": "verification and publication approval: deterministic candidate-diff secret scan, failing closed",
    "require_sensitive_content_scan": "verification, integration, and publication approval: diff scan plus changed-file content scan, failing closed",
    "require_full_verification": "verification: FULL depth (non-empty check set including the repository's catalog checks, all passing)",
    "require_model_review": "review: a model review mode is forced instead of a no-model mode",
    "require_publication_review": "decide(): publication review is required for public repositories (the human publication approval)",
    "human_approval_high": "integration: HIGH work, and NO_CHANGE HIGH work, stops at a human",
    "human_approval": "integration: every changed result stops at a human; NO_CHANGE results are accepted (stated explicitly in the evidence)",
    "restricted_parallelism": "capacity admission: at most one active claim per repository",
    "simulation_required": "dispatch: refused unless the rollout mode is SHADOW or the repository's integration strategy is 'simulation'",
    "require_qualified_dispatch": "dispatch: refused (task stays READY, nothing claimed) unless the capability holds a valid qualification bound to the running controller build and of at least min_qualification_kind",
}
# Requirements the controller cannot honour yet.  Empty now that every flag above is wired; the guard stays so a future flag is
# refused (fail closed) until its enforcement lands.
UNHONOURED_REQUIREMENTS: frozenset[str] = frozenset()


class OperatingPolicyRefusal(ConductorError):
    """The operating policy cannot be trusted or does not allow this work; no new claim is made."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _invalid(message: str) -> OperatingPolicyRefusal:
    return OperatingPolicyRefusal(
        INVALID_CODE,
        f"{INVALID_CODE}: {message} No new work is claimed under this policy until it is fixed (on the Admin page under Policies, or at the workstation: forgecommand policy set, or forgecommand policy import policies.json with a corrected file); "
        "existing work and recorded decisions are unaffected.",
    )


@lru_cache(maxsize=None)
def _schema() -> dict[str, Any]:
    """The packaged operating-profile schema, parsed once per process.  Treat as read-only."""
    return json.loads(files(__package__).joinpath("schemas", "operating-profile-v1.schema.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def _validator() -> Draft202012Validator:
    return Draft202012Validator(_schema())


# ------------------------------------------------------------------ layers
@dataclass(frozen=True)
class RepositoryLayer:
    """A validated legacy policy-profile body."""

    profile_id: str
    digest: str
    flags: Mapping[str, bool]
    review_policy: str | None
    operating_profile: str | None
    min_qualification_kind: str | None = None


@dataclass(frozen=True)
class OperatingProfile:
    profile_id: str
    version: str
    digest: str
    allowlists: Mapping[str, tuple[str, ...]]
    limits: Mapping[str, int]
    minimum_review_mode: str | None
    minimum_verification: str | None
    requirements: Mapping[str, bool]
    permissions: Mapping[str, bool]
    retry: Mapping[str, Mapping[str, Any]]
    capacity_pools: tuple[Mapping[str, Any], ...]
    min_qualification_kind: str | None = None


@dataclass(frozen=True)
class SecurityFloor:
    """Invariants no layer can switch off, plus optional deployment-wide allowlists and limits."""

    allowlists: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    limits: Mapping[str, int] = field(default_factory=dict)
    critical_requires_human: bool = True
    changed_work_requires_human: bool = True
    shadow_blocks_remote_writes: bool = True

    def __post_init__(self) -> None:
        if not (self.critical_requires_human and self.changed_work_requires_human and self.shadow_blocks_remote_writes):
            raise _invalid("the security floor (CRITICAL needs a human, changed work needs human approval, SHADOW blocks remote writes) cannot be switched off.")
        if set(self.allowlists) - set(ALLOWLIST_DIMENSIONS) or set(self.limits) - set(LIMIT_NAMES):
            raise _invalid("the security floor names an unknown allowlist or limit.")

    def invariants(self) -> dict[str, bool]:
        return {"critical_requires_human": True, "changed_work_requires_human": True, "shadow_blocks_remote_writes": True}

    @property
    def digest(self) -> str:
        return payload_sha256({
            "invariants": self.invariants(), "allowlists": {k: sorted(v) for k, v in sorted(self.allowlists.items())},
            "limits": dict(sorted(self.limits.items())),
        })


SECURITY_FLOOR = SecurityFloor()


# ----------------------------------------------------------------- parsing
def parse_repository_profile(profile_id: str, body: Any) -> RepositoryLayer:
    """Accept exactly today's keys (booleans, a review policy reference, an environment object) and the new reference."""
    if not isinstance(body, dict):
        raise _invalid(f"policy profile {profile_id!r} must be an object.")
    neutral, conflicts = neutral_flags(body)
    if conflicts:
        raise _invalid(f"policy profile {profile_id!r}: {conflict_words(conflicts)}")
    unknown = sorted(set(body) - PROFILE_KEYS)
    if unknown:
        raise _invalid(
            f"policy profile {profile_id!r} has unknown key(s) {unknown}. A key the controller does not understand cannot be "
            "trusted to restrict anything, so it is refused rather than ignored."
        )
    flags: dict[str, bool] = {}
    for name in (*PERMISSION_FLAGS, *REQUIREMENT_FLAGS):
        if name in neutral:
            if not isinstance(neutral[name], bool):
                spelled = RECORDED_POLICY_FLAGS[name] if RECORDED_POLICY_FLAGS.get(name) in body else name
                raise _invalid(f"policy profile {profile_id!r} key {spelled!r} must be true or false.")
            flags[name] = neutral[name]
    _refuse_unhonoured(f"policy profile {profile_id!r}", {name: value for name, value in flags.items() if name in UNHONOURED_REQUIREMENTS})
    for key in ("review_policy", REFERENCE_KEY):
        if key in body and (not isinstance(body[key], str) or not body[key] or len(body[key]) > 128):
            raise _invalid(f"policy profile {profile_id!r} key {key!r} must be a non-empty identifier.")
    if "environment" in body and not isinstance(body["environment"], dict):
        raise _invalid(f"policy profile {profile_id!r} key 'environment' must be an object.")
    if ASSESSMENT_GATE_KEY in body:
        from .assessment_connections import gate_problem
        problem = gate_problem(body[ASSESSMENT_GATE_KEY])
        if problem is not None:
            raise _invalid(f"policy profile {profile_id!r}: {problem}.")
    if MIN_KIND_KEY in body and body[MIN_KIND_KEY] not in QUALIFICATION_KINDS:
        raise _invalid(f"policy profile {profile_id!r} key {MIN_KIND_KEY!r} must be one of {', '.join(QUALIFICATION_KINDS)}.")
    return RepositoryLayer(profile_id, payload_sha256(recorded_flags(body)), flags, body.get("review_policy"), body.get(REFERENCE_KEY), body.get(MIN_KIND_KEY))


def _refuse_unhonoured(label: str, requested: Mapping[str, bool]) -> None:
    """Interim fail-closed guard (FR-05): a requirement set to true that this controller cannot enforce is refused, never ignored."""
    names = sorted(name for name, value in requested.items() if value is True and name in UNHONOURED_REQUIREMENTS)
    if names:
        raise _invalid(
            f"{label} sets {names} to true, but this controller cannot enforce that requirement yet. A requirement that is silently "
            "ignored gives a false sense of safety, so the profile is refused instead. Remove the setting, or use a release that enforces it."
        )


def parse_operating_profile(raw: Any, *, key: str | None = None) -> OperatingProfile:
    """Strict catalog-entry validation: schema, versioned id equal to its catalog key, bounded overlay pools."""
    if not isinstance(raw, dict):
        raise _invalid("an operating profile must be an object.")
    errors = sorted(_validator().iter_errors(raw), key=lambda item: [str(part) for part in item.absolute_path])
    if errors:
        where = "/".join(str(part) for part in errors[0].absolute_path) or "profile"
        raise _invalid(f"operating profile {key or raw.get('profile_id')!r} is invalid at {where}: {errors[0].message[:200]}.")
    # JSON Schema's "integer" accepts 3.0, but a recorded policy is rebuilt with exact integers (``from_payload``), so a whole-number
    # float would validate here and then make every later read of the recorded policy "damaged" (FR-10).
    for name, value in raw.get("limits", {}).items():
        if type(value) is not int:
            raise _invalid(f"operating profile {key or raw.get('profile_id')!r} limit {name!r} must be a whole number written without a decimal point (such as 3, not 3.0).")
    for failure, rule in raw.get("retry", {}).items():
        if "max_retries" in rule and type(rule["max_retries"]) is not int:
            raise _invalid(f"operating profile {key or raw.get('profile_id')!r} retry rule {failure!r} max_retries must be a whole number written without a decimal point (such as 1, not 1.0).")
    neutral_raw, conflicts = neutral_operating(raw)
    if conflicts:
        raise _invalid(f"operating profile {key or raw.get('profile_id')!r}: {conflict_words(conflicts)}")
    _refuse_unhonoured(f"operating profile {key or raw.get('profile_id')!r}", neutral_raw.get("requirements", {}))
    profile_id = raw["profile_id"]
    if not _ID.fullmatch(profile_id):
        raise _invalid(f"operating profile id {profile_id!r} must be a versioned id such as 'name-v1'.")
    if key is not None and key != profile_id:
        raise _invalid(f"operating profile catalog key {key!r} must equal its profile_id {profile_id!r}.")
    pools: tuple[Mapping[str, Any], ...] = ()
    if raw.get("capacity_pools"):
        try:
            checked = validate_capacity_policy({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "operating-overlay", "pools": raw["capacity_pools"]})
        except ConfigurationError as exc:
            raise _invalid(f"operating profile {profile_id!r} capacity_pools: {exc}.") from exc
        pools = tuple(checked["pools"])
    retry = {name: dict(rule) for name, rule in sorted(raw.get("retry", {}).items())}
    return OperatingProfile(
        profile_id=profile_id, version=raw["version"], digest=payload_sha256(recorded_operating(raw)),
        allowlists={name: tuple(sorted(values)) for name, values in sorted(raw.get("allowlists", {}).items())},
        limits=dict(sorted(raw.get("limits", {}).items())),
        minimum_review_mode=raw.get("review", {}).get("minimum_mode"),
        minimum_verification=raw.get("verification", {}).get("minimum_depth"),
        requirements=dict(sorted(neutral_raw.get("requirements", {}).items())),
        permissions=dict(sorted(neutral_raw.get("permissions", {}).items())),
        retry=retry, capacity_pools=pools, min_qualification_kind=raw.get(MIN_KIND_KEY),
    )


def resolve_layers(policies_body: Mapping[str, Any], profile_name: str | None) -> tuple[RepositoryLayer, OperatingProfile | None]:
    """The repository layer and the operating profile it references; any unknown or dangling piece refuses."""
    profiles = policies_body.get("profiles")
    if not profile_name or not isinstance(profiles, dict) or profile_name not in profiles:
        raise _invalid(f"the repository's policy profile {profile_name!r} is not defined in the policies.")
    layer = parse_repository_profile(profile_name, profiles[profile_name])
    if layer.operating_profile is None:
        return layer, None
    catalog = policies_body.get(CATALOG_KEY)
    if not isinstance(catalog, dict) or layer.operating_profile not in catalog:
        raise _invalid(f"policy profile {profile_name!r} refers to operating profile {layer.operating_profile!r}, which is not in the {CATALOG_KEY} catalog.")
    return layer, parse_operating_profile(catalog[layer.operating_profile], key=layer.operating_profile)


def validate_catalog(policies_body: Mapping[str, Any]) -> dict[str, str | None]:
    """Per catalog entry: None when valid, else the plain-language reason (read-only inspection helper)."""
    catalog = policies_body.get(CATALOG_KEY, {})
    if not isinstance(catalog, dict):
        return {CATALOG_KEY: "the operating_profiles catalog must be an object"}
    result: dict[str, str | None] = {}
    for key, raw in sorted(catalog.items()):
        try:
            parse_operating_profile(raw, key=key)
            result[key] = None
        except OperatingPolicyRefusal as exc:
            result[key] = str(exc)
    return result


# ------------------------------------------------------------- composition
def _more_conservative(left: str | None, right: str | None) -> str | None:
    if left is None or right is None:
        return left if right is None else right
    return left if RETRY_CONSERVATISM[left] >= RETRY_CONSERVATISM[right] else right


def _stricter_review(left: str | None, right: str | None) -> str | None:
    if left is None or right is None:
        return left if right is None else right
    return left if REVIEW_STRICTNESS[left] >= REVIEW_STRICTNESS[right] else right


@dataclass(frozen=True)
class EffectivePolicy:
    """The composed policy one attempt is prepared and judged under."""

    repository_profile_id: str
    repository_profile_digest: str
    operating_profile_id: str | None
    operating_profile_version: str | None
    operating_profile_digest: str | None
    security_floor_digest: str
    flags: Mapping[str, bool]
    review_policy: str | None
    minimum_review_mode: str | None
    minimum_verification: str
    allowlists: Mapping[str, tuple[str, ...]]
    limits: Mapping[str, int]
    retry: Mapping[str, Mapping[str, Any]]
    capacity_pools: tuple[Mapping[str, Any], ...]
    publish_permitted: bool
    invariants: Mapping[str, bool]
    # Which layer each rule came from; derived from the inputs, so it is not part of the recorded payload.
    provenance: Mapping[str, Mapping[str, Any]] = field(default_factory=dict, compare=False)
    # FR-38: the digest of the review policy this attempt was prepared under, so a later edit of the live file cannot change how it is
    # reviewed.  ``None`` when the profile names no review policy (the built-in default is code, not configuration) and for records
    # written before this field existed; such records are compared with nothing.
    review_policy_digest: str | None = None
    # D-013: the weakest qualification kind dispatch accepts.  Not part of the recorded payload while it is the default, so every
    # policy recorded before it existed keeps its digest.
    min_qualification_kind: str = DEFAULT_MIN_QUALIFICATION_KIND

    # -- recording
    def to_payload(self) -> dict[str, Any]:
        operating = None if self.operating_profile_id is None else {
            "id": self.operating_profile_id, "version": self.operating_profile_version, "digest": self.operating_profile_digest}
        return {
            "schema_version": SCHEMA_VERSION,
            "components": {
                "repository_profile": {"id": self.repository_profile_id, "digest": self.repository_profile_digest},
                "operating_profile": operating,
                "security_floor": {"digest": self.security_floor_digest},
            },
            "policy": {
                "flags": dict(sorted((RECORDED_POLICY_FLAGS.get(name, name), value) for name, value in self.flags.items())), "review_policy": self.review_policy,
                "minimum_review_mode": self.minimum_review_mode, "minimum_verification": self.minimum_verification,
                "allowlists": {name: list(values) for name, values in sorted(self.allowlists.items())},
                "limits": dict(sorted(self.limits.items())),
                "retry": {name: dict(sorted(rule.items())) for name, rule in sorted(self.retry.items())},
                "capacity_pools": [dict(pool) for pool in self.capacity_pools],
                "publish_permitted": self.publish_permitted, "invariants": dict(self.invariants),
                # Present only when set, so every policy recorded before FR-38 keeps its digest.
                **({} if self.review_policy_digest is None else {"review_policy_digest": self.review_policy_digest}),
                **({} if self.min_qualification_kind == DEFAULT_MIN_QUALIFICATION_KIND else {MIN_KIND_KEY: self.min_qualification_kind}),
            },
        }

    def neutral_payload(self) -> dict[str, Any]:
        """``to_payload`` with the flags under their neutral names, for display.  The recorded form (and so the digest) keeps the recorded spelling;
        ``legacy_translation.POLICY_FLAG_RENAMES`` maps one to the other."""
        payload = self.to_payload()
        payload["policy"]["flags"] = dict(sorted(self.flags.items()))
        return payload

    @cached_property
    def digest(self) -> str:
        # The policy is frozen, so its digest is computed once (FR-39) instead of on every access.
        return payload_sha256(self.to_payload())

    def payload_json(self) -> str:
        rendered = json.dumps(self.to_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if len(rendered.encode("utf-8")) > MAX_POLICY_PAYLOAD_BYTES:
            raise _invalid("the composed effective policy is larger than 64 KiB.")
        return rendered

    @classmethod
    def from_payload(cls, payload: Any) -> "EffectivePolicy":
        """Rebuild a recorded policy; any shape deviation raises (a damaged record is never trusted)."""
        try:
            if set(payload) != {"schema_version", "components", "policy"} or payload["schema_version"] != SCHEMA_VERSION:
                raise ValueError("payload fields")
            components, policy = payload["components"], payload["policy"]
            if set(components) != {"repository_profile", "operating_profile", "security_floor"}:
                raise ValueError("component fields")
            keys = {"flags", "review_policy", "minimum_review_mode", "minimum_verification", "allowlists", "limits", "retry", "capacity_pools", "publish_permitted", "invariants"}
            # A recorded policy holds the recorded spelling of every flag; a neutral name in a recorded row is damage.
            all_flags = {RECORDED_POLICY_FLAGS.get(name, name) for name in (*PERMISSION_FLAGS, *REQUIREMENT_FLAGS)}
            late_flags = {RECORDED_POLICY_FLAGS.get(name, name) for name in LATE_REQUIREMENT_FLAGS}
            if set(policy) - {"review_policy_digest", MIN_KIND_KEY} != keys or not all_flags - late_flags <= set(policy["flags"]) <= all_flags:
                raise ValueError("policy fields")
            recorded_min_kind = policy.get(MIN_KIND_KEY, DEFAULT_MIN_QUALIFICATION_KIND)
            if recorded_min_kind not in QUALIFICATION_KINDS:
                raise ValueError("qualification kind")
            recorded_review_digest = policy.get("review_policy_digest")
            if recorded_review_digest is not None and not (isinstance(recorded_review_digest, str) and (
                    recorded_review_digest == UNRESOLVABLE_REVIEW_POLICY or re.fullmatch(r"[0-9a-f]{64}", recorded_review_digest))):
                raise ValueError("review policy digest")
            if not all(isinstance(value, bool) for value in policy["flags"].values()) or not isinstance(policy["publish_permitted"], bool):
                raise ValueError("flag types")
            if policy["invariants"] != SECURITY_FLOOR.invariants():
                raise ValueError("invariants")
            if set(policy["allowlists"]) - set(ALLOWLIST_DIMENSIONS) or set(policy["limits"]) - set(LIMIT_NAMES):
                raise ValueError("allowlist or limit names")
            if policy["minimum_review_mode"] is not None and policy["minimum_review_mode"] not in REVIEW_STRICTNESS:
                raise ValueError("review mode")
            if policy["minimum_verification"] not in VERIFICATION_DEPTHS:
                raise ValueError("verification depth")
            if not all(isinstance(v, int) and not isinstance(v, bool) and v >= 1 for v in policy["limits"].values()):
                raise ValueError("limit values")
            for name, rule in policy["retry"].items():
                FailureClass(name)
                if set(rule) - {"max_retries", "action"} or not rule or ("action" in rule and rule["action"] not in RETRY_CONSERVATISM):
                    raise ValueError("retry rule")
            operating = components["operating_profile"]
            if operating is not None and set(operating) != {"id", "version", "digest"}:
                raise ValueError("operating component")
            return cls(
                repository_profile_id=str(components["repository_profile"]["id"]), repository_profile_digest=str(components["repository_profile"]["digest"]),
                operating_profile_id=None if operating is None else str(operating["id"]),
                operating_profile_version=None if operating is None else str(operating["version"]),
                operating_profile_digest=None if operating is None else str(operating["digest"]),
                security_floor_digest=str(components["security_floor"]["digest"]),
                flags={**{name: False for name in LATE_REQUIREMENT_FLAGS}, **{POLICY_FLAG_RENAMES.get(name, name): value for name, value in policy["flags"].items()}},
                review_policy=policy["review_policy"], minimum_review_mode=policy["minimum_review_mode"],
                minimum_verification=policy["minimum_verification"],
                allowlists={name: tuple(values) for name, values in policy["allowlists"].items()}, limits=dict(policy["limits"]),
                retry={name: dict(rule) for name, rule in policy["retry"].items()},
                capacity_pools=tuple(validate_capacity_policy({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "operating-overlay", "pools": policy["capacity_pools"]})["pools"]),
                publish_permitted=policy["publish_permitted"], invariants=dict(policy["invariants"]),
                review_policy_digest=recorded_review_digest, min_qualification_kind=recorded_min_kind,
            )
        except (ValueError, TypeError, KeyError, ConfigurationError) as exc:
            raise _invalid(f"a recorded effective policy is damaged ({type(exc).__name__}).") from exc

    # -- consumers
    def decide(self, operation: str, *, risk: str, visibility: str, shadow: bool = False) -> PolicyDecision:
        """The same decision ``PolicyEngine.evaluate`` gives, from composed flags and with the SHADOW floor applied."""
        flags = self.flags
        if risk not in RISK_ORDER:
            return PolicyDecision(False, True, False, (f"unknown risk class {risk}",))
        if shadow and operation in REMOTE_WRITE_OPERATIONS:
            return PolicyDecision(False, False, False, ("remote writes are disabled in SHADOW mode",))
        if operation == "worker_push" and not flags["workers_can_push"]:
            return PolicyDecision(False, False, False, ("workers cannot push",))
        if operation in {PUSH_OPERATION, LEGACY_PUSH_OPERATION} and not flags["assistant_can_push"]:
            return PolicyDecision(False, False, False, ("the assistant cannot push",))
        if operation in {"push", "publish", "merge"} and not flags["controller_can_push"]:
            return PolicyDecision(False, False, False, ("controller remote writes disabled by policy",))
        if operation == "publish" and not self.publish_permitted:
            return PolicyDecision(False, False, False, ("the operating profile does not permit publication",))
        human = risk == "CRITICAL" or (risk == "HIGH" and flags["human_approval_high"])
        if operation in {"self_deploy", "history_rewrite", "protected_branch_change"}:
            human = True
        publication = visibility == "public" and flags["require_publication_review"]
        reasons = ["profile permits direct main push; controller still requires explicit rollout support"] if flags["direct_main_push"] else []
        return PolicyDecision(True, human, publication, tuple(reasons))

    def remote_write_refusal(self, operation: str, *, risk: str, visibility: str, shadow: bool) -> str | None:
        """Plain-language reason a remote-write or merge-class operation is not permitted, else None (FR-05).

        The shared ``decide`` verdict first (SHADOW floor, push/publish permissions), then the flags ``decide`` has no verdict for
        (default-branch pushes, public mirror sync, controller self-merge).  Unknown risk and unknown operations are refused.
        """
        decision = self.decide(operation, risk=risk, visibility=visibility, shadow=shadow)
        if not decision.allowed:
            return "; ".join(decision.reasons) or "the policy does not allow this operation"
        flag = _EXTRA_OPERATION_FLAGS.get(operation)
        if flag is not None and not self.flags[flag]:
            return f"the repository's policy profile does not set {flag} to true"
        return None

    def integration_refusal(self, *, risk: str, visibility: str, shadow: bool) -> str | None:
        """Integration gate.  SHADOW integration is an isolated simulation that cannot touch the real branch, so it needs no merge
        authority; any other rollout mode needs the controller to hold both merge permissions (``controller_can_push`` and ``self_merge``)."""
        if shadow:
            return None
        for operation in ("merge", "self_merge"):
            reason = self.remote_write_refusal(operation, risk=risk, visibility=visibility, shadow=False)
            if reason:
                return f"{reason}, so the controller may not merge this work outside SHADOW mode; a human must merge it"
        return None

    def publication_gate_refusal(self, *, risk: str, visibility: str) -> str | None:
        """Local publication approval: the operation is evaluated without the SHADOW floor (approval writes nothing remote and the
        controller never pushes), but the push/publish permissions and the operating profile's publish permission still apply."""
        reason = self.publication_refusal()
        if reason:
            return reason
        reason = self.remote_write_refusal("publish", risk=risk, visibility=visibility, shadow=False)
        if reason:
            return f"{reason}, so this publication approval is refused; choose a profile that permits publication (Admin page, Policies), then plan again"
        return None

    def simulation_refusal(self, *, shadow: bool, integration_strategy: str | None) -> str | None:
        """``simulation_required`` dispatch gate: satisfied in SHADOW (every integration is a simulation) or when the repository's
        integration strategy is 'simulation'; otherwise work is not dispatched."""
        if not self.flags["simulation_required"] or shadow or integration_strategy == "simulation":
            return None
        return (f"the policy profile {self.repository_profile_id!r} requires simulation, which only SHADOW mode or an integration strategy of "
                f"'simulation' provides (this repository's strategy is {integration_strategy!r}); set rollout_mode to SHADOW or change the strategy, then retry")

    def qualification_requirement(self) -> tuple[bool, str]:
        """``require_qualified_dispatch`` and ``min_qualification_kind`` (D-013): (dispatch must be to a qualified capability, weakest kind accepted)."""
        return bool(self.flags.get("require_qualified_dispatch", False)), self.min_qualification_kind

    def parallelism_pool(self, repository_id: str) -> dict[str, Any] | None:
        """``restricted_parallelism``: one slot across every active claim of the repository (an ordinary capacity pool)."""
        if not self.flags["restricted_parallelism"]:
            return None
        pool = {"pool_id": PARALLELISM_POOL_ID, "selector": {"repository": [repository_id]}, "group_by": [], "limit": 1, "unit": "slots", "on_unknown": "refuse"}
        return validate_capacity_policy({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "operating-overlay", "pools": [pool]})["pools"][0]

    def model_review_required(self, risk: str) -> bool:
        """The review requirement flag: a model review (never a no-model mode) for all work.  HIGH and CRITICAL work always stops at a person, whatever a retired flag says."""
        del risk          # kept so every caller still passes the work's risk; no risk class changes the answer
        return bool(self.flags["require_model_review"])

    def human_gate(self, *, risk: str, changed: bool) -> list[str]:
        """Why this result must stop at a human before acceptance; empty means none of the policy's gates applies.

        Changed work always stops (security floor).  CRITICAL always stops, and HIGH stops under ``human_approval_high``.
        ``human_approval`` is about changed results; a NO_CHANGE result is not gated by it alone (recorded explicitly).
        """
        reasons: list[str] = []
        if changed:
            reasons.append("changed work always requires human approval")
            if self.flags["human_approval"]:
                reasons.append("the policy profile requires human approval of every changed result")
        decision = self.decide("integrate", risk=risk, visibility="private")
        if decision.human_approval_required:
            reasons.append("unknown risk class" if risk not in RISK_ORDER else
                           ("CRITICAL work always requires a human" if risk == "CRITICAL" else "the policy profile requires a human for HIGH-risk work"))
        return reasons

    def allowlist_refusal(self, dimensions: Mapping[str, str | None]) -> str | None:
        """Plain-language reason when a claim's provider/model/runtime/machine is not allowed; None when it is."""
        for name in ALLOWLIST_DIMENSIONS:
            if name not in self.allowlists:
                continue
            allowed, value = self.allowlists[name], dimensions.get(name)
            if value is None:
                return (f"the claim's {name} is unknown and the operating profile {self.operating_profile_id or 'security floor'!r} "
                        f"restricts {name} to {', '.join(allowed) or 'nothing'}, so unknown is refused")
            if value not in allowed:
                return (f"the {name} {value!r} is not allowed by the operating profile {self.operating_profile_id or 'security floor'!r} "
                        f"(allowed {name}: {', '.join(allowed) or 'none'})")
        return None

    def limit(self, name: str, current: int) -> int:
        """The smaller of an existing limit and the policy's cap."""
        cap = self.limits.get(name)
        return current if cap is None else min(current, cap)

    def publication_refusal(self) -> str | None:
        if not self.publish_permitted:
            return (f"the operating profile {self.operating_profile_id!r} does not permit publication, so this approval is refused; "
                    "choose a profile that permits it (Admin page, Policies), then plan again")
        return None

    def explain(self) -> list[dict[str, Any]]:
        """Each effective rule with the layer it came from, for ``policy explain``."""
        return [{"rule": name, "value": item["value"], "layer": item["layer"], "meaning": item["meaning"]} for name, item in sorted(self.provenance.items())]


def compose(repository: RepositoryLayer, operating: OperatingProfile | None, floor: SecurityFloor = SECURITY_FLOOR,
            *, review_policy_digest: str | None = None) -> EffectivePolicy:
    """Pure composition of repository profile, operating profile, and security floor (see module docstring)."""
    repo_label = f"repository profile {repository.profile_id!r}"
    over_label = "none" if operating is None else f"operating profile {operating.profile_id!r}"
    notes: dict[str, dict[str, Any]] = {}

    def note(rule: str, value: Any, layer: str, meaning: str) -> None:
        notes[rule] = {"value": value, "layer": layer, "meaning": meaning}

    flags: dict[str, bool] = {}
    for name in PERMISSION_FLAGS:
        base = repository.flags.get(name, False)
        over = None if operating is None else operating.permissions.get(name)
        flags[name] = base and (over is None or over)
        if base and over is False:
            note(name, False, over_label, "permission removed by the operating profile (an overlay can only remove permissions)")
        elif name in repository.flags:
            note(name, flags[name], repo_label, "permission set by the repository profile")
        elif over is True:
            note(name, False, repo_label, "the operating profile cannot grant a permission the repository profile does not")
    for name in REQUIREMENT_FLAGS:
        base = repository.flags.get(name, False)
        over = False if operating is None else operating.requirements.get(name, False)
        flags[name] = base or over
        if over and not base:
            note(name, True, over_label, "requirement added by the operating profile")
        elif base:
            note(name, True, repo_label, "requirement set by the repository profile")
    publish_permitted = True if operating is None else operating.permissions.get("publish", True)
    if not publish_permitted:
        note("publish", False, over_label, "publication refused by the operating profile")

    allowlists: dict[str, tuple[str, ...]] = {}
    for name in ALLOWLIST_DIMENSIONS:
        layers = [(label, values) for label, values in (("security floor", floor.allowlists.get(name)),
                                                        (over_label, None if operating is None else operating.allowlists.get(name)))
                  if values is not None]
        if layers:
            allowed = set(layers[0][1])
            for _label, values in layers[1:]:
                allowed &= set(values)
            allowlists[name] = tuple(sorted(allowed))
            note(f"allowed_{name}", list(allowlists[name]), " and ".join(label for label, _ in layers),
                 "intersection of the layers' allowlists; an empty list denies everything")
    limits: dict[str, int] = {}
    for name in LIMIT_NAMES:
        candidates = [(label, mapping[name]) for label, mapping in (("security floor", floor.limits), (over_label, {} if operating is None else operating.limits)) if name in mapping]
        if candidates:
            label, value = min(candidates, key=lambda item: item[1])
            limits[name] = value
            note(name, value, label, "the smallest limit across layers applies")
    review_mode = _stricter_review(None, None if operating is None else operating.minimum_review_mode)
    if review_mode is not None:
        note("minimum_review_mode", review_mode, over_label, "a review rule weaker than this is raised to it")
    verification = "FULL" if flags["require_full_verification"] or (operating is not None and operating.minimum_verification == "FULL") else "STANDARD"
    if verification == "FULL":
        note("minimum_verification", "FULL", repo_label if repository.flags.get("require_full_verification") else over_label, "the stricter verification depth applies")
    retry = {} if operating is None else {name: dict(rule) for name, rule in operating.retry.items()}
    for name, rule in retry.items():
        note(f"retry.{name}", rule, over_label, "the lower retry count and the more conservative action apply")
    kinds = [(label, kind) for label, kind in ((repo_label, repository.min_qualification_kind), (over_label, None if operating is None else operating.min_qualification_kind)) if kind is not None]
    min_kind = max((kind for _label, kind in kinds), key=QUALIFICATION_KINDS.index, default=DEFAULT_MIN_QUALIFICATION_KIND)
    if kinds:
        note(MIN_KIND_KEY, min_kind, next(label for label, kind in kinds if kind == min_kind), "the strictest minimum qualification kind across layers applies")
    pools = () if operating is None else operating.capacity_pools
    for pool in pools:
        note(f"capacity_pool.{pool['pool_id']}", {"limit": pool["limit"], "unit": pool["unit"]}, over_label, "added to the capacity policy's pools")
    if repository.review_policy is not None:
        note("review_policy", repository.review_policy, repo_label, "review rules come from this review policy")
    for invariant in floor.invariants():
        note(invariant, True, "security floor", "invariant; no layer can switch it off")
    return EffectivePolicy(
        repository_profile_id=repository.profile_id, repository_profile_digest=repository.digest,
        operating_profile_id=None if operating is None else operating.profile_id,
        operating_profile_version=None if operating is None else operating.version,
        operating_profile_digest=None if operating is None else operating.digest,
        security_floor_digest=floor.digest, flags=dict(sorted(flags.items())), review_policy=repository.review_policy,
        minimum_review_mode=review_mode, minimum_verification=verification, allowlists=allowlists, limits=limits,
        retry=retry, capacity_pools=tuple(pools), publish_permitted=publish_permitted, invariants=floor.invariants(),
        provenance=notes, review_policy_digest=review_policy_digest, min_qualification_kind=min_kind,
    )


_COMPOSED: "OrderedDict[tuple[str, str | None, str], EffectivePolicy]" = OrderedDict()
_COMPOSED_LOCK = threading.Lock()
_COMPOSED_LIMIT = 64


def effective_policy_for(policies_body: Mapping[str, Any], profile_name: str | None, floor: SecurityFloor = SECURITY_FLOOR) -> EffectivePolicy:
    """Compose the policy for ``profile_name``; the result is memoised by the policies digest (FR-39).

    The composition is a pure function of the policies body, the profile name, and the security floor, so an
    equal body (any key order) gets the same frozen policy back.  Refusals are never cached: an invalid
    configuration is re-evaluated, and refused, every time.
    """
    try:
        key = (payload_sha256(dict(policies_body)), profile_name, floor.digest)
    except (TypeError, ValueError):
        return _compose_for(policies_body, profile_name, floor)
    with _COMPOSED_LOCK:
        hit = _COMPOSED.get(key)
        if hit is not None:
            _COMPOSED.move_to_end(key)
            return hit
    composed = _compose_for(policies_body, profile_name, floor)
    with _COMPOSED_LOCK:
        _COMPOSED[key] = composed
        while len(_COMPOSED) > _COMPOSED_LIMIT:
            _COMPOSED.popitem(last=False)
    return composed


def _compose_for(policies_body: Mapping[str, Any], profile_name: str | None, floor: SecurityFloor) -> EffectivePolicy:
    layer, operating = resolve_layers(policies_body, profile_name)
    review_digest: str | None = None
    if layer.review_policy is not None:
        # Record which review policy this composition used (FR-38).  An unresolvable reference is recorded as such: the review step
        # re-resolves, fails the same way, and escalates, exactly as before.
        try:
            review_digest = resolve_review_policy(policies_body, profile_name).digest
        except ConfigurationError:
            review_digest = UNRESOLVABLE_REVIEW_POLICY
    return compose(layer, operating, floor, review_policy_digest=review_digest)


def overlay_pools(base_policy: Mapping[str, Any], effective: EffectivePolicy) -> dict[str, Any]:
    """The capacity policy with the operating profile's pools added; an id clash refuses rather than shadows."""
    if not effective.capacity_pools:
        return dict(base_policy)
    taken = {pool["pool_id"] for pool in base_policy["pools"]}
    clash = sorted(taken & {pool["pool_id"] for pool in effective.capacity_pools})
    if clash:
        raise _invalid(f"operating profile {effective.operating_profile_id!r} repeats capacity pool id(s) {clash} already used by the capacity policy.")
    return {**base_policy, "pools": [*base_policy["pools"], *effective.capacity_pools]}


def denied(reason: str) -> OperatingPolicyRefusal:
    return OperatingPolicyRefusal(
        DENIED_CODE,
        f"{DENIED_CODE}: {reason}. No claim was made and nothing was started. "
        "Pick an allowed capability or machine, or change the operating profile (Admin page, Policies).",
    )
