"""Versioned review policy: which review a change gets, and what makes a reviewer independent.

Pure and provider-neutral.  A policy is a list of rules; the first rule whose
match fits the change (risk, size, task kind, repository) chooses one of four
modes and a reviewer requirement.  An absent policy translates to the legacy
default, which reproduces the pre-Stage-10 router behaviour exactly.

Modes
-----
``SAME_MODEL_INDEPENDENT``  a fresh reviewer session that is distinct from the
                            executor's runner and session and sees only the
                            bounded review evidence packet (no worker transcript).
``CROSS_MODEL``             a reviewer whose provider *and* served model differ
                            from the executor's, with differing artifact or
                            catalog digests where both are known.  An endpoint
                            ID or label alone never counts.  Unknown identity
                            fields fail closed.
``DETERMINISTIC_ONLY``      no model reviewer; verified deterministic evidence
                            only, then a human.
``NO_MODEL_REVIEW``         LOW risk, small, profile-permitted, checks passing;
                            then a human.

No mode bypasses human approval for changed work.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Mapping

from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConfigurationError
from .capabilities import is_known_tier, normalize_tier

POLICY_SCHEMA_VERSION = "1.0"
MODES = ("SAME_MODEL_INDEPENDENT", "CROSS_MODEL", "DETERMINISTIC_ONLY", "NO_MODEL_REVIEW")
MODEL_MODES = ("SAME_MODEL_INDEPENDENT", "CROSS_MODEL")
NO_MODEL_MODES = ("DETERMINISTIC_ONLY", "NO_MODEL_REVIEW")
# Weakest to strongest.  NO_MODEL_REVIEW needs an explicit permission to skip a model, so it is the weakest.
MODE_STRICTNESS = {"NO_MODEL_REVIEW": 0, "DETERMINISTIC_ONLY": 1, "SAME_MODEL_INDEPENDENT": 2, "CROSS_MODEL": 3}
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
ON_UNAVAILABLE = "ESCALATE_HUMAN"
LEGACY_COMPAT = "legacy-identity-string"
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MATCH_FIELDS = frozenset({"risk", "task_kinds", "repositories", "max_changed_files", "max_changed_bytes"})
_RULE_FIELDS = frozenset({"rule_id", "match", "mode", "reviewer", "on_unavailable"})
_REVIEWER_FIELDS = frozenset({"role", "min_tier", "independence"})
_INDEPENDENCE = {"SAME_MODEL_INDEPENDENT": "SESSION", "CROSS_MODEL": "MODEL"}
MAX_RULES = 32
MAX_LIST = 64
# The only keys a reviewer may be given: the controller-built, bounded evidence packet.
EVIDENCE_PACKET_KEYS = frozenset({"base_sha", "candidate_sha", "changed_files", "checks", "candidate_diff"})
MAX_EVIDENCE_BYTES = 262_144
# The evidence packet is built and bounded by the controller itself (a diff preview of at most Controller.MAX_REVIEW_DIFF_PREVIEW_BYTES, at most
# MAX_EVIDENCE_BYTES in all), so it is serialized with these string/list bounds instead of the 4,096-character, 64-item bounds that guard
# environment, fleet, and qualification contracts.  The contract bounds are unchanged; depth, keys, and the total byte bound still apply.
MAX_EVIDENCE_TEXT = 16_384
MAX_EVIDENCE_ITEMS = 1_024


def canonical_evidence_bytes(value: Any) -> bytes:
    """Canonical JSON of review evidence (or of a request carrying it), under the evidence bounds above."""
    return canonical_json_bytes(value, max_text=MAX_EVIDENCE_TEXT, max_items=MAX_EVIDENCE_ITEMS)


def _bad(message: str) -> ConfigurationError:
    return ConfigurationError(f"review policy: {message}")


@dataclass(frozen=True)
class ReviewRule:
    rule_id: str
    risks: tuple[str, ...] | None
    task_kinds: tuple[str, ...] | None
    repositories: tuple[str, ...] | None
    max_files: int | None
    max_bytes: int | None
    mode: str
    min_tier: str | None
    independence: str | None
    on_unavailable: str
    compat: str | None = None

    def matches(self, *, risk: str, task_kind: str | None, repository_id: str, files: int | None, size_bytes: int | None) -> bool:
        if self.risks is not None and risk not in self.risks:
            return False
        if self.task_kinds is not None and task_kind not in self.task_kinds:
            return False
        if self.repositories is not None and repository_id not in self.repositories:
            return False
        # An unknown size can never satisfy a size bound.
        if self.max_files is not None and (files is None or files > self.max_files):
            return False
        if self.max_bytes is not None and (size_bytes is None or size_bytes > self.max_bytes):
            return False
        return True


@dataclass(frozen=True)
class ReviewPolicy:
    policy_id: str
    version: str
    rules: tuple[ReviewRule, ...]
    digest: str
    source: str  # "FILE" or "LEGACY_DEFAULT"

    def select_rule(self, **change: Any) -> ReviewRule | None:
        return next((rule for rule in self.rules if rule.matches(**change)), None)


def _string_list(value: Any, label: str, *, allowed: tuple[str, ...] | None = None) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or len(value) > MAX_LIST or any(not isinstance(item, str) or not item or len(item) > 256 for item in value) or len(set(value)) != len(value):
        raise _bad(f"{label} must be a non-empty list of unique bounded strings")
    if allowed is not None and not set(value) <= set(allowed):
        raise _bad(f"{label} contains an unsupported value")
    return tuple(value)


def _positive(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10**9:
        raise _bad(f"{label} must be a positive integer")
    return value


def parse_rule(raw: Any, *, allow_compat: bool = False) -> ReviewRule:
    fields = _RULE_FIELDS | ({"compat"} if allow_compat and isinstance(raw, dict) and "compat" in raw else set())
    if not isinstance(raw, dict) or set(raw) != fields:
        raise _bad(f"each rule needs exactly {sorted(_RULE_FIELDS)}")
    rule_id = raw["rule_id"]
    if not isinstance(rule_id, str) or not _ID.fullmatch(rule_id):
        raise _bad("rule_id must be a stable identifier")
    match = raw["match"]
    if not isinstance(match, dict) or not set(match) <= _MATCH_FIELDS:
        raise _bad(f"rule {rule_id!r} match may only use {sorted(_MATCH_FIELDS)}")
    risks = _string_list(match["risk"], "match.risk", allowed=RISKS) if "risk" in match else None
    kinds = _string_list(match["task_kinds"], "match.task_kinds") if "task_kinds" in match else None
    repositories = _string_list(match["repositories"], "match.repositories") if "repositories" in match else None
    max_files = _positive(match["max_changed_files"], "match.max_changed_files") if "max_changed_files" in match else None
    max_bytes = _positive(match["max_changed_bytes"], "match.max_changed_bytes") if "max_changed_bytes" in match else None
    mode = raw["mode"]
    if mode not in MODES:
        raise _bad(f"rule {rule_id!r} mode must be one of {list(MODES)}")
    if raw["on_unavailable"] != ON_UNAVAILABLE:
        raise _bad(f"rule {rule_id!r} on_unavailable must be {ON_UNAVAILABLE}")
    reviewer = raw["reviewer"]
    min_tier = independence = None
    if mode in MODEL_MODES:
        if not isinstance(reviewer, dict) or set(reviewer) != _REVIEWER_FIELDS or reviewer["role"] != "review":
            raise _bad(f"rule {rule_id!r} needs a reviewer with exactly {sorted(_REVIEWER_FIELDS)} and role 'review'")
        min_tier, independence = reviewer["min_tier"], reviewer["independence"]
        if min_tier is not None:
            if not is_known_tier(min_tier):
                raise _bad(f"rule {rule_id!r} min_tier is unsupported; use basic, standard or advanced")
            min_tier = normalize_tier(min_tier)  # an old policy file's spelling reads as its current name; the file's digest is unchanged
        if independence != _INDEPENDENCE[mode]:
            raise _bad(f"rule {rule_id!r} mode {mode} requires reviewer independence {_INDEPENDENCE[mode]}")
    else:
        if reviewer is not None:
            raise _bad(f"rule {rule_id!r} mode {mode} must not name a reviewer")
        # Modes without a model may match only low or medium risk.  No model reviews HIGH or CRITICAL work either: ``review_rules.review_decision`` sends it to a person before any rule is read.
        if risks is None or not set(risks) <= ({"LOW"} if mode == "NO_MODEL_REVIEW" else {"LOW", "MEDIUM"}):
            raise _bad(f"rule {rule_id!r} mode {mode} may only match " + ("LOW risk" if mode == "NO_MODEL_REVIEW" else "LOW or MEDIUM risk"))
        if mode == "NO_MODEL_REVIEW" and (max_files is None or max_bytes is None):
            raise _bad(f"rule {rule_id!r} mode NO_MODEL_REVIEW must set max_changed_files and max_changed_bytes")
    compat = raw.get("compat")
    if compat is not None and (not allow_compat or compat != LEGACY_COMPAT):
        raise _bad("compat is reserved for the legacy default policy")
    return ReviewRule(rule_id, risks, kinds, repositories, max_files, max_bytes, mode, min_tier, independence, ON_UNAVAILABLE, compat)


def parse_policy(value: Any, *, allow_compat: bool = False, source: str = "FILE") -> ReviewPolicy:
    fields = {"schema_version", "policy_id", "version", "rules"}
    if not isinstance(value, dict) or set(value) != fields:
        raise _bad(f"a policy needs exactly {sorted(fields)}")
    if value["schema_version"] != POLICY_SCHEMA_VERSION:
        raise _bad(f"schema_version must be {POLICY_SCHEMA_VERSION!r}")
    if not isinstance(value["policy_id"], str) or not _ID.fullmatch(value["policy_id"]) or not isinstance(value["version"], str) or not value["version"] or len(value["version"]) > 64:
        raise _bad("policy_id must be a stable identifier and version bounded text")
    rules_raw = value["rules"]
    if not isinstance(rules_raw, list) or not rules_raw or len(rules_raw) > MAX_RULES:
        raise _bad(f"rules must be a list of 1..{MAX_RULES} rules")
    rules = tuple(parse_rule(item, allow_compat=allow_compat) for item in rules_raw)
    if len({rule.rule_id for rule in rules}) != len(rules):
        raise _bad("rule_id values must be unique")
    return ReviewPolicy(value["policy_id"], value["version"], rules, payload_sha256(value), source)


def legacy_review_policy() -> ReviewPolicy:
    """The policy an absent configuration translates to: today's primary-then-local routing for LOW/MEDIUM."""
    return parse_policy({
        "schema_version": POLICY_SCHEMA_VERSION, "policy_id": "legacy-default", "version": "1",
        "rules": [{"rule_id": "legacy-default", "match": {"risk": ["LOW", "MEDIUM"]}, "mode": "CROSS_MODEL",
                   "reviewer": {"role": "review", "min_tier": None, "independence": "MODEL"},
                   "on_unavailable": ON_UNAVAILABLE, "compat": LEGACY_COMPAT}],
    }, allow_compat=True, source="LEGACY_DEFAULT")


def resolve_policy(policies_body: Mapping[str, Any], profile_name: str | None) -> ReviewPolicy:
    """The policy a repository's policy profile references, else the legacy default."""
    profile = (policies_body.get("profiles") or {}).get(profile_name) if profile_name else None
    reference = profile.get("review_policy") if isinstance(profile, dict) else None
    if reference is None:
        return legacy_review_policy()
    catalog = policies_body.get("review_policies")
    if not isinstance(catalog, dict) or reference not in catalog:
        raise _bad(f"policy profile {profile_name!r} references unknown review policy {reference!r}")
    policy = parse_policy(catalog[reference])
    if policy.policy_id != reference:
        raise _bad(f"review policy key {reference!r} must equal its policy_id")
    return policy


def profile_permits_no_model_review(policies_body: Mapping[str, Any], profile_name: str | None) -> bool:
    profile = (policies_body.get("profiles") or {}).get(profile_name) if profile_name else None
    return isinstance(profile, dict) and profile.get("allow_no_model_review") is True


def apply_mode_floor(rule: ReviewRule, minimum_mode: str | None) -> ReviewRule:
    """The stricter of a rule and an operating profile's minimum review mode (never weaker than the rule).

    A raised rule drops any legacy-compat marker, so the stronger independence
    basis is proven for real; ``+floor`` on the rule id records that the profile
    raised it.  Modes order NO_MODEL_REVIEW < DETERMINISTIC_ONLY <
    SAME_MODEL_INDEPENDENT < CROSS_MODEL.
    """
    order = MODE_STRICTNESS
    if minimum_mode is None:
        return rule
    if minimum_mode not in order:
        raise _bad(f"unknown minimum review mode {minimum_mode!r}")
    if order[rule.mode] >= order[minimum_mode]:
        return rule
    return ReviewRule(
        f"{rule.rule_id}+floor", rule.risks, rule.task_kinds, rule.repositories, rule.max_files, rule.max_bytes, minimum_mode,
        rule.min_tier if minimum_mode in MODEL_MODES else None, _INDEPENDENCE.get(minimum_mode), ON_UNAVAILABLE, None,
    )


# ---------------------------------------------------------------- independence
def normalize_model_name(value: str | None) -> str | None:
    """A model name as independence compares it: NFKC, whitespace-trimmed, case-folded, namespace removed (FR-25).

    ``host-a/example-model-27b``, ``Example-Model-27B`` and ``example-model-27b`` are one model; a namespace prefix is routing
    information (which server hosts it), not a different model.
    """
    if not isinstance(value, str):
        return None
    text = unicodedata.normalize("NFKC", value).strip().casefold()
    text = text.rsplit("/", 1)[-1].strip()
    return text or None


def normalize_provider(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    text = unicodedata.normalize("NFKC", value).strip().casefold()
    return text or None


def same_model_identity_text(left: str | None, right: str | None) -> bool:
    """True when two bare identity strings (``namespace/model``) name the same model after normalization."""
    first, second = normalize_model_name(left), normalize_model_name(right)
    return first is not None and first == second


@dataclass(frozen=True)
class ModelFacts:
    provider: str | None
    served_model_id: str | None
    catalog_digest: str | None = None
    artifact_digest: str | None = None

    @property
    def known(self) -> bool:
        return bool(normalize_provider(self.provider)) and bool(normalize_model_name(self.served_model_id))

    def identity_digest(self) -> str | None:
        """Digest of the model itself: provider and served model, never an endpoint ID or label."""
        return payload_sha256({"provider": self.provider, "served_model_id": self.served_model_id}) if self.known else None

    def normalized_identity_digest(self) -> str | None:
        """The digest independence compares: normalized provider and model name, so spelling cannot make one model two."""
        if not self.known:
            return None
        return payload_sha256({"provider": normalize_provider(self.provider), "served_model_id": normalize_model_name(self.served_model_id)})


def check_model_independence(executor: ModelFacts | None, reviewer: ModelFacts | None) -> tuple[bool, str]:
    """CROSS_MODEL: different provider+served model, and different catalog/artifact digests where both are known."""
    if executor is None or reviewer is None or not executor.known or not reviewer.known:
        return False, "the executor or reviewer provider and served model are not both known, so independence cannot be proven"
    if executor.normalized_identity_digest() == reviewer.normalized_identity_digest():
        return False, "the reviewer serves the same provider and model as the executor; a different endpoint ID does not make it independent (nor does a different namespace, case, or spelling of the model name)"
    for name in ("catalog_digest", "artifact_digest"):
        left, right = getattr(executor, name), getattr(reviewer, name)
        if left is not None and right is not None and left == right:
            return False, f"the reviewer and executor share the same {name.replace('_', ' ')}"
    return True, "provider and served model differ"


def check_session_independence(reviewer_session: str | None, executor_sessions: tuple[str, ...]) -> tuple[bool, str]:
    """SAME_MODEL_INDEPENDENT: a fresh reviewer session distinct from every executor runner and session."""
    if not isinstance(reviewer_session, str) or not reviewer_session:
        return False, "the reviewer has no fresh session identity"
    if reviewer_session in set(executor_sessions):
        return False, "the reviewer session equals an executor runner or session"
    return True, "fresh reviewer session distinct from the executor's"


def validate_review_packet(evidence: Mapping[str, Any]) -> None:
    """A reviewer sees only the bounded controller evidence packet; anything else (a transcript) is refused."""
    if not isinstance(evidence, Mapping) or not set(evidence) <= EVIDENCE_PACKET_KEYS or "candidate_sha" not in evidence:
        extra = sorted(set(evidence) - EVIDENCE_PACKET_KEYS) if isinstance(evidence, Mapping) else ["<not an object>"]
        raise ConfigurationError(f"review evidence packet may only contain the bounded controller evidence; unexpected: {extra}")
    if len(canonical_evidence_bytes(dict(evidence))) > MAX_EVIDENCE_BYTES:
        raise ConfigurationError("review evidence packet exceeds its bound")


def session_id_for(request_digest: str, basis: str) -> str:
    """A reviewer session ID derived from the request, so a retry is the same session and never an executor's."""
    return "review-session-" + hashlib.sha256((request_digest + "\x00" + basis).encode()).hexdigest()[:40]
