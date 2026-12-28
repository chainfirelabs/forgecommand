from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import ConfigurationError, PolicyBlocked
from .legacy_translation import LEGACY_PUSH_OPERATION, PUSH_OPERATION, conflict_words, neutral_flags


RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    human_approval_required: bool
    publication_review_required: bool
    reasons: tuple[str, ...]


class PolicyEngine:
    def __init__(self, body: dict[str, Any]):
        if body.get("schema_version") != "1.0":
            raise ConfigurationError("unsupported policy schema_version")
        self.version = str(body.get("version", "unknown"))
        self.profiles = body.get("profiles", {})

    def profile(self, name: str) -> dict[str, Any]:
        try:
            value = self.profiles[name]
        except KeyError as exc:
            raise PolicyBlocked(f"unknown policy profile: {name}") from exc
        if not isinstance(value, dict):
            raise PolicyBlocked(f"invalid policy profile: {name}")
        return value

    def evaluate(self, name: str, *, operation: str, risk: str, visibility: str) -> PolicyDecision:
        raw = self.profile(name)
        profile, conflicts = neutral_flags(raw)
        if conflicts:
            raise PolicyBlocked(f"policy profile {name}: {conflict_words(conflicts)}")
        reasons: list[str] = []
        if risk not in RISK_ORDER:
            return PolicyDecision(False, True, False, (f"unknown risk class {risk}",))
        if operation == "worker_push" and not profile.get("workers_can_push", False):
            return PolicyDecision(False, False, False, ("workers cannot push",))
        if operation in {PUSH_OPERATION, LEGACY_PUSH_OPERATION} and not profile.get("assistant_can_push", False):
            return PolicyDecision(False, False, False, ("the assistant cannot push",))
        if operation in {"push", "publish", "merge"} and not profile.get("controller_can_push", False):
            return PolicyDecision(False, False, False, ("controller remote writes disabled by policy",))
        human = risk == "CRITICAL" or (risk == "HIGH" and profile.get("human_approval_high", False))
        if operation in {"self_deploy", "history_rewrite", "protected_branch_change"}:
            human = True
        publication = visibility == "public" and profile.get("require_publication_review", False)
        if profile.get("direct_main_push", False):
            reasons.append("profile permits direct main push; controller still requires explicit rollout support")
        return PolicyDecision(True, human, publication, tuple(reasons))


def classify_risk(paths: list[str], objective: str) -> str:
    text = " ".join(paths + [objective]).lower()
    critical = ("credential", "secret", "production infrastructure", "history rewrite", "self-update")
    high = ("auth", "security", "migration", "ci/", ".github/workflows", "controller", "policy")
    if any(word in text for word in critical):
        return "CRITICAL"
    if any(word in text for word in high):
        return "HIGH"
    if paths and all(path.startswith(("docs/", "tests/")) or path.endswith(".md") for path in paths):
        return "LOW"
    return "MEDIUM"

