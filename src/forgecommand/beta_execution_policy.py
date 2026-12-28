"""Fixed, data-driven routing rules for the installed stack.

The policy deliberately chooses only a named execution profile.  Capability
selection, capacity claims, retries, state transitions, and acceptance remain
controller-owned mechanisms.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ConfigurationError
from .legacy_translation import legacy_routing


PROFILE_PATH = Path("config/deployment-profiles/beta-2.0-local.json")


@dataclass(frozen=True)
class ExecutionProfile:
    profile_id: str
    executor: str
    task_types: tuple[str, ...]
    model_roles: tuple[str, ...]
    mechanical_retry_limit: int
    escalation: str

    def accepts(self, task_type: str, model_role: str) -> bool:
        return task_type in self.task_types and model_role in self.model_roles


class BetaExecutionPolicy:
    """Strict policy for the single installed local-model stack."""

    def __init__(self, *, policy_id: str, profiles: tuple[ExecutionProfile, ...], failure_routing: dict[str, Any]):
        self.policy_id = policy_id
        self.profiles = profiles
        self.failure_routing = failure_routing

    @classmethod
    def from_root(cls, root: str | Path) -> "BetaExecutionPolicy":
        path = Path(root).expanduser().resolve() / PROFILE_PATH
        try:
            try:
                text = path.read_text(encoding="utf-8")
            except FileNotFoundError:
                # A root made another way (a restore, a seeded folder) may lack the file: the policy shipped with the program is the same text setup writes.
                from importlib.resources import files
                text = files("forgecommand").joinpath("data", "beta-2.0-execution-policy.json").read_text(encoding="utf-8")
            body = json.loads(text)
            policy = body["execution_policy"]
            raw_profiles = policy["profiles"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ConfigurationError(f"The execution policy in {path} cannot be read or is malformed. Restore it from a backup, or remove it (the policy shipped with ForgeCommand "
                                     "is then used) and run `forgecommand setup wizard` to write it again.") from exc
        if policy.get("schema_version") != "1.0" or not isinstance(policy.get("policy_id"), str):
            raise ConfigurationError("unsupported execution policy")
        if not isinstance(raw_profiles, list):
            raise ConfigurationError("execution profiles must be a list")
        profiles: list[ExecutionProfile] = []
        for raw in raw_profiles:
            if not isinstance(raw, dict):
                raise ConfigurationError("execution profile must be an object")
            try:
                profile = ExecutionProfile(
                    profile_id=str(raw["profile_id"]), executor=str(raw["executor"]),
                    task_types=tuple(raw["task_types"]), model_roles=tuple(raw["model_roles"]),
                    mechanical_retry_limit=int(raw["mechanical_retry_limit"]),
                    escalation=str(raw["escalation"]),
                )
            except (KeyError, TypeError, ValueError, OverflowError) as exc:
                raise ConfigurationError("execution profile is malformed") from exc
            if (not profile.profile_id or profile.executor not in {"local_qwen", "external_codex"}
                    or profile.mechanical_retry_limit not in {0, 1}
                    or any(not isinstance(item, str) or not item for item in profile.task_types + profile.model_roles)):
                raise ConfigurationError("execution profile is invalid")
            profiles.append(profile)
        expected = {
            "qwen-routine-change", "qwen-investigation", "qwen-tests",
            "qwen-documentation", "qwen-bounded-repair", "codex-review-required",
        }
        if {item.profile_id for item in profiles} != expected or len(profiles) != len(expected):
            raise ConfigurationError("execution profiles are incomplete or duplicated")
        routing = policy.get("failure_routing")
        if not isinstance(routing, dict):
            raise ConfigurationError("failure routing is malformed")
        return cls(policy_id=policy["policy_id"], profiles=tuple(profiles), failure_routing=routing)

    def execution_profile_for(self, task_type: str, model_role: str) -> ExecutionProfile:
        matches = [profile for profile in self.profiles if profile.accepts(task_type, model_role)]
        if len(matches) != 1:
            raise ConfigurationError(
                "The execution policy has no unambiguous local execution profile for "
                f"task_type={task_type!r}, model_role={model_role!r}"
            )
        profile = matches[0]
        if profile.executor != "local_qwen":
            raise ConfigurationError(f"external {legacy_routing().label} profiles are review gates, not dispatchable plan nodes")
        return profile

    def repeated_deterministic_failure_escalation(self) -> str:
        route = self.failure_routing.get("FAILED_DETERMINISTIC_CHECK", {})
        if not isinstance(route, dict) or route.get("repeated_failure") != "codex-terra-or-human":
            raise ConfigurationError("deterministic failure escalation is malformed")
        return "codex-terra-or-human"
