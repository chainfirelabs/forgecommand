from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Mapping

from .errors import ConfigurationError
from .machines import LOCAL_MACHINE_ID, MachineSnapshot, machine_exclusion_reasons, machine_requirement
from .policy import RISK_ORDER


CAPABILITY_SCHEMA_VERSION = "1.0"
KNOWN_AVAILABILITY = {"AVAILABLE", "DEGRADED", "UNAVAILABLE", "UNKNOWN"}
# Capability tiers: one canonical vocabulary, in ascending order.  Meaning: basic = routine implementation, tests and
# documentation; standard = analysis, diagnosis, planning and review; advanced = bounded repair and complex implementation.
TIER_ORDER = {"basic": 0, "standard": 1, "advanced": 2}
LOWEST_TIER = "basic"
DEFAULT_TIER = "advanced"
# Legacy aliases, accepted on read only.  Immutable records (Fleet manifests, qualification records, activation events, plan
# nodes) and old configuration files were written with the first spelling; they are never rewritten, and every comparison
# goes through normalize_tier so an old record and a new configuration agree.
_LEGACY_TIER_ALIASES = {"luna": "basic", "sol": "standard", "terra": "advanced"}
LEGACY_TIER_ALIASES = dict(_LEGACY_TIER_ALIASES)


def is_known_tier(value: Any) -> bool:
    """True for a canonical tier name or a legacy alias; anything else (including a non-string) is unknown."""
    return isinstance(value, str) and (value in TIER_ORDER or value in _LEGACY_TIER_ALIASES)


def is_legacy_tier(value: Any) -> bool:
    return isinstance(value, str) and value in _LEGACY_TIER_ALIASES


def normalize_tier(value: Any) -> str:
    """The canonical tier name for ``value``; an unknown tier fails closed."""
    if isinstance(value, str):
        if value in TIER_ORDER:
            return value
        if value in _LEGACY_TIER_ALIASES:
            return _LEGACY_TIER_ALIASES[value]
    raise ConfigurationError("unknown capability tier; use basic, standard or advanced")


def tier_rank(value: Any) -> int:
    """Scheduler rank of ``value`` (new or legacy spelling); an unknown tier fails closed."""
    return TIER_ORDER[normalize_tier(value)]


def tier_in(value: Any, tiers: Iterable[str]) -> bool:
    """True when ``value`` (new or legacy spelling) is a known tier that is one of ``tiers`` (compared canonically)."""
    return is_known_tier(value) and normalize_tier(value) in {normalize_tier(item) for item in tiers}


def normalize_requirement_tier(requirement: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of a stored capability requirement with a known ``minimum_tier`` spelled canonically, for comparison only.

    The stored bytes and any digest over them are never changed; an unknown or missing tier is left as found so a comparison fails.
    """
    result = dict(requirement)
    if is_known_tier(result.get("minimum_tier")):
        result["minimum_tier"] = normalize_tier(result["minimum_tier"])
    return result


def _timestamp(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise ConfigurationError(f"invalid capability timestamp: {value!r}") from exc
    if result.tzinfo is None:
        raise ConfigurationError("capability timestamps must include a timezone")
    return result


@dataclass(frozen=True)
class WorkerCapability:
    capability_id: str
    runtime_adapter: str
    model_identity: str
    model_roles: tuple[str, ...]
    availability: str
    dispatchable: bool
    slot_count: int
    context_capacity: int | None
    tool_permissions: tuple[str, ...]
    repository_access: tuple[str, ...]
    max_risk: str
    current_load: int
    cost_rank: int
    reliability_successes: int
    reliability_failures: int
    observed_at: str
    stale_after: str
    evidence: dict[str, Any]
    capability_tier: str = DEFAULT_TIER
    schema_version: str = CAPABILITY_SCHEMA_VERSION
    machine_id: str = LOCAL_MACHINE_ID

    def __post_init__(self) -> None:
        # A legacy spelling is read as its canonical name; an unknown value is kept and refused by validate().
        if is_known_tier(self.capability_tier):
            object.__setattr__(self, "capability_tier", normalize_tier(self.capability_tier))

    @classmethod
    def from_row(cls, row: Any) -> "WorkerCapability":
        return cls(
            capability_id=row["capability_id"],
            runtime_adapter=row["runtime_adapter"],
            model_identity=row["model_identity"],
            model_roles=tuple(json.loads(row["model_roles_json"])),
            availability=row["availability"],
            dispatchable=bool(row["dispatchable"]),
            slot_count=int(row["slot_count"]),
            context_capacity=row["context_capacity"],
            tool_permissions=tuple(json.loads(row["tool_permissions_json"])),
            repository_access=tuple(json.loads(row["repository_access_json"])),
            max_risk=row["max_risk"],
            current_load=int(row["current_load"]),
            cost_rank=int(row["cost_rank"]),
            reliability_successes=int(row["reliability_successes"]),
            reliability_failures=int(row["reliability_failures"]),
            observed_at=row["observed_at"],
            stale_after=row["stale_after"],
            evidence=json.loads(row["evidence_json"]),
            capability_tier=(row["capability_tier"] if "capability_tier" in row.keys() else DEFAULT_TIER),
            schema_version=row["schema_version"],
            machine_id=(row["machine_id"] if "machine_id" in row.keys() else LOCAL_MACHINE_ID),
        )

    def validate(self) -> None:
        if self.schema_version != CAPABILITY_SCHEMA_VERSION:
            raise ConfigurationError("unsupported worker capability schema_version")
        if self.availability not in KNOWN_AVAILABILITY:
            raise ConfigurationError(f"unknown capability availability: {self.availability}")
        if self.max_risk not in RISK_ORDER:
            raise ConfigurationError(f"unknown capability max_risk: {self.max_risk}")
        if self.capability_tier not in TIER_ORDER:
            raise ConfigurationError("unknown capability tier; use basic, standard or advanced")
        if not self.machine_id:
            raise ConfigurationError("capability machine_id must be non-empty")
        if min(self.slot_count, self.current_load, self.cost_rank) < 0:
            raise ConfigurationError("capability counts must be non-negative")
        if self.context_capacity is not None and self.context_capacity < 1:
            raise ConfigurationError("context_capacity must be positive or null")
        _timestamp(self.observed_at)
        _timestamp(self.stale_after)

    @property
    def reliability_score(self) -> float:
        total = self.reliability_successes + self.reliability_failures
        return (self.reliability_successes + 1) / (total + 2)


@dataclass(frozen=True)
class CapabilityRequirement:
    repository_id: str
    model_role: str
    required_tools: tuple[str, ...]
    minimum_context: int
    risk_class: str
    slots: int = 1
    minimum_tier: str = LOWEST_TIER
    # Optional machine constraints.  Defaults accept any machine, and a
    # requirement without them serializes exactly as before.
    minimum_trust: str = "untrusted"
    network_zones: tuple[str, ...] = ()
    egress_policies: tuple[str, ...] = ()
    toolchains: tuple[str, ...] = ()
    credential_profile: str | None = None
    # Optional quantity demand counted by capacity pools of the matching unit.
    # Defaults to zero and is omitted from serialization when zero.
    cpu_demand: int = 0
    memory_demand_mib: int = 0
    gpu_demand: int = 0

    def __post_init__(self) -> None:
        # Requirements read from old plan nodes may carry a legacy spelling; an unknown tier is kept and excluded by the matcher.
        if is_known_tier(self.minimum_tier):
            object.__setattr__(self, "minimum_tier", normalize_tier(self.minimum_tier))

    def capacity_demand(self) -> dict[str, int]:
        return {"cpu": self.cpu_demand, "memory": self.memory_demand_mib, "gpu": self.gpu_demand}

    def to_object(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "repository_id": self.repository_id,
            "model_role": self.model_role,
            "required_tools": list(self.required_tools),
            "minimum_context": self.minimum_context,
            "risk_class": self.risk_class,
            "slots": self.slots,
            "minimum_tier": self.minimum_tier,
        }
        constraints = self.machine_constraints()
        if constraints:
            body["machine"] = {key: (list(value) if isinstance(value, tuple) else value) for key, value in constraints.items()}
        if self.cpu_demand or self.memory_demand_mib or self.gpu_demand:
            body["demand"] = {"cpu": self.cpu_demand, "memory": self.memory_demand_mib, "gpu": self.gpu_demand}
        return body

    def machine_constraints(self) -> dict[str, Any]:
        """Only the non-default machine constraints, as MachineRequirement keyword arguments."""
        found: dict[str, Any] = {}
        if self.minimum_trust != "untrusted":
            found["minimum_trust"] = self.minimum_trust
        for name in ("network_zones", "egress_policies", "toolchains"):
            if getattr(self, name):
                found[name] = tuple(getattr(self, name))
        if self.credential_profile is not None:
            found["credential_profile"] = self.credential_profile
        return found

    @classmethod
    def from_body(cls, body: Mapping[str, Any]) -> "CapabilityRequirement":
        machine = body.get("machine") or {}
        if not isinstance(machine, Mapping) or set(machine) - {"minimum_trust", "network_zones", "egress_policies", "toolchains", "credential_profile"}:
            raise ConfigurationError("capability requirement machine constraints are malformed")
        demand = body.get("demand") or {}
        if (
            not isinstance(demand, Mapping) or set(demand) - {"cpu", "memory", "gpu"}
            or any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in demand.values())
        ):
            raise ConfigurationError("capability requirement demand is malformed")
        return cls(
            repository_id=body["repository_id"], model_role=body["model_role"],
            required_tools=tuple(body["required_tools"]), minimum_context=int(body["minimum_context"]),
            risk_class=body["risk_class"], slots=int(body.get("slots", 1)),
            minimum_tier=str(body.get("minimum_tier", LOWEST_TIER)),
            minimum_trust=str(machine.get("minimum_trust", "untrusted")),
            network_zones=tuple(machine.get("network_zones", ())), egress_policies=tuple(machine.get("egress_policies", ())),
            toolchains=tuple(machine.get("toolchains", ())), credential_profile=machine.get("credential_profile"),
            cpu_demand=int(demand.get("cpu", 0)), memory_demand_mib=int(demand.get("memory", 0)), gpu_demand=int(demand.get("gpu", 0)),
        )


@dataclass(frozen=True)
class CapabilitySelection:
    selected: WorkerCapability | None
    exclusions: dict[str, tuple[str, ...]]


def _exclusion_reasons(
    capability: WorkerCapability, requirement: CapabilityRequirement, now: datetime,
    machines: Mapping[str, MachineSnapshot] | None = None,
) -> tuple[str, ...]:
    capability.validate()
    reasons: list[str] = []
    if capability.machine_id != LOCAL_MACHINE_ID:
        # A capability on a machine the caller did not resolve is unknown and
        # therefore ineligible; local capabilities need no machine evidence.
        reasons.extend(machine_exclusion_reasons(
            (machines or {}).get(capability.machine_id),
            machine_requirement(
                repository_id=requirement.repository_id, runtime_adapter_id=capability.runtime_adapter,
                slots=requirement.slots, **requirement.machine_constraints(),
            ),
            now,
        ))
    if capability.availability != "AVAILABLE":
        reasons.append(f"availability={capability.availability}")
    if not capability.dispatchable:
        reasons.append("not_dispatchable")
    if _timestamp(capability.stale_after) <= now:
        reasons.append("stale")
    if capability.current_load + requirement.slots > capability.slot_count:
        reasons.append("capacity_exhausted")
    if capability.context_capacity is None or capability.context_capacity < requirement.minimum_context:
        reasons.append("context_too_small_or_unknown")
    if requirement.model_role not in capability.model_roles:
        reasons.append("model_role_mismatch")
    if requirement.minimum_tier not in TIER_ORDER:  # already canonical when known (see __post_init__)
        reasons.append("unknown_required_tier")
    elif TIER_ORDER[capability.capability_tier] < TIER_ORDER[requirement.minimum_tier]:
        reasons.append("tier_below_required")
    missing_tools = sorted(set(requirement.required_tools) - set(capability.tool_permissions))
    if missing_tools:
        reasons.append("missing_tools:" + ",".join(missing_tools))
    if "*" not in capability.repository_access and requirement.repository_id not in capability.repository_access:
        reasons.append("repository_access_denied")
    if requirement.risk_class not in RISK_ORDER:
        reasons.append("unknown_required_risk")
    elif RISK_ORDER[requirement.risk_class] > RISK_ORDER[capability.max_risk]:
        reasons.append("risk_exceeds_capability")
    return tuple(reasons)


@dataclass(frozen=True)
class RiskShortfall:
    """No active capability offering ``role`` takes work at ``risk``: ``offered`` are (capability id, max risk) of those that offer the role; ``highest`` is the highest risk they take."""
    role: str
    risk: str
    offered: tuple[tuple[str, str], ...]
    highest: str


def risk_shortfall(capabilities: Iterable[WorkerCapability], roles: Iterable[str], risk: str) -> RiskShortfall | None:
    """HO-RUN-12: the first role of a plan that some active capability offers but none of them takes at ``risk``, else ``None``.

    Only capabilities that can take work now (available or degraded, and dispatchable) count.  A role no active capability offers is a different
    problem (the dispatch status names it), so it gives ``None`` here, as does an unknown risk."""
    if risk not in RISK_ORDER:
        return None
    active = [item for item in capabilities if item.dispatchable and item.availability in {"AVAILABLE", "DEGRADED"} and item.max_risk in RISK_ORDER]
    for role in sorted(set(roles)):
        offering = sorted((item for item in active if role in item.model_roles), key=lambda item: item.capability_id)
        if not offering or any(RISK_ORDER[item.max_risk] >= RISK_ORDER[risk] for item in offering):
            continue
        highest = max((item.max_risk for item in offering), key=lambda value: RISK_ORDER[value])
        return RiskShortfall(role, risk, tuple((item.capability_id, item.max_risk) for item in offering), highest)
    return None


def select_capability(
    capabilities: Iterable[WorkerCapability],
    requirement: CapabilityRequirement,
    *,
    now: str,
    machines: Mapping[str, MachineSnapshot] | None = None,
) -> CapabilitySelection:
    observed_now = _timestamp(now)
    eligible: list[WorkerCapability] = []
    exclusions: dict[str, tuple[str, ...]] = {}
    for capability in capabilities:
        reasons = _exclusion_reasons(capability, requirement, observed_now, machines)
        if reasons:
            exclusions[capability.capability_id] = reasons
        else:
            eligible.append(capability)
    eligible.sort(key=lambda item: (
        item.cost_rank,
        item.current_load / max(item.slot_count, 1),
        -item.reliability_score,
        item.capability_id,
    ))
    return CapabilitySelection(eligible[0] if eligible else None, exclusions)
