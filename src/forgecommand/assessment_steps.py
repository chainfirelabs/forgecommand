"""Assessment steps in a plan (FC-27.2, D-077, ECO-D-013): the field a node carries, and the plan-time gate that judges it.

A plan node may name up to three **assessment steps**, each exactly ``{connection, profile, target}``: after the node's attempt is verified, the controller runs the named profile of the named
security-assessment connection against the named target (see ``assessment_runs``).  A step is a separate plan-node field and never a ``required_checks`` string (a check the sandbox cannot run is a
plan defect, and an assessment is not run in the sandbox: the controller calls the service and no agent ever does).

* **Backward compatible.**  ``PlanNodeSpec.to_object`` omits an empty ``assessments``, so the canonical bytes and the digest of every plan that has none are exactly what they were before this field existed.
* **The gate.**  :func:`refusals` judges steps against the connections stored in ``security.assessment_connections`` and the project the plan is for: the connection must exist, be ``enabled`` and be
  scoped to the project (deployment-wide, or listing it); the profile must be one of its profiles and the target one of its targets.  A refusal is plain words that go back to the planner
  (``CHECKS_REJECTED`` and the replan loop) and is checked again before a plan is stored.  Words never contain an address or a key.
* **The catalog.**  :func:`catalog` is what a planner is told: the usable connections with only their id, profile names and target ids.

Pure: nothing here reads state or the network.  No model or provider name appears here.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from .assessment_connections import CONNECTION_ID, PROFILE_NAME, TARGET_ID, projects_of
from .errors import ConfigurationError

MAX_STEPS_PER_NODE = 3
STEP_FIELDS = ("connection", "profile", "target")
MAX_FEEDBACK_PROBLEMS = 8


@dataclass(frozen=True)
class AssessmentStep:
    """One step: the connection (its id), the profile (its name) and the target (its id at the service)."""
    connection: str
    profile: str
    target: str

    def to_object(self) -> dict[str, str]:
        return {"connection": self.connection, "profile": self.profile, "target": self.target}

    @classmethod
    def from_object(cls, value: Any, field: str) -> "AssessmentStep":
        if not isinstance(value, dict):
            raise ConfigurationError(f"{field} must be an object")
        missing, extra = sorted(set(STEP_FIELDS) - value.keys()), sorted(value.keys() - set(STEP_FIELDS))
        if missing or extra:
            raise ConfigurationError(f"{field} fields mismatch missing={missing} extra={extra}")
        for name, pattern in (("connection", CONNECTION_ID), ("profile", PROFILE_NAME), ("target", TARGET_ID)):
            if not isinstance(value[name], str) or not pattern.fullmatch(value[name]):
                raise ConfigurationError(f"{field}.{name} has an invalid format")
        return cls(value["connection"], value["profile"], value["target"])


def steps_from(value: Any, field: str) -> tuple[AssessmentStep, ...]:
    """The steps of a node's optional ``assessments`` value: a list of at most three distinct steps."""
    if not isinstance(value, list):
        raise ConfigurationError(f"{field} must be an array")
    if len(value) > MAX_STEPS_PER_NODE:
        raise ConfigurationError(f"{field} may hold at most {MAX_STEPS_PER_NODE} assessment steps")
    steps = tuple(AssessmentStep.from_object(item, f"{field}[{index}]") for index, item in enumerate(value))
    if len(set(steps)) != len(steps):
        raise ConfigurationError(f"{field} contains duplicates")
    return steps


def usable(entry: Mapping[str, Any], repository_id: str) -> bool:
    """An enabled connection that is deployment-wide or lists this project (a repository id)."""
    if not isinstance(entry, Mapping) or entry.get("status") != "enabled":
        return False
    projects = projects_of(entry.get("scope"))
    return projects is None or repository_id in projects


def catalog(connections: Any, repository_id: str) -> list[dict[str, Any]]:
    """What a planner is told about the assessments it may name for this project: for each enabled, in-scope connection its id, its profile names and its target ids.  Never an address, a key or a
    profile's options."""
    found = []
    for entry in connections if isinstance(connections, list) else []:
        if not usable(entry, repository_id):
            continue
        found.append({"connection": str(entry["id"]), "profiles": [str(item["name"]) for item in entry.get("profiles") or [] if isinstance(item, Mapping)],
                      "targets": [str(item) for item in entry.get("targets") or []]})
    return sorted(found, key=lambda item: item["connection"])


def refusals(nodes: Iterable[Any], connections: Any, repository_id: str) -> list[str]:
    """Plain sentences, one for each step the plan may not carry (empty when every step is allowed).  ``nodes`` are plan nodes (anything with ``node_id`` and ``assessments``)."""
    by_id = {str(item.get("id")): item for item in connections if isinstance(item, Mapping)} if isinstance(connections, list) else {}
    problems: list[str] = []
    for node in nodes:
        for step in getattr(node, "assessments", ()) or ():
            where = f"Step `{str(getattr(node, 'node_id', '?'))[:60]}` names the assessment {step.connection}/{step.profile}/{step.target}"
            entry = by_id.get(step.connection)
            if entry is None:
                problems.append(f"{where}, but there is no assessment connection `{step.connection}`.")
            elif entry.get("status") != "enabled":
                problems.append(f"{where}, but the connection `{step.connection}` is not enabled.")
            elif not usable(entry, repository_id):
                problems.append(f"{where}, but the connection `{step.connection}` is not available to this project.")
            elif step.profile not in {str(item.get("name")) for item in entry.get("profiles") or [] if isinstance(item, Mapping)}:
                problems.append(f"{where}, but `{step.connection}` has no profile `{step.profile}`.")
            elif step.target not in {str(item) for item in entry.get("targets") or []}:
                problems.append(f"{where}, but `{step.connection}` may not name the target `{step.target}`.")
    return problems[:MAX_FEEDBACK_PROBLEMS]


def feedback_for(problems: Sequence[str], available: Sequence[Mapping[str, Any]]) -> str:
    """What the planner is told when a step is refused: the problems, and what it may name (ids only), or that it should name none."""
    listed = "; ".join(f"connection `{item['connection']}` with profiles {', '.join(item['profiles'])} and targets {', '.join(item['targets'][:20])}" for item in available)
    choose = (f"The assessments available to this project are: {listed}. Name only one of those, or omit `assessments`." if available
              else "No assessment connection is available to this project, so omit `assessments` from every step.")
    return " ".join(problems) + " Plan again with the same goal. " + choose


def explanation(problems: Sequence[str]) -> str:
    """The plain explanation a person gets when a plan still names a step that is not allowed after the allowed re-plans."""
    return (" ".join(problems) + " The planner was asked again and still named it, so nothing was started. Ask again, or look at the connections with: forgecommand assessments list")
