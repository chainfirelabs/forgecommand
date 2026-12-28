"""Planning work across the repositories of a group (Stage 17b.3b, D-041, D-042).

One planner call sees every member of the group at once.  The request names each member (its repository id, the commit it is planned against and its repository context) and the
answer is a plan for each member that needs work: ``{"members": [{"repository_id", "task_brief", "plan_spec"}]}``.  Each member's pair is checked by exactly the checks a plan for one
repository goes through (``_validate_planner_draft`` against that member's own request), and the set is checked on top of that:

* a member must be one of the group's members when the work was asked for (the snapshot), once each, and at least one must have steps;
* at most ``MAX_GROUP_NODES`` steps across the whole set, and the answer is bounded in bytes as a whole;
* **no step depends on a step in another repository** (D-042: there is no ordering across repositories; the steps of different repositories are independent and the plan states the
  interface they share).  A dependency inside one member works as it always did.

The wire form of the request is an ordinary ``PlannerRequest`` (five fields), so every planner route, including an agent command-line tool run through the durable assistant
lifecycle, carries it unchanged; the group is recognised by the ``group`` entry of its context.  Everything a planner returns is untrusted data until these checks have passed.
"""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping

from .errors import ConfigurationError
from .structured_agents import (
    Clarification, MAX_QUESTIONS, MAX_RESPONSE_BYTES, PlannerRequest, StructuredAgentMalformed, StructuredPlan, _validate_planner_draft, planning_contract,
)

GROUP_PREFIX = "group:"
MAX_GROUP_MEMBERS = 8
MAX_GROUP_NODES = 32
MEMBER_FIELDS = ("repository_id", "task_brief", "plan_spec")
GROUP_RESPONSE_SCHEMA: dict[str, Any] = {
    "oneOf": [
        {
            "type": "object", "additionalProperties": False, "required": ["questions"],
            "properties": {"questions": {"type": "array", "minItems": 1, "maxItems": MAX_QUESTIONS, "items": {"type": "string", "minLength": 1, "maxLength": 500}}},
        },
        {
            "type": "object", "additionalProperties": False, "required": ["members"],
            "properties": {"members": {
                "type": "array", "minItems": 1, "maxItems": MAX_GROUP_MEMBERS,
                "items": {"type": "object", "additionalProperties": False, "required": list(MEMBER_FIELDS),
                          "properties": {"repository_id": {"type": "string"}, "task_brief": {"type": "object"}, "plan_spec": {"type": "object"}}},
            }},
        },
    ]
}


def is_group_request(request: PlannerRequest) -> bool:
    """True for a request built by ``build_group_request`` (also after it crossed a process boundary as five plain fields)."""
    return isinstance(request.context, dict) and isinstance(request.context.get("group"), dict) and str(request.repository_id).startswith(GROUP_PREFIX)


def members_digest(members: list[Mapping[str, Any]]) -> str:
    return hashlib.sha256(json.dumps([[item["repository_id"], item["base_sha"]] for item in members], sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def build_group_request(*, group_id: str, created_event: int, members: list[dict[str, Any]], prompt: str, shared_context: dict[str, Any], created_at: str) -> PlannerRequest:
    """The planner's request for a group.  ``members`` is ``[{"repository_id", "base_sha", "context"}]``; they are sorted so the same group plans the same way every time."""
    ordered = sorted(({"repository_id": str(item["repository_id"]), "base_sha": str(item["base_sha"]), "context": dict(item["context"])} for item in members),
                     key=lambda item: item["repository_id"])
    if not 1 <= len(ordered) <= MAX_GROUP_MEMBERS or len({item["repository_id"] for item in ordered}) != len(ordered):
        raise ConfigurationError("a group request needs between one and eight different repositories")
    context = dict(shared_context)
    context["group"] = {"group_id": group_id, "created_event": int(created_event), "members": ordered}
    return PlannerRequest(repository_id=GROUP_PREFIX + group_id, base_sha=members_digest(ordered), prompt=prompt, context=context, created_at=created_at)


def group_members(request: PlannerRequest) -> list[dict[str, Any]]:
    group = request.context.get("group") if isinstance(request.context, dict) else None
    members = group.get("members") if isinstance(group, dict) else None
    if not isinstance(members, list) or not members:
        raise StructuredAgentMalformed("the group planning request names no repositories")
    return [dict(item) for item in members if isinstance(item, dict)]


def member_request(request: PlannerRequest, repository_id: str) -> PlannerRequest:
    """The request for one member alone: exactly what a plan for that repository by itself would be given (its commit, its context, the person's bounds), without the documents."""
    for item in group_members(request):
        if item["repository_id"] == repository_id:
            context = dict(item["context"])
            for key in ("risk_class", "plan_feedback"):
                if key in request.context and key not in context:
                    context[key] = request.context[key]
            return PlannerRequest(repository_id=repository_id, base_sha=str(item["base_sha"]), prompt=request.prompt, context=context, created_at=request.created_at)
    raise StructuredAgentMalformed(f"{repository_id!r} is not one of the group's repositories")


@dataclass(frozen=True)
class GroupStructuredPlan:
    """The validated answer for a group: a plan for each member that has steps, sorted by repository id."""
    members: tuple[tuple[str, StructuredPlan], ...]

    def to_object(self) -> dict[str, Any]:
        return {"members": [{"repository_id": repository, "task_brief": plan.brief.to_object(), "plan_spec": plan.plan_spec.to_object()} for repository, plan in self.members]}

    @property
    def node_count(self) -> int:
        return sum(len(plan.plan_spec.nodes) for _repository, plan in self.members)


def group_planning_contract(request: PlannerRequest) -> dict[str, Any]:
    """The bounded contract a planner is given for a group: the one plan-writing contract of a single repository, once, with the identity of each member listed."""
    members = group_members(request)
    first = planning_contract(member_request(request, members[0]["repository_id"]))
    contract = copy.deepcopy(first)
    for key in ("repository_id", "base_context_source", "requested_write_scope", "requested_checks", "example", "assessment_catalog"):
        contract.pop(key, None)
    contract["group"] = {"group_id": request.context["group"].get("group_id"), "repositories": [item["repository_id"] for item in members]}
    contract["members"] = [{"repository_id": item["repository_id"], "base_context_source": f"git:{item['base_sha']}",
                            "requested_write_scope": list(item["context"].get("requested_write_scope") or []),
                            "requested_checks": list(item["context"].get("requested_checks") or []),
                            **({"assessment_catalog": list(item["context"]["assessment_catalog"])} if item["context"].get("assessment_catalog") else {})} for item in members]
    brief, spec = contract["task_brief"], contract["plan_spec"]
    brief["repository_id_must_equal"] = "the member's own repository_id"
    brief["context_sources_must_include"] = "the member's own base_context_source"
    spec["repository_id_must_equal"] = "the member's own repository_id"
    contract["plan_rules"] = [rule if not rule.startswith("propose an assessment") else
                              "propose an assessment only when the work changes something a configured target runs; omit otherwise, and always for a member whose entry has no assessment_catalog"
                              for rule in contract["plan_rules"] if "PlanSpec repository_id and TaskBrief repository_id" not in rule] + [
        "give each member that needs work its own task_brief and plan_spec, each written to this contract with that member's repository_id and base_context_source; "
        "leave out a member that needs no work",
        "a step may depend only on steps of its own plan_spec: no step depends on a step in another repository, and steps in different repositories run independently, "
        "so say in each step's objective what the repositories share (a name, a format, an interface) rather than ordering them",
        f"at most {MAX_GROUP_NODES} steps across all members, and at least one member must have steps",
        "every task_brief.brief_id must be different across members",
    ]
    contract["response_shape"] = {"members": [{"repository_id": "one of the group's repositories", "task_brief": "an object", "plan_spec": "an object"}]}
    contract["wire_rule"] = ("When the answer uses the task_brief_json and plan_spec_json fields, task_brief_json holds the JSON array of every member's task_brief and plan_spec_json "
                             "holds the JSON array of every member's plan_spec; each object carries its own repository_id.")
    first_member = members[0]["repository_id"]
    example = planning_contract(member_request(request, first_member))["example"]
    contract["example"] = {"members": [{"repository_id": first_member, **example}]}
    return contract


def _node_ids(spec_body: Any) -> list[str]:
    nodes = spec_body.get("nodes") if isinstance(spec_body, dict) else None
    return [str(node["node_id"]) for node in nodes if isinstance(node, dict) and isinstance(node.get("node_id"), str)] if isinstance(nodes, list) else []


def validate_group_response(body: dict[str, Any], request: PlannerRequest) -> Clarification | GroupStructuredPlan:
    """Accept a planner's answer for a group, or refuse it.  The planner's text is evidence only: the controller binds the digests and persists the contracts itself."""
    if set(body) == {"questions"}:
        questions = body["questions"]
        if (not isinstance(questions, list) or not 1 <= len(questions) <= MAX_QUESTIONS
                or any(not isinstance(question, str) or not question.strip() or len(question) > 500 for question in questions)):
            raise StructuredAgentMalformed("clarification questions are invalid or exceed bounds")
        return Clarification(tuple(question.strip() for question in questions))
    if set(body) != {"members"} or not isinstance(body["members"], list):
        raise StructuredAgentMalformed("a group answer must contain questions or members")
    if len(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise StructuredAgentMalformed("the group answer is larger than the bound for the whole set")
    snapshot = [item["repository_id"] for item in group_members(request)]
    items = body["members"]
    if not 1 <= len(items) <= len(snapshot):
        raise StructuredAgentMalformed("a group answer must give a plan for at least one of the group's repositories")
    seen: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != set(MEMBER_FIELDS) or not isinstance(item["repository_id"], str):
            raise StructuredAgentMalformed("a member of a group answer must have exactly repository_id, task_brief and plan_spec")
        repository = item["repository_id"]
        if repository not in snapshot:
            raise StructuredAgentMalformed(f"the answer names {repository[:80]!r}, which is not one of the group's repositories")
        if repository in seen:
            raise StructuredAgentMalformed(f"the answer gives {repository!r} twice")
        seen[repository] = item
    total = sum(len(_node_ids(item["plan_spec"])) for item in seen.values())
    if total > MAX_GROUP_NODES:
        raise StructuredAgentMalformed(f"the plans have {total} steps in all, and a set of work may have at most {MAX_GROUP_NODES}")
    if total == 0:
        raise StructuredAgentMalformed("the plans have no steps")
    ids = {repository: set(_node_ids(item["plan_spec"])) for repository, item in seen.items()}
    for repository, item in seen.items():
        nodes = item["plan_spec"].get("nodes") if isinstance(item["plan_spec"], dict) else None
        for node in nodes if isinstance(nodes, list) else []:
            if not isinstance(node, dict) or not isinstance(node.get("dependencies"), list):
                continue
            for dependency in node["dependencies"]:
                if dependency not in ids[repository] and any(dependency in other for name, other in ids.items() if name != repository):
                    raise StructuredAgentMalformed(
                        f"a step of {repository} depends on a step of another repository ({str(dependency)[:60]}); steps of different repositories cannot depend on each other")
    members = tuple((repository, _validate_planner_draft(item["task_brief"], item["plan_spec"], member_request(request, repository)))
                    for repository, item in sorted(seen.items()))
    return GroupStructuredPlan(members)


def decode_wire_members(brief_json: str, spec_json: str) -> dict[str, Any]:
    """The group answer carried through the two string fields every tool wire schema already has: a JSON array of task briefs and a JSON array of plan specs."""
    try:
        briefs, specs = json.loads(brief_json), json.loads(spec_json)
    except (TypeError, ValueError) as exc:
        raise StructuredAgentMalformed("the group answer's JSON arrays are not readable") from exc
    if not isinstance(briefs, list) or not isinstance(specs, list) or len(briefs) != len(specs) or not briefs:
        raise StructuredAgentMalformed("the group answer needs one task brief and one plan spec for each member")
    by_spec = {}
    for spec in specs:
        if not isinstance(spec, dict) or not isinstance(spec.get("repository_id"), str) or spec["repository_id"] in by_spec:
            raise StructuredAgentMalformed("each plan spec of a group answer must name its own repository once")
        by_spec[spec["repository_id"]] = spec
    members = []
    for brief in briefs:
        if not isinstance(brief, dict) or brief.get("repository_id") not in by_spec:
            raise StructuredAgentMalformed("each task brief of a group answer must name a repository that has a plan spec")
        members.append({"repository_id": brief["repository_id"], "task_brief": brief, "plan_spec": by_spec.pop(brief["repository_id"])})
    return {"members": members}
