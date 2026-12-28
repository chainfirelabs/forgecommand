"""What a policy change weakens, and what only the workstation may change (Stage 17b.3a, D-041).

Pure and provider-neutral: nothing here reads a file, a database or a clock.

Two judgements live here, each in one place so that every preview, every command and every service-layer check uses the same rule:

* ``weakened_rules(before, after)``: the one function that says which protections a change removes.  It compares two *rule views* (see the ``view_of_*``
  builders): a requirement that was on and is off, a permission that was refused and is granted, an allowlist that was widened or removed, a limit that was raised or
  removed, retries that were raised, a retry action that moved away from "ask a person" or "fail", a capacity pool that was raised or removed, and a lower review,
  verification or qualification minimum.  A rule that gets stricter is never listed.
* ``workstation_only_reasons(before, after)``: the changes an administrator at the Admin page may not make, whoever signs in there (an admin session, the emergency
  administrator or a device token): granting push, merge, self-deployment or public sync, changing the commands the controller runs as checks, turning off human approval
  for high-risk work, and creating a profile that does any of those.  The judgement is made on the documents that would result, so it holds for every way of getting there.

The security floor (critical work needs a human, changed work needs a human, SHADOW blocks remote writes) is not a rule of either kind: no document can switch it off.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Any, Mapping

from .assessment_connections import BLOCK_LEVELS, DEFAULT_BLOCK_AT, GATE_KEY, gate_problem
from .failures import explicit_rules
from .legacy_translation import neutral_flags, neutral_operating
from .profiles import (ALLOWLIST_DIMENSIONS, LIMIT_NAMES, PERMISSION_FLAGS, QUALIFICATION_KINDS, ACTIVE_REQUIREMENT_FLAGS, EffectivePolicy, OperatingPolicyRefusal,
                       effective_policy_for)
from .capabilities import TIER_ORDER
from .errors import ConfigurationError
from .review_policy import MODE_STRICTNESS as REVIEW_STRICTNESS, RISKS as REVIEW_RISKS, ReviewPolicy, resolve_policy as resolve_review_policy
from .review_rules import CHECKS_STATES, CHECKS_REQUIRED, BOUNDS_NEED_PERMISSION, ESCALATE, MODEL, NO_MODEL, NO_MODEL_NOT_PERMITTED, ReviewDecision, ReviewInputs, review_decision

# Flags that grant authority beyond the controller's own work (D-041).  Only the workstation may turn one on.
AUTHORITY_FLAGS = ("workers_can_push", "assistant_can_push", "controller_can_push", "direct_main_push", "self_merge", "automatic_self_deployment", "allow_public_sync")
PUBLISH = "publish"                 # an operating profile's permission to publish (it can only remove a permission, never grant one)
HUMAN_APPROVAL_HIGH = "human_approval_high"
CONSERVATIVE_ACTIONS = ("APPROVAL_REQUIRED", "FAIL")     # "ask a person" and "stop": moving away from these is a weakening
VERIFICATION_ORDER = ("STANDARD", "FULL")
SAMPLE_REPOSITORIES = 5

KIND_WORDS = {
    "requirement_off": "a requirement is switched off",
    "permission_granted": "a permission is granted",
    "allowlist_widened": "an allowlist now admits more",
    "allowlist_removed": "an allowlist is removed, so anything is admitted",
    "limit_raised": "a limit is raised",
    "limit_removed": "a limit is removed",
    "retry_raised": "more retries are allowed",
    "retry_action_loosened": "a failure no longer waits for a person or stops",
    "retry_rule_removed": "a retry restriction is removed",
    "pool_raised": "a capacity pool is raised",
    "pool_removed": "a capacity pool is removed",
    "review_mode_lowered": "the minimum review is lower",
    "review_outcome_weaker": "a change gets a weaker review",
    "review_outcome_too_many": "the review outcomes cannot all be compared",
    "verification_lowered": "the minimum verification is lower",
    "qualification_lowered": "the minimum qualification is lower",
    "overlay_detached": "an operating profile that tightened the rules is detached",
    "gate_off": "the assessment gate is turned off",
    "gate_lowered": "the assessment gate blocks only at a more severe level",
}


def empty_view() -> dict[str, Any]:
    return {"requirements": {}, "permissions": {}, "allowlists": {}, "limits": {}, "retry": {}, "pools": {}, "pool_terms": {}, "review_mode": None, "verification": None, "min_kind": None, "overlay": None, "gate": None}


# ---------------------------------------------------------------------------------------------------------- rule views
def view_of_policy_profile(body: Mapping[str, Any]) -> dict[str, Any]:
    """The rules a policy profile sets itself (an absent flag is off; an absent permission is refused)."""
    view = empty_view()
    flags, conflicts = neutral_flags(body)
    # A flag set under both spellings with different values is never read as protective: a permission reads as granted, a requirement as off.
    disagreeing = {neutral for _earlier, neutral in conflicts}
    view["requirements"] = {name: flags.get(name) is True and name not in disagreeing for name in ACTIVE_REQUIREMENT_FLAGS}
    view["permissions"] = {name: (flags.get(name) is True) or name in disagreeing for name in PERMISSION_FLAGS}
    view["min_kind"] = body.get("min_qualification_kind")
    view["overlay"] = body.get("operating_profile")
    view["gate"] = gate_of(body.get(GATE_KEY))
    return view


def gate_of(value: Any) -> dict[str, Any]:
    """A policy profile's assessment gate as ``{"enabled", "block_at"}``: an absent gate is off at the default level; a gate that is not valid (it cannot be stored) is read as on, never as off."""
    if value is None:
        return {"enabled": False, "block_at": DEFAULT_BLOCK_AT}
    if gate_problem(value) is not None:
        return {"enabled": True, "block_at": DEFAULT_BLOCK_AT}
    return {"enabled": value.get("enabled", False), "block_at": str(value.get("block_at_severity", DEFAULT_BLOCK_AT)).lower()}


def gate_weakens(old: Mapping[str, Any] | None, new: Mapping[str, Any]) -> bool:
    """Whether going from ``old`` to ``new`` weakens an assessment gate (turns it off, or blocks only at a more severe level).  A gate that was off cannot be weakened; one that cannot be read
    (``old`` is ``None``) is taken as on at the strictest level, so anything less is a weakening (unknown fails closed)."""
    before = old if old is not None else {"enabled": True, "block_at": BLOCK_LEVELS[-1]}
    if not before["enabled"]:
        return False
    return not new["enabled"] or BLOCK_LEVELS.index(new["block_at"]) < BLOCK_LEVELS.index(before["block_at"])


GATE_KINDS = frozenset({"gate_off", "gate_lowered"})


def gate_words(gate: Mapping[str, Any]) -> str:
    return f"{'on' if gate['enabled'] else 'off'}, blocks at {gate['block_at']}"


def view_of_operating_profile(entry: Mapping[str, Any]) -> dict[str, Any]:
    """The rules an operating profile adds on top (it can only tighten): an absent permission means it does not restrict that permission."""
    view = empty_view()
    neutral, conflicts = neutral_operating(entry)
    disagreeing = {name for _earlier, name in conflicts}
    requirements = neutral.get("requirements") or {}
    permissions = neutral.get("permissions") or {}
    view["requirements"] = {name: requirements.get(name) is True and name not in disagreeing for name in ACTIVE_REQUIREMENT_FLAGS}
    view["permissions"] = {name: permissions.get(name) is not False or name in disagreeing for name in (*PERMISSION_FLAGS, PUBLISH)}
    view["allowlists"] = {name: tuple(sorted(values)) for name, values in (entry.get("allowlists") or {}).items()}
    view["limits"] = {name: int(value) for name, value in (entry.get("limits") or {}).items()}
    view["retry"] = {name: {"max_retries": rule.get("max_retries"), "action": rule.get("action")} for name, rule in (entry.get("retry") or {}).items()}
    view["pools"] = {str(pool.get("pool_id")): int(pool.get("limit", 0)) for pool in (entry.get("capacity_pools") or []) if isinstance(pool, dict)}
    view["review_mode"] = (entry.get("review") or {}).get("minimum_mode")
    view["verification"] = (entry.get("verification") or {}).get("minimum_depth")
    view["min_kind"] = entry.get("min_qualification_kind")
    return view


def view_of_effective(effective: EffectivePolicy) -> dict[str, Any]:
    """The rules in force for one repository, composed from its profile, the operating profile it names and the security floor."""
    view = empty_view()
    view["requirements"] = {name: bool(effective.flags.get(name, False)) for name in ACTIVE_REQUIREMENT_FLAGS}
    view["permissions"] = {**{name: bool(effective.flags.get(name, False)) for name in PERMISSION_FLAGS}, PUBLISH: bool(effective.publish_permitted)}
    view["allowlists"] = {name: tuple(values) for name, values in effective.allowlists.items()}
    view["limits"] = dict(effective.limits)
    view["retry"] = {name: {"max_retries": rule.get("max_retries"), "action": rule.get("action")} for name, rule in effective.retry.items()}
    view["pools"] = {str(pool["pool_id"]): int(pool["limit"]) for pool in effective.capacity_pools}
    view["review_mode"] = effective.minimum_review_mode
    view["verification"] = effective.minimum_verification
    view["min_kind"] = effective.min_qualification_kind
    return view


def view_of_retry_document(document: Mapping[str, Any]) -> dict[str, Any]:
    view = empty_view()
    rules = explicit_rules(document) if isinstance(document, Mapping) else None      # (the compact generated form is read as what it means: every class fails, no retries)
    view["retry"] = {name: {"max_retries": rule.get("max_retries"), "action": rule.get("action")} for name, rule in (rules or {}).items() if isinstance(rule, Mapping)}
    return view


def view_of_capacity_document(document: Mapping[str, Any]) -> dict[str, Any]:
    view = empty_view()
    pools = [pool for pool in (document.get("pools") or []) if isinstance(pool, dict)]
    view["pools"] = {str(pool.get("pool_id")): int(pool.get("limit", 0)) for pool in pools}
    # what a pool limits, besides how much: a changed selector, grouping, unit or unknown-value rule changes what the limit protects
    view["pool_terms"] = {str(pool.get("pool_id")): {"selector": pool.get("selector"), "group_by": pool.get("group_by"), "unit": pool.get("unit", "slots"), "on_unknown": pool.get("on_unknown")}
                          for pool in pools}
    return view


# ----------------------------------------------------------------------------------------------------- the one function
def _item(kind: str, rule: str, before: Any, after: Any, where: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "rule": rule, "where": where, "before": before, "after": after, "words": f"{where}: {detail}"}


def _words(value: Any) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value) or "nothing"
    return str(value)


def weakened_checks(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """A check that is removed or changed: a FULL-verified repository then runs a different set of checks.  Only digests are carried, never a command."""
    import hashlib
    from .check_catalog import canonical
    def checks(document: Mapping[str, Any] | None) -> Mapping[str, Any]:
        catalog = document.get("check_catalog") if isinstance(document, Mapping) else None
        found = catalog.get("checks") if isinstance(catalog, Mapping) else None
        return found if isinstance(found, Mapping) else {}
    def digest(entry: Any) -> str:
        return hashlib.sha256(canonical(entry)).hexdigest()
    old, new = checks(before), checks(after)
    found: list[dict[str, Any]] = []
    for check_id in sorted(old):
        if check_id not in new:
            found.append(_item("check_removed", str(check_id), digest(old[check_id]), None, "the check catalog", f"the check {check_id} is removed, so a FULL-verified repository runs a different set of checks"))
        elif new[check_id] != old[check_id]:
            found.append(_item("check_changed", str(check_id), digest(old[check_id]), digest(new[check_id]), "the check catalog",
                               f"the check {check_id} is changed, so a FULL-verified repository runs a different set of checks"))
    return found


def weakened_rules(before: Mapping[str, Any], after: Mapping[str, Any], *, where: str = "this change") -> list[dict[str, Any]]:
    """Every protection that ``after`` has less of than ``before``, in plain words.  Two views in, a list out; stricter or equal rules are never listed.

    This is the only place the meaning of "weaker" is decided: previews on the Admin page, the workstation commands and the service layer all call it.
    """
    found: list[dict[str, Any]] = []
    for name in ACTIVE_REQUIREMENT_FLAGS:
        if before["requirements"].get(name) and not after["requirements"].get(name):
            found.append(_item("requirement_off", name, True, False, where, f"the requirement {name} is turned off"))
    for name in (*PERMISSION_FLAGS, PUBLISH):
        was, now = before["permissions"].get(name), after["permissions"].get(name)
        if was is False and now is True:
            found.append(_item("permission_granted", name, False, True, where, f"the permission {name} is granted"))
    for dimension in ALLOWLIST_DIMENSIONS:
        old, new = before["allowlists"].get(dimension), after["allowlists"].get(dimension)
        if old is not None and new is None:
            found.append(_item("allowlist_removed", f"allowed_{dimension}", list(old), None, where, f"the {dimension} allowlist ({_words(old)}) is removed, so any {dimension} is admitted"))
        elif old is not None and new is not None and set(new) - set(old):
            found.append(_item("allowlist_widened", f"allowed_{dimension}", list(old), list(new), where,
                               f"the {dimension} allowlist now also admits {_words(sorted(set(new) - set(old)))}"))
    for name in LIMIT_NAMES:
        old, new = before["limits"].get(name), after["limits"].get(name)
        if old is not None and new is None:
            found.append(_item("limit_removed", name, old, None, where, f"the limit {name} ({old}) is removed"))
        elif old is not None and new is not None and new > old:
            found.append(_item("limit_raised", name, old, new, where, f"the limit {name} is raised from {old} to {new}"))
    for failure, old in before["retry"].items():
        new = after["retry"].get(failure)
        if new is None:
            found.append(_item("retry_rule_removed", f"retry.{failure}", old, None, where, f"the retry rule for {failure} is removed"))
            continue
        old_count, new_count = old.get("max_retries"), new.get("max_retries")
        if old_count is not None and (new_count is None or new_count > old_count):
            found.append(_item("retry_raised", f"retry.{failure}.max_retries", old_count, new_count, where,
                               f"retries for {failure} are raised from {old_count} to {new_count}" if new_count is not None else f"the retry cap for {failure} ({old_count}) is removed"))
        if old.get("action") in CONSERVATIVE_ACTIONS and new.get("action") not in CONSERVATIVE_ACTIONS:
            found.append(_item("retry_action_loosened", f"retry.{failure}.action", old.get("action"), new.get("action"), where,
                               f"{failure} no longer ends in {old.get('action')} but in {_words(new.get('action'))}"))
    for pool_id, old in before["pools"].items():
        new = after["pools"].get(pool_id)
        if new is None:
            found.append(_item("pool_removed", f"pool.{pool_id}", old, None, where, f"the capacity pool {pool_id} (limit {old}) is removed"))
        elif new > old:
            found.append(_item("pool_raised", f"pool.{pool_id}", old, new, where, f"the capacity pool {pool_id} is raised from {old} to {new}"))
        old_terms, new_terms = before.get("pool_terms", {}).get(pool_id), after.get("pool_terms", {}).get(pool_id)
        if new is not None and old_terms is not None and new_terms is not None and old_terms != new_terms:
            changed = [name for name in ("selector", "group_by", "unit", "on_unknown") if old_terms.get(name) != new_terms.get(name)]
            found.append(_item("pool_changed", f"pool.{pool_id}", old_terms, new_terms, where, f"the capacity pool {pool_id} changed what it limits ({', '.join(changed)})"))
    if before["review_mode"] is not None and (after["review_mode"] is None or REVIEW_STRICTNESS[after["review_mode"]] < REVIEW_STRICTNESS[before["review_mode"]]):
        found.append(_item("review_mode_lowered", "minimum_review_mode", before["review_mode"], after["review_mode"], where,
                           f"the minimum review changes from {before['review_mode']} to {_words(after['review_mode'])}"))
    if before["verification"] is not None and VERIFICATION_ORDER.index(before["verification"]) > VERIFICATION_ORDER.index(after["verification"] or VERIFICATION_ORDER[0]):
        found.append(_item("verification_lowered", "minimum_verification", before["verification"], after["verification"], where,
                           f"the minimum verification changes from {before['verification']} to {_words(after['verification'])}"))
    if before["min_kind"] is not None and QUALIFICATION_KINDS.index(before["min_kind"]) > QUALIFICATION_KINDS.index(after["min_kind"] or QUALIFICATION_KINDS[0]):
        found.append(_item("qualification_lowered", "min_qualification_kind", before["min_kind"], after["min_kind"], where,
                           f"the minimum qualification changes from {before['min_kind']} to {_words(after['min_kind'])}"))
    old_gate, new_gate = before.get("gate"), after.get("gate")      # (only policy profiles hold a gate; a view without one is not compared)
    if old_gate is not None and old_gate["enabled"]:
        if new_gate is None or not new_gate["enabled"]:
            found.append(_item("gate_off", "assessment_gate", old_gate, new_gate, where, f"the assessment gate (blocking at {old_gate['block_at']}) is turned off, so findings no longer hold integration"))
        elif BLOCK_LEVELS.index(new_gate["block_at"]) < BLOCK_LEVELS.index(old_gate["block_at"]):
            found.append(_item("gate_lowered", "assessment_gate.block_at_severity", old_gate["block_at"], new_gate["block_at"], where,
                               f"the assessment gate blocks at {new_gate['block_at']} instead of {old_gate['block_at']}, so less severe findings no longer hold integration"))
    if before["overlay"] is not None and after["overlay"] is None:
        found.append(_item("overlay_detached", "operating_profile", before["overlay"], None, where, f"the operating profile {before['overlay']} is detached, so its rules no longer apply"))
    return found


def weakened_lines(items: list[dict[str, Any]], *, limit: int = 12) -> list[str]:
    """The warnings a preview shows: one plain line per weakened rule, capped, with the count of the rest."""
    lines = []
    for item in items[:limit]:
        words, where = str(item["words"]), str(item.get("where") or "")
        if where and words.startswith(f"{where}: "):      # (the place is named once: "in the capacity pools: ...", not "the capacity pools: the capacity pool ...")
            lines.append(f"This weakens a rule in {where}: {words[len(where) + 2:]}.")
        else:
            lines.append(f"This weakens a rule: {words}.")
    if len(items) > limit:
        lines.append(f"…and {len(items) - limit} more rule(s) are weakened.")
    return lines


# --------------------------------------------------------------------------------------------- workstation-only changes
def _profiles(document: Mapping[str, Any] | None) -> Mapping[str, Any]:
    value = document.get("profiles") if isinstance(document, Mapping) else None
    return value if isinstance(value, Mapping) else {}


def _catalog(document: Mapping[str, Any] | None) -> Mapping[str, Any]:
    value = document.get("operating_profiles") if isinstance(document, Mapping) else None
    return value if isinstance(value, Mapping) else {}


def _overlay_terms(catalog: Mapping[str, Any], reference: Any, *, unknown_is_strict: bool) -> tuple[frozenset[str], bool]:
    """The flags an operating profile withholds, and whether it requires human approval of high-risk work.

    No reference withholds and requires nothing.  A reference to a missing or unreadable entry is read as the strictest (``unknown_is_strict``: for the side being left, so any
    change is listed) or as nothing (for the side being moved to).  A disagreement between spellings reads as withheld on the side being left, and as not withheld on the other.
    """
    everything = (frozenset((*AUTHORITY_FLAGS, PUBLISH)), True)
    if reference is None:
        return frozenset(), False
    entry = catalog.get(reference) if isinstance(reference, str) else None
    if not isinstance(entry, Mapping):
        return everything if unknown_is_strict else (frozenset(), False)
    neutral, conflicts = neutral_operating(entry)
    disagreeing = {flag for _earlier, flag in conflicts}
    permissions, requirements = neutral.get("permissions") or {}, neutral.get("requirements") or {}
    if not isinstance(permissions, Mapping) or not isinstance(requirements, Mapping):
        return everything if unknown_is_strict else (frozenset(), False)
    withheld = {flag for flag in (*AUTHORITY_FLAGS, PUBLISH) if permissions.get(flag) is False}
    approval = requirements.get(HUMAN_APPROVAL_HIGH) is True
    if unknown_is_strict:
        withheld |= disagreeing & {*AUTHORITY_FLAGS, PUBLISH}
        approval = approval or HUMAN_APPROVAL_HIGH in disagreeing
    else:
        withheld -= disagreeing
        approval = approval and HUMAN_APPROVAL_HIGH not in disagreeing
    return frozenset(withheld), approval


CHECK_CATALOG_REASON = "the commands the controller runs as checks (the check catalog) change"


def workstation_only_reasons(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> list[str]:
    """Why the change from the policies document ``before`` to ``after`` may be made only at the workstation (empty: an administrator may make it).

    Judged on the result, so it holds however the result is reached.  A profile that did not exist before counts as granting whatever it grants.
    """
    reasons: list[str] = []
    old_catalog = before.get("check_catalog") if isinstance(before, Mapping) else None
    new_catalog = after.get("check_catalog") if isinstance(after, Mapping) else None
    if old_catalog != new_catalog:
        reasons.append(CHECK_CATALOG_REASON)
    old_profiles, new_profiles = _profiles(before), _profiles(after)
    for name, body in sorted(new_profiles.items()):
        if not isinstance(body, Mapping):
            continue
        previous = old_profiles.get(name)
        previous = previous if isinstance(previous, Mapping) else None
        flags, conflicts = neutral_flags(body)
        disagreeing = {neutral for _earlier, neutral in conflicts}
        before_flags, before_conflicts = neutral_flags(previous) if previous is not None else ({}, ())
        before_disagreeing = {neutral for _earlier, neutral in before_conflicts}
        for flag in AUTHORITY_FLAGS:
            # A disagreement in the new body counts as a grant; one in the old body does not count as a grant that was already there.
            granted = flags.get(flag) is True or flag in disagreeing
            held = before_flags.get(flag) is True and flag not in before_disagreeing
            if granted and (previous is None or not held):
                reasons.append(f"the profile {name} grants {flag}" if previous is not None else f"the new profile {name} grants {flag}")
        if previous is not None and before_flags.get(HUMAN_APPROVAL_HIGH) is True and flags.get(HUMAN_APPROVAL_HIGH) is not True:
            reasons.append(f"the profile {name} no longer requires human approval of high-risk work")
    # A profile that points at a different operating profile (or at none) is judged on what the old one withheld against what the new one withholds, each read from its own
    # catalog.  An old reference that names a missing or unreadable entry, or one whose spellings disagree, is read as withholding and requiring everything.
    for name, body in sorted(new_profiles.items()):
        previous = old_profiles.get(name)
        if not isinstance(body, Mapping) or not isinstance(previous, Mapping):
            continue
        old_ref, new_ref = previous.get("operating_profile"), body.get("operating_profile")
        if old_ref is None or old_ref == new_ref:
            continue
        old_withheld, old_approval = _overlay_terms(_catalog(before), old_ref, unknown_is_strict=True)
        new_withheld, new_approval = _overlay_terms(_catalog(after), new_ref, unknown_is_strict=False)
        for flag in (*AUTHORITY_FLAGS, PUBLISH):
            if flag in old_withheld and flag not in new_withheld:
                reasons.append(f"the profile {name}'s operating profile change stops withholding {flag}")
        if old_approval and not new_approval:
            reasons.append(f"the profile {name}'s operating profile change stops requiring human approval of high-risk work")
    old_ops, new_ops = _catalog(before), _catalog(after)
    for name, entry in sorted(new_ops.items()):
        previous = old_ops.get(name)
        if not isinstance(entry, Mapping) or not isinstance(previous, Mapping):
            continue          # a new operating profile can only tighten: it cannot grant what the profile it is attached to does not
        old_neutral, old_conflicts = neutral_operating(previous)
        new_neutral, new_conflicts = neutral_operating(entry)
        old_disagreeing, new_disagreeing = {neutral for _earlier, neutral in old_conflicts}, {neutral for _earlier, neutral in new_conflicts}
        old_permissions, new_permissions = old_neutral.get("permissions") or {}, new_neutral.get("permissions") or {}
        for flag in (*AUTHORITY_FLAGS, PUBLISH):
            # A disagreement in the old entry reads as withheld (so any grant is listed); one in the new entry reads as not withheld.
            was_withheld = old_permissions.get(flag) is False or flag in old_disagreeing
            still_withheld = new_permissions.get(flag) is False and flag not in new_disagreeing
            if was_withheld and not still_withheld:
                reasons.append(f"the operating profile {name} no longer withholds {flag}")
        if (old_neutral.get("requirements") or {}).get(HUMAN_APPROVAL_HIGH) is True and (new_neutral.get("requirements") or {}).get(HUMAN_APPROVAL_HIGH) is not True:
            reasons.append(f"the operating profile {name} no longer requires human approval of high-risk work")
    return reasons


def effective_authority_reasons(old: EffectivePolicy | None, new: EffectivePolicy) -> list[str]:
    """Why giving a repository ``new`` in place of ``old`` is workstation-only: the new composed policy grants an authority the old one did not, or no longer asks a person
    to approve high-risk work."""
    reasons: list[str] = []
    unknown = " (the current profile's rules cannot be read, so it is treated as the strictest)" if old is None else ""
    for flag in AUTHORITY_FLAGS:
        if new.flags.get(flag) and not (old is not None and old.flags.get(flag)):
            reasons.append(f"the profile {new.repository_profile_id} grants {flag}, which the current profile does not{unknown}")
    if new.publish_permitted and not (old is not None and old.publish_permitted):
        reasons.append(f"the profile {new.repository_profile_id} permits publication, which the current profile does not{unknown}")
    if (old is None or old.flags.get(HUMAN_APPROVAL_HIGH)) and not new.flags.get(HUMAN_APPROVAL_HIGH):
        reasons.append(f"the profile {new.repository_profile_id} does not require human approval of high-risk work, which the current profile does{unknown}")
    return reasons


def unreadable_current_rules(where: str) -> dict[str, Any]:
    """The weakened-rule item for a repository whose current profile does not compose: nothing can be compared, so the change is listed rather than called harmless."""
    return _item("current_rules_unreadable", "current_profile", None, None, where, "the current profile's rules cannot be read, so this change cannot be compared and is treated as weakening them")


# ------------------------------------------------------------------------------------------------- review outcomes (P8-04 c1b)
MAX_REVIEW_CELLS = 200_000
TOO_MANY_WORDS = "too many combinations to compare; treated as weaker"
EXAMPLE_CELLS = 5
UNREGISTERED = "an unregistered repository"
_REPOSITORY_MARK = "\0repository\0"      # stands for the repository name in an example until the item for each repository is written
_NO_MODEL_RANK_BASE, _MODEL_RANK_BASE, _ESCALATE_RANK = 0, 1, 2
_MODE_WORDS = {"CROSS_MODEL": "cross-model review", "SAME_MODEL_INDEPENDENT": "same-model review", "DETERMINISTIC_ONLY": "checks only, then a person",
               "NO_MODEL_REVIEW": "no model review (passing checks), then a person"}


def review_outcome_rank(decision: ReviewDecision) -> tuple[int, int, int]:
    """How strong a review outcome is, strongest highest: a person decides (ESCALATE) > a model reviews, by ``(MODE_STRICTNESS, tier rank)`` (no minimum tier ranks below ``basic``) >
    no model reviews (the checks, then a person; NO_MODEL_REVIEW is weaker than DETERMINISTIC_ONLY).  Lexicographic, so two outcomes compare with ``<``."""
    if decision.kind == ESCALATE:
        return (_ESCALATE_RANK, 0, 0)
    if decision.kind == MODEL:
        tier = decision.rule.min_tier if decision.rule is not None else None
        return (_MODEL_RANK_BASE, REVIEW_STRICTNESS[decision.mode], 0 if tier is None else TIER_ORDER.get(tier, 0) + 1)
    return (_NO_MODEL_RANK_BASE, REVIEW_STRICTNESS[decision.mode], 0)


def review_outcome_words(decision: ReviewDecision) -> str:
    if decision.kind == ESCALATE:
        return "human review only"
    words = _MODE_WORDS[decision.mode]
    tier = decision.rule.min_tier if decision.kind == MODEL and decision.rule is not None else None
    return f"{words} (reviewer tier {tier} or above)" if tier else words


@dataclass(frozen=True)
class _Side:
    """One side of a change for one repository's policy profile: its review policy and composed operating policy, or None when either cannot be read."""

    policy: ReviewPolicy | None
    effective: Any | None

    @property
    def readable(self) -> bool:
        return self.policy is not None and self.effective is not None


def _side(body: Mapping[str, Any], profile: str) -> _Side:
    try:
        return _Side(resolve_review_policy(body, profile), effective_policy_for(body, profile))
    except (OperatingPolicyRefusal, ConfigurationError, KeyError, TypeError, ValueError, AttributeError):
        return _Side(None, None)


def _classes(candidates: list[Any], signature: Any) -> list[Any]:
    """The candidates, one per distinct signature (the first seen): values that every rule treats alike are one class."""
    seen: dict[Any, Any] = {}
    for value in candidates:
        seen.setdefault(signature(value), value)
    return list(seen.values())


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


class _Partition:
    """The axes of cells one repository class is judged on, built from the rules of both policies and collapsed to equivalence classes."""

    def __init__(self, policies: tuple[ReviewPolicy, ...]) -> None:
        rules = [rule for policy in policies for rule in policy.rules]
        kinds = sorted({kind for rule in rules for kind in (rule.task_kinds or ())})
        filtered = [rule.task_kinds for rule in rules if rule.task_kinds is not None]
        # None stands for every task kind no rule names (and for no task kind at all): the rules cannot tell them apart.
        self.kinds = _classes([None, *kinds], lambda kind: tuple(kind in names for names in filtered))
        file_bounds = sorted({rule.max_files for rule in rules if rule.max_files is not None})
        byte_bounds = sorted({rule.max_bytes for rule in rules if rule.max_bytes is not None})
        self.files = _classes([0, *(value for bound in file_bounds for value in (bound, bound + 1))], lambda value: tuple(value <= bound for bound in file_bounds))
        self.bytes = _classes([None, 0, *(value for bound in byte_bounds for value in (bound, bound + 1))],
                              lambda value: tuple(value is not None and value <= bound for bound in byte_bounds))
        self.nominal = len(REVIEW_RISKS) * len(self.kinds) * len(self.files) * len(self.bytes) * 2 * len(CHECKS_STATES)

    def size_words(self, files: int, size_bytes: int | None) -> str:
        parts = []
        if len(self.files) > 1:
            parts.append(_plural(files, "changed file"))
        if len(self.bytes) > 1:
            parts.append("unknown size" if size_bytes is None else _plural(size_bytes, "changed byte"))
        return ", ".join(parts) or "any size"

    def cells(self):
        for risk in REVIEW_RISKS:
            if risk in {"HIGH", "CRITICAL"}:    # no later fact is read once the risk is too high: one cell stands for them all
                yield risk, self.kinds[0], self.files[0], self.bytes[0], False, CHECKS_STATES[0]
                continue
            yield from itertools.product((risk,), self.kinds, self.files, self.bytes, (False, True), CHECKS_STATES)


def _decision(side: _Side, repository_id: str, cell: tuple) -> ReviewDecision:
    risk, kind, files, size_bytes, permitted, checks = cell
    effective = side.effective
    return review_decision(ReviewInputs(
        trust_refusal=None, declared_risk=risk, derived_risk=risk, policy=side.policy, policy_error="", effective_trusted=True, effective_error="",
        review_policy_unchanged=True, minimum_review_mode=effective.minimum_review_mode, model_review_required=effective.model_review_required(risk),
        allow_no_model_review=bool(effective.flags.get("allow_no_model_review")), profile_permits_no_model_review=permitted, task_kind=kind,
        repository_id=repository_id, file_count=files, byte_count=size_bytes, checks=checks))


def _cell_words(partition: _Partition, cell: tuple, before: ReviewDecision, after: ReviewDecision) -> str:
    risk, kind, files, size_bytes, permitted, checks = cell
    parts = [f"{risk} risk"]
    if len(partition.kinds) > 1:
        parts.append("any other task kind" if kind is None else f"task kind {kind}")
    parts.append(_REPOSITORY_MARK)
    parts.append(partition.size_words(files, size_bytes))
    both = (before, after)
    if any(side.kind == NO_MODEL or side.reason_code in {NO_MODEL_NOT_PERMITTED, BOUNDS_NEED_PERMISSION} for side in both):
        parts.append("the profile permits skipping a model review" if permitted else "the profile does not permit skipping a model review")
    if any(side.kind == NO_MODEL or side.reason_code == CHECKS_REQUIRED for side in both):
        parts.append({"absent": "no checks have run", "failing": "a check fails", "passing": "all checks pass"}[checks])
    return f"{', '.join(parts)}: was {review_outcome_words(before)}, now {review_outcome_words(after)}"


def _compare(before: _Side, after: _Side, partition: _Partition, repository: str) -> tuple[int, int, list[str]]:
    """``(cells judged, cells weakened, example lines)`` for one repository."""
    total = weaker = 0
    examples: list[str] = []
    for cell in partition.cells():
        was, now = _decision(before, repository, cell), _decision(after, repository, cell)
        total += 1
        if review_outcome_rank(now) < review_outcome_rank(was):
            weaker += 1
            line = _cell_words(partition, cell, was, now)
            if len(examples) < EXAMPLE_CELLS and line not in examples:
                examples.append(line)
    return total, weaker, examples


def review_outcome_weakenings(before_body: Mapping[str, Any], after_body: Mapping[str, Any], repositories: Mapping[str, str]) -> list[dict[str, Any]]:
    """Where a change to the policies makes the review a change gets weaker, judged on the outcome ``review_rules.review_decision`` actually reaches (P8-04 c1b).

    ``repositories`` maps each registered repository to its policy profile.  For each one (and one unregistered repository under each profile in use) the review policy
    the profile resolves to and its composed operating policy are taken before and after, and the outcome of every cell of a finite partition is compared: risk (all four) x task
    kind x size x the profile's permission to skip a model review x checks state, with the qualification trust and the review-policy digest held equal on both sides.  Kinds and
    sizes come from both policies and are collapsed to equivalence classes.  Rank, strongest first: a person decides > a model reviews (by mode, then reviewer tier) > no
    model reviews.  A cell is weaker when its outcome after ranks below its outcome before.  One item per repository, with up to five example cells; a profile whose rules
    cannot be read on exactly one side, or more cells than ``MAX_REVIEW_CELLS``, is listed rather than called harmless.  Pure: nothing is read from a database.
    """
    items: list[dict[str, Any]] = []
    sides: dict[str, tuple[_Side, _Side]] = {}
    for profile in sorted({str(name) for name in repositories.values()}):
        sides[profile] = (_side(before_body, profile), _side(after_body, profile))
    named = {name for profile_sides in sides.values() for side in profile_sides if side.policy is not None for rule in side.policy.rules for name in (rule.repositories or ())}
    unregistered = UNREGISTERED
    while unregistered in named:
        unregistered += "-"
    groups: dict[tuple, list[str]] = {}        # repositories no rule tells apart under one profile are judged once
    entries = [(str(repository), str(profile)) for repository, profile in sorted(repositories.items())]
    entries += [(unregistered, profile) for profile in sorted(sides)]
    for repository, profile in entries:
        before, after = sides[profile]
        if not before.readable and not after.readable:
            continue            # nothing can be compared, and nothing the change touches can be told from here
        if before.readable and after.readable:
            if before.effective == after.effective and before.policy.digest == after.policy.digest:
                continue
            rules = [rule for side in (before, after) for rule in side.policy.rules]
            signature = (profile, tuple(rule.repositories is None or repository in rule.repositories for rule in rules))
        else:
            signature = (profile, "unreadable")
        groups.setdefault(signature, []).append(repository)
    for (profile, state), members in groups.items():
        before, after = sides[profile]
        registered = [name for name in members if name != unregistered]
        if state == "unreadable":
            items.extend(unreadable_current_rules(UNREGISTERED if name == unregistered else f"repository {name}") for name in (registered or [unregistered]))
            continue
        partition = _Partition((before.policy, after.policy))
        policy_label = after.policy.policy_id if before.policy.policy_id == after.policy.policy_id else f"{before.policy.policy_id} to {after.policy.policy_id}"
        rule = f"review_policy.{policy_label}"
        outcome = None if partition.nominal > MAX_REVIEW_CELLS else _compare(before, after, partition, members[0])
        for name in registered or [unregistered]:
            where = UNREGISTERED if name == unregistered else f"repository {name}"
            if outcome is None:
                items.append(_item("review_outcome_too_many", rule, before.policy.policy_id, after.policy.policy_id, where,
                                   f"the review for policy profile {profile} (review policy {policy_label}) changes, but there are {TOO_MANY_WORDS}"))
            elif outcome[1]:
                total, weaker, examples = outcome
                items.append(_item("review_outcome_weaker", rule, before.policy.policy_id, after.policy.policy_id, where,
                                   f"the review a change gets is weaker for policy profile {profile} (review policy {policy_label}) in {weaker} of {total} cases compared, for example "
                                   + "; ".join(example.replace(_REPOSITORY_MARK, where) for example in examples)))
    return items
