"""Changing the policies, the retry rules, the capacity pools and a repository's profile (Stage 17b.3a, D-028 and D-041).

This is the service layer behind the Admin page and the workstation commands (``forgecommand policy set|import|export|history`` and ``forgecommand limits ...``).  The same code
plans every change (what changes, before and after, and **every rule the change weakens**) and carries it out, so the page and the command line cannot disagree.

Field by field: a change touches one rule (``set_flag``, ``set_gate``, ``set_allowlist``, ``set_limit``, ``set_retry``, ``set_check``, ``set_pool``, ``remove_pool``), one profile (``create_profile``,
``delete_profile``, ``set_profile_option``, ``set_operating_option``) or the profile a repository, or a group's current members, use (``set_profile``).  Each names the version of the document it was based on and is refused
when that is no longer the newest.  A change that would make a document invalid is never stored (the existing parsers decide).  A past decision keeps the digest of the policy
it was made under.  The shared retry rules are read when work fails, so a new version of them also reaches work that already started.

Admins may tighten anything and may loosen limits, allowlists and review settings, with the weakened rules listed.  **Some changes are the workstation's alone**
(``policy_rules.workstation_only_reasons``): granting push, merge, self-deployment or public sync, changing the commands the controller runs as checks (``policy set check`` or ``policy import``), turning off human
approval for high-risk work, and creating or assigning a profile that does any of those.  They are refused here for every principal that is not the workstation (an admin
session, the emergency administrator and a device token alike), in the service layer and not only on the page, with the exact command to run at the workstation.
"""
from __future__ import annotations

import copy
import json
import re
import shlex
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable, Iterable, Mapping

from . import __version__
from . import check_program_rules, policy_rules, step_up as step_up_module
from .assessment_connections import BLOCK_LEVELS, GATE_KEY, gate_problem
from .capacity import GROUP as GROUP_DIMENSION
from .capacity import validate_policy as validate_capacity
from .check_catalog import argv_valid, argv_sha256, canonical as check_canonical, entry_shape_ok, CHECK_NAME
from .errors import ConductorError, ConfigurationError
from .failures import FailureClass, RetryAction, explicit_rules
from .groups import GROUP_ID, Groups, GroupError
from .legacy_translation import POLICY_FLAG_RENAMES, conflict_words, neutral_flags, document_holds_neutral_flag, neutral_operating, spellings_to_write
from .policy_store import (CAPACITY, DOCUMENT_KEYS, POLICIES, RETRY, WORDS, Current, PolicyInvalid, PolicyOutdated, PolicyStore, PolicyStoreError, digest_of, describe_change, problems_of,
                           project_profiles)
from .profiles import (ALLOWLIST_DIMENSIONS, CATALOG_KEY, LIMIT_NAMES, PARALLELISM_POOL_ID, PERMISSION_FLAGS, QUALIFICATION_KINDS, ACTIVE_REQUIREMENT_FLAGS, RETIRED_REQUIREMENT_FLAGS, VERIFICATION_DEPTHS, EffectivePolicy,
                       OperatingPolicyRefusal, effective_policy_for)
from .review_policy import (_INDEPENDENCE, MAX_RULES, MODE_STRICTNESS, MODEL_MODES, ON_UNAVAILABLE, RISKS as REVIEW_RISKS, parse_policy as parse_review_policy, parse_rule as parse_review_rule,
                            profile_permits_no_model_review, resolve_policy as resolve_review_policy)

POLICY = "policy-admin-1"
VERSIONED_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}-v[0-9]{1,6}$")
POOL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
OPS = ("set_flag", "set_gate", "set_allowlist", "set_limit", "set_retry", "create_profile", "delete_profile", "set_profile", "set_pool", "remove_pool", "set_profile_option", "set_operating_option", "create_review_policy", "delete_review_policy", "set_review_rule", "set_check")
POLICY_OPS = frozenset({"set_flag", "set_gate", "set_allowlist", "set_limit", "create_profile", "delete_profile", "set_profile", "set_profile_option", "set_operating_option", "create_review_policy", "delete_review_policy", "set_review_rule", "set_check"})
INTENT_OPS = {
    "admin.policy.set_flag": "set_flag", "admin.policy.set_allowlist": "set_allowlist", "admin.policy.set_limit": "set_limit", "admin.policy.set_retry": "set_retry",
    "admin.policy.create_profile": "create_profile", "admin.policy.delete_profile": "delete_profile", "admin.repos.set_profile": "set_profile",
    "admin.limits.set_pool": "set_pool", "admin.limits.remove_pool": "remove_pool",
    "admin.policy.set_profile_option": "set_profile_option", "admin.policy.set_operating_option": "set_operating_option",
    "admin.policy.create_review_policy": "create_review_policy", "admin.policy.delete_review_policy": "delete_review_policy", "admin.policy.set_review_rule": "set_review_rule",
    "admin.policy.set_gate": "set_gate",            # PX-6a: carried out through ``IntentService``'s wrapper, which asks for a step-up proof only when the plan weakens the gate
    "admin.policy.set_check": "set_check",          # P8-04 b1b: carried out only through ``IntentService``'s wrapper, which spends the step-up proof (the generic executor passes no authentication record, so it is refused)
}
SET_CHECK_INTENT = "admin.policy.set_check"
SET_GATE_INTENT = "admin.policy.set_gate"
SET_PROFILE_INTENT = "admin.repos.set_profile"
GATE_PURPOSES = {"set_gate": step_up_module.POLICY_SET_GATE, "set_profile": step_up_module.POLICY_SET_PROFILE}      # (the changes that can weaken an assessment gate, and the step-up purpose of each)
GATE_REASON_WORDS = ("Say why: this change can weaken an assessment gate, so a reason (reason, 1 to 200 characters) is required and goes into the history and the audit. Nothing was changed.")
STEP_UP_OPS = frozenset({"set_check", "set_gate", "set_profile"})      # (the changes whose confirm may carry ``step_up``)
SENSITIVE_GET_WORDS = ("A change to the check catalog carries the program it would run, and that is never sent in a web address. The Admin page asks for this preview with POST /api/v1/admin/preview "
                       "and the same {intent_type, target, params} in the body. Nothing was read or changed.")
# set_retry with ``operating`` edits an operating profile in the policies document, so its ``based_on`` is the policies version; without it the retry document is edited and
# ``based_on`` is the retry version (see the ``key`` chosen in ``plan``).
PARAMS = {
    "set_flag": {"based_on", "layer", "flag", "value"}, "set_gate": {"based_on", "enabled", "block_at_severity", "plan_digest"}, "set_allowlist": {"based_on", "dimension", "values", "add", "without"}, "set_limit": {"based_on", "limit", "value"},
    "set_retry": {"based_on", "max_retries", "delays", "action", "operating", "remove"}, "create_profile": {"based_on", "layer", "source", "operating"}, "delete_profile": {"based_on", "layer"},
    "set_profile": {"based_on", "profile", "plan_digest"}, "set_pool": {"based_on", "scope", "value", "limit", "on_unknown"}, "remove_pool": {"based_on"},
    "set_profile_option": {"based_on", "min_qualification_kind", "operating", "review_policy"}, "set_operating_option": {"based_on", "minimum_review", "verification_depth", "min_qualification_kind"},
    "create_review_policy": {"based_on", "copy"}, "delete_review_policy": {"based_on"},
    "set_check": {"based_on", "argv", "remove"},
    "set_review_rule": {"based_on", "rule_id", "mode", "risk", "task_kinds", "repositories", "max_changed_files", "max_changed_bytes", "reviewer_role", "min_tier", "remove", "position"},
}
RULE_FIELDS = ("mode", "risk", "task_kinds", "repositories", "max_changed_files", "max_changed_bytes", "reviewer_role", "min_tier")
LAYERS = ("policy", "operating")
SCOPES = ("all", "repository", "group")
SAMPLE = policy_rules.SAMPLE_REPOSITORIES
ON_UNKNOWN = ("refuse", "match")
OPTION_NAMES = ("min_qualification_kind", "operating", "review_policy")
OPERATING_OPTION_NAMES = ("minimum_review", "verification_depth", "min_qualification_kind")
GROUP_PREFIX = "group:"
VIA_WORKSTATION = "workstation"
VIA_ADMIN_PAGE, VIA_EMERGENCY, VIA_DEVICE = "an admin session on the Admin page", "the emergency administrator", "a device token"
# Truthful for inline, attempt-job and environment-node runs. The Kubernetes check Job path inspects in the pod and runs only a digest-pinned image.
CHECK_GUARANTEE = ("The program and the interpreter its first line names must be owned by root, with root-owned, non-writable directories above them, and are checked again immediately before each run on this controller, so no account other than root "
                   "can change them. Files the program reads from the candidate's workspace are the candidate's own code and are not covered. Root on the controller host remains the residual risk.")
UNCHANGED = "Nothing would change: {what}"
NEW_WORK = "A new version applies to new work, and a retry also takes it. Work that already started keeps the policy it was judged under, and its record keeps that policy's digest."
# The shared retry document is not part of an attempt's recorded policy: ``dispatch`` reads its newest version when a failure is recorded.
RETRY_NOW = "A new version of the shared retry rules also applies to work that already started: the controller reads the newest rules when work fails. A retry decision already recorded stays as it is."
# Pools are read at every claim (``capacity_controller``), whenever the task was created.
CAPACITY_NOW = ("A new capacity version is checked each time work takes a slot, also for work that was queued or started before the change, such as a retry. "
                "Running work is not stopped, and what it holds counts toward the new limits.")
# ``review_pipeline.run_automated_review`` resolves the review rules and the permission to skip model review when it reviews, not when the attempt was prepared.
REVIEW_NOW = ("A new version of review rules also reaches work that already started and is not yet reviewed. Such work prepared under a named review policy goes to a person if the review rules "
              "for its repository have changed by then. Such work prepared under the built-in default is reviewed by the rules in force at that time. A review already decided stays as it is.")
SKIP_NOW = ("Withdrawing the permission to skip model review also reaches work that already started and is not yet reviewed: where a review rule needs that permission, a person reviews the work. "
            "A review already decided stays as it is.")


def _review_reach(before: Mapping[str, Any], after: Mapping[str, Any], moves: Iterable[tuple[str, str]]) -> list[str]:
    """The notes about work already started, for repositories that go from policy profile ``was`` in ``before`` to ``now`` in ``after``."""
    def rules(body: Mapping[str, Any], profile: str) -> str | None:
        try:
            return resolve_review_policy(body, profile).digest
        except ConfigurationError:
            return None
    moves = list(moves)
    changed = any(rules(before, was) != rules(after, now) for was, now in moves)
    withdrawn = any(profile_permits_no_model_review(before, was) and not profile_permits_no_model_review(after, now) for was, now in moves)
    return [*([REVIEW_NOW] if changed else []), *([SKIP_NOW] if withdrawn else [])] or [NEW_WORK]


def _same_names(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[tuple[str, str]]:
    return [(name, name) for name in sorted(set(before.get("profiles") or {}) & set(after.get("profiles") or {}))]


class PolicyChangeError(ConductorError):
    """A plain refusal of a policy change; nothing was changed."""


def via_of(principal: Any) -> str:
    """How the request arrives: the workstation (the command line, with no session), the emergency administrator, a device token's admin session, or a device token."""
    method = getattr(principal, "auth_method", None)
    if method in {"local", "socket"}:
        return VIA_WORKSTATION
    if method == "emergency":
        return VIA_EMERGENCY
    return VIA_ADMIN_PAGE if getattr(principal, "via", "token") == "session" or getattr(principal, "token_id", None) else VIA_DEVICE


def _q(value: Any) -> str:
    return shlex.quote(str(value))


def workstation_command(op: str, target: str, params: Mapping[str, Any]) -> str:
    """The exact command that makes this change at the workstation (it mirrors the intent)."""
    layer = " --layer operating" if params.get("layer") == "operating" else ""
    if op == "set_flag":
        return f"forgecommand policy set flag {_q(target)} {_q(params.get('flag'))} {'true' if _truthy(params.get('value')) else 'false'}{layer}"
    if op == "set_gate":
        parts = [f"forgecommand policy set gate {_q(target)}"]
        if "enabled" in params:
            parts.append(f"--enabled {'true' if _truthy(params['enabled']) else 'false'}")
        if "block_at_severity" in params:
            parts.append(f"--severity {_q(str(params['block_at_severity']).lower())}")
        return " ".join(parts)
    if op == "set_allowlist":
        head = f"forgecommand policy set allowlist {_q(target)} {_q(params.get('dimension'))} "
        if "add" in params:
            return head + f"--add {_q(params['add'])}"
        if "without" in params:
            return head + f"--without {_q(params['without'])}"
        values = params.get("values")
        return head + ("--remove" if values is None else " ".join(_q(item) for item in values))
    if op == "set_limit":
        return f"forgecommand policy set limit {_q(target)} {_q(params.get('limit'))} " + ("--remove" if params.get("value") is None else _q(params.get("value")))
    if op == "set_check":
        # (the plan, the facts and the history never carry the program or its arguments)
        return f"forgecommand policy set check {_q(target)} " + ("--remove" if params.get("remove") else "-- PROGRAM [ARG ...]")
    if op == "create_review_policy":
        return f"forgecommand policy set review-policy create {_q(target)}" + (f" --copy {_q(params['copy'])}" if params.get("copy") else "")
    if op == "delete_review_policy":
        return f"forgecommand policy set review-policy delete {_q(target)}"
    if op == "set_review_rule":
        if params.get("remove"):
            return f"forgecommand policy set review-rule {_q(target)} {_q(params.get('rule_id'))} --remove"
        parts = [f"forgecommand policy set review-rule {_q(target)} {_q(params.get('rule_id'))}"]
        for name, flag in (("mode", "mode"), ("risk", "risk"), ("task_kinds", "task-kinds"), ("repositories", "repositories"), ("max_changed_files", "max-changed-files"), ("max_changed_bytes", "max-changed-bytes"),
                           ("reviewer_role", "reviewer-role"), ("min_tier", "min-tier"), ("position", "position")):
            if name in params and params[name] is not None:
                value = ",".join(str(item) for item in params[name]) if isinstance(params[name], list) else params[name]
                parts.append(f"--{flag} {_q(value)}")
        return " ".join(parts)
    if op == "set_profile_option":
        if "review_policy" in params:
            return f"forgecommand policy set profile-option {_q(target)} " + ("--no-review-policy" if params["review_policy"] is None else f"--review-policy {_q(params['review_policy'])}")
        if "operating" in params:
            return f"forgecommand policy set profile-option {_q(target)} " + ("--no-operating" if params["operating"] is None else f"--operating {_q(params['operating'])}")
        return f"forgecommand policy set profile-option {_q(target)} --min-qualification-kind {_q(params.get('min_qualification_kind'))}"
    if op == "set_operating_option":
        parts = [f"forgecommand policy set operating-option {_q(target)}"]
        for name, flag in (("minimum_review", "minimum-review"), ("verification_depth", "verification-depth"), ("min_qualification_kind", "min-qualification-kind")):
            if name in params:
                parts.append(f"--clear-{flag}" if params[name] is None else f"--{flag} {_q(params[name])}")
        return " ".join(parts)
    if op == "set_retry":
        parts = [f"forgecommand policy set retry {_q(target)}"]
        if params.get("operating"):
            parts.append(f"--operating {_q(params['operating'])}")
        if params.get("remove"):
            parts.append("--remove")
        if "max_retries" in params:
            parts.append(f"--max-retries {_q(params['max_retries'])}")
        if "delays" in params:
            parts.append(f"--delays {_q(','.join(str(item) for item in params['delays']))}")
        if "action" in params:
            parts.append(f"--action {_q(params['action'])}")
        return " ".join(parts)
    if op == "create_profile":
        extra = f" --operating {_q(params['operating'])}" if params.get("operating") else ""
        if not params.get("source"):
            return f"forgecommand policy set create-profile --empty {_q(target)}{layer}"
        return f"forgecommand policy set create-profile {_q(params.get('source'))} {_q(target)}{layer}{extra}"
    if op == "delete_profile":
        return f"forgecommand policy set delete-profile {_q(target)}{layer}"
    if op == "set_profile":
        if target.startswith(GROUP_PREFIX):
            return f"forgecommand policy set repo-profile --group {_q(target[len(GROUP_PREFIX):])} {_q(params.get('profile'))}"
        return f"forgecommand policy set repo-profile {_q(target)} {_q(params.get('profile'))}"
    if op == "set_pool":
        scope = params.get("scope")
        where = "--all" if scope == "all" else f"--{scope} {_q(params.get('value'))}" if scope else ""
        extra = f" --on-unknown {_q(params['on_unknown'])}" if params.get("on_unknown") else ""
        return f"forgecommand limits set-pool {_q(target)} {where} {_q(params.get('limit'))}{extra}".replace("  ", " ")
    if op == "remove_pool":
        return f"forgecommand limits remove-pool {_q(target)}"
    return "forgecommand policy import policies.json"


def workstation_refusal(reasons: list[str], command: str, via: str) -> str:
    return (f"This change can be made only at the workstation, never from the Admin page, whoever is signed in there (an administrator, the emergency administrator or a device), "
            f"because {'; '.join(reasons[:3])}. It decides what the controller may do on its own, so it needs a person at the machine. You asked with {via}. Nothing was changed. "
            f"At the workstation run: {command}")


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in {"true", "on", "yes"})


def _bool(value: Any, what: str) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower() if isinstance(value, str) else None
    if text in {"true", "on", "yes"}:
        return True
    if text in {"false", "off", "no"}:
        return False
    raise PolicyChangeError(f"{what} is either true or false, not {str(value)[:40]!r}. Nothing was changed.")


def _integer(value: Any, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        if isinstance(value, str) and value.strip().lstrip("-").isdigit():
            value = int(value.strip())
        else:
            raise PolicyChangeError(f"{what} is a whole number from {low} to {high}, not {str(value)[:40]!r}. Nothing was changed.")
    if not low <= value <= high:
        raise PolicyChangeError(f"{what} is a whole number from {low} to {high}, not {value}. Nothing was changed.")
    return value


@dataclass
class Plan:
    """What a change would do, before it is made.  Read-only; ``blocked`` says why it cannot be done."""
    op: str
    target: str
    params: dict[str, Any]
    title: str = ""
    confirm: str = "Confirm"
    lines: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    weakened: list[dict[str, Any]] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)          # why only the workstation may make it
    command: str = ""
    blocked: str | None = None
    unchanged: bool = False
    affected: list[str] = field(default_factory=list)         # repositories whose rules change
    docs: dict[str, dict[str, Any]] = field(default_factory=dict)
    heads: dict[str, int] = field(default_factory=dict)
    members: list[str] = field(default_factory=list)
    per_repository: list[dict[str, Any]] = field(default_factory=list)
    argv_sha256: str | None = None                            # (a check's program as a digest only; ``binding`` is what a step-up proof is earned for)
    gate_weakened: bool = False                               # (PX-6a: the change turns an assessment gate off or lowers where it blocks, for a policy profile or for a repository's profile)

    @property
    def plan_digest(self) -> str | None:
        """PX-6a: for an assessment-gate change that would be made, the digest of the stored change it describes, which a step-up proof is earned for.  ``set_gate``: the version it is based on and the
        policies it would write.  ``set_profile``: the policies version, the profile and every repository's current profile, with the exact member list of a group (so a membership or assignment that
        moved since the preview gives another digest)."""
        if self.blocked is not None:
            return None
        if self.op == "set_gate" and POLICIES in self.docs:
            return digest_of({"op": self.op, "target": self.target, "versions": dict(self.heads), "policies": self.docs[POLICIES]})
        if self.op == "set_profile" and self.per_repository:
            return digest_of({"op": self.op, "target": self.target, "versions": dict(self.heads), "profile": self.params.get("profile"), "members": sorted(self.members),
                              "repositories": [{key: entry.get(key) for key in ("repository", "was", "now", "changes", "detach")} for entry in self.per_repository]})
        return None

    @property
    def binding(self) -> str | None:
        return None if self.op != "set_check" else ("remove" if self.params.get("remove") is True else self.argv_sha256)

    def public(self) -> dict[str, Any]:
        return {"op": self.op, "target": self.target, "title": self.title, "lines": list(self.lines), "notes": list(self.notes), "weakened": [dict(item) for item in self.weakened],
                "workstation_only": bool(self.reasons), "workstation_reasons": list(self.reasons), "command": self.command, "blocked": self.blocked, "unchanged": self.unchanged,
                "affected_repositories": list(self.affected), "versions": dict(self.heads), "repositories": list(self.per_repository),
                **({"argv_sha256": self.argv_sha256, "binding": self.binding} if self.op == "set_check" else {}),
                **({"plan_digest": self.plan_digest, "weakens_gate": self.gate_weakened} if self.op in GATE_PURPOSES else {})}


_ZERO_NOTE = ("A limit of 0 stops all matching new work: nothing it names can start until the limit is raised.",)


class PolicyAdmin:
    """Plan and carry out policy, retry, capacity and profile-assignment changes (see the module docstring)."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None, store: PolicyStore | None = None, groups: Groups | None = None,
                 protected_profiles: Callable[[], set[str]] | None = None, step_ups: step_up_module.StepUpProofs | None = None) -> None:
        self.step_ups = step_ups      # (the service's one set of live proofs; ``None`` at the workstation command line, where a proof can never be spent)
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))
        self.store = store or PolicyStore(database, clock=self._clock)
        self.groups = groups or Groups(database, clock=self._clock)
        self._protected = protected_profiles or (lambda: set())

    # ------------------------------------------------------------------------------------------------------ reading
    def _bundle(self, connection: Any | None = None) -> dict[str, Current]:
        return {key: self.store.require(key, connection) for key in DOCUMENT_KEYS}

    def heads(self, connection: Any | None = None) -> dict[str, int]:
        found = self.store.heads(connection)
        return {key: found.get(key, 0) for key in DOCUMENT_KEYS}

    def _assignment_head(self, connection: Any | None = None) -> int:
        return int(self.db.query("SELECT COALESCE(MAX(assignment_id),0) FROM repository_profile_assignments", connection=connection)[0][0])

    def _repositories(self, connection: Any | None = None) -> dict[str, str]:
        return {str(row[0]): str(row[1]) for row in self.db.query("SELECT repository_id,policy_profile FROM repositories ORDER BY repository_id", connection=connection)}

    def _profile_deletion_problem(self, target: str, connection: Any | None, protected: set[str] | None) -> tuple[str, str] | None:
        """Why the policy profile ``target`` cannot be deleted now (a repository uses it, or it is the one new projects use): (the full sentence ``delete_profile`` refuses with, the short phrase an import
        gives), or ``None``.  The one place both ``delete_profile`` and an import's deletions ask (S1)."""
        using = sorted(name for name, profile in self._repositories(connection).items() if profile == target)
        if using:
            names = f"{', '.join(using[:5])}{' and more' if len(using) > 5 else ''}"
            return (f"The policy profile {target} is used by {names}, so it cannot be deleted. Assign those repositories another "
                    "profile first (forgecommand policy set repo-profile, or Policies on the Admin page). Nothing was changed.",
                    f"the policy profile {target[:60]} is used by {names}, so deleting it is refused until they have another profile")
        if target in (self._protected() if protected is None else protected):
            return (f"The policy profile {target} is the one new projects use (workspace_policy_profile in the controller configuration), so it cannot be deleted. Nothing was changed.",
                    f"the policy profile {target[:60]} is the one new projects use, so it cannot be deleted")
        return None

    def import_deletion_reasons(self, current: Mapping[str, Any], new: Mapping[str, Any], connection: Any | None = None, protected: set[str] | None = None) -> list[str]:
        """S1: the policy profiles an imported policies document would delete that ``delete_profile`` would refuse to delete (as short phrases; empty: every deletion is one an intent can make)."""
        was, now = current.get("profiles"), new.get("profiles")
        old_profiles: Mapping[Any, Any] = was if isinstance(was, Mapping) else {}
        kept: Mapping[Any, Any] = now if isinstance(now, Mapping) else {}
        protected = set(self._protected()) if protected is None else protected
        found = []
        for name in sorted(set(old_profiles) - set(kept), key=str):
            problem = self._profile_deletion_problem(str(name), connection, protected)
            if problem is not None:
                found.append(problem[1])
        return found

    @staticmethod
    def _import_deletion_sentence(reasons: list[str]) -> str:
        return (f"This file would delete {'; '.join(reasons)}. Assign those repositories another profile first (forgecommand policy set repo-profile), or keep the profile in the file; "
                "for the profile new projects use, keep it in the file or change workspace_policy_profile. Nothing was changed.")

    def _compose(self, document: Mapping[str, Any], profile: str) -> EffectivePolicy | None:
        try:
            return effective_policy_for(document, profile)
        except (OperatingPolicyRefusal, ConfigurationError, KeyError, TypeError):
            return None

    def facts(self, op: str, target: str, params: Mapping[str, Any]) -> dict[str, Any]:
        """The state a preview was computed from; a change whose state moved meanwhile is refused as "changed since you looked"."""
        facts: dict[str, Any] = {"op": op, "target": target, "versions": self.heads(), "assignments": self._assignment_head(),
                                 "params": {key: params[key] for key in sorted(params) if key not in {"actor", "reason", "argv", "step_up", "plan_digest"}}}
        if isinstance(params.get("argv"), list):
            facts["params"]["argv_sha256"] = argv_sha256(params["argv"])
        if op == "set_profile":
            if target.startswith(GROUP_PREFIX):
                try:
                    facts["members"] = self.groups.members(target[len(GROUP_PREFIX):])
                except GroupError:
                    facts["members"] = None
            facts["profiles"] = {name: profile for name, profile in self._repositories().items() if name == target or (facts.get("members") and name in facts["members"])}
        if op == "delete_profile":
            facts["in_use"] = sorted({profile for profile in self._repositories().values()})
        if op in {"set_pool", "remove_pool"}:
            facts["groups"] = sorted(self.groups.state())
        return facts

    # ----------------------------------------------------------------------------------------------------- validation
    def validate(self, op: str, target: str, params: Mapping[str, Any]) -> None:
        """The shape of a request, in plain words.  Raises ``PolicyChangeError``; touches nothing."""
        if op not in OPS:
            raise PolicyChangeError(f"{str(op)[:40]!r} is not a policy change. Nothing was changed.")
        extra = sorted(set(params) - PARAMS[op] - {"actor", "reason"} - ({"step_up"} if op in STEP_UP_OPS else set()))
        if extra:
            raise PolicyChangeError(f"This change does not take {', '.join(extra)}. It takes: {', '.join(sorted(PARAMS[op]))}. Nothing was changed.")
        if not isinstance(target, str) or not 1 <= len(target) <= 256 or any(ord(character) < 32 for character in target):
            raise PolicyChangeError("Name what to change (a profile, a failure class, a pool or a repository). Nothing was changed.")
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise PolicyChangeError("Say which version you looked at (based_on). Reload the page, or look at the policies again, and try again. Nothing was changed.")
        if "layer" in params and params["layer"] not in LAYERS:
            raise PolicyChangeError(f"The layer is policy (a policy profile) or operating (an operating profile), not {str(params['layer'])[:40]!r}. Nothing was changed.")
        if op == "set_flag":
            if "flag" not in params or "value" not in params:
                raise PolicyChangeError("Say which flag (flag) and its new value (value, true or false). Nothing was changed.")
            _bool(params["value"], "A flag")
        elif op == "set_gate":
            if not {"enabled", "block_at_severity"} & set(params):
                raise PolicyChangeError("Say what to change in the assessment gate: enabled (true or false), block_at_severity, or both. Nothing was changed.")
            if "plan_digest" in params and (not isinstance(params["plan_digest"], str) or step_up_module.PLAN_DIGEST.fullmatch(params["plan_digest"]) is None):
                raise PolicyChangeError("plan_digest is the digest the preview returned: 64 lowercase hexadecimal characters. Preview the change again. Nothing was changed.")
            if "enabled" in params and not isinstance(params["enabled"], bool):
                raise PolicyChangeError(f"enabled is true or false, not {str(params['enabled'])[:40]!r}. Nothing was changed.")
            if "block_at_severity" in params:
                level = params["block_at_severity"]
                if not isinstance(level, str) or level.strip().lower() not in BLOCK_LEVELS:
                    raise PolicyChangeError(f"The severity the gate blocks at is one of: {', '.join(BLOCK_LEVELS)}, not {str(level)[:40]!r}. Nothing was changed.")
        elif op == "set_allowlist":
            if params.get("dimension") not in ALLOWLIST_DIMENSIONS:
                raise PolicyChangeError(f"The dimension is one of: {', '.join(ALLOWLIST_DIMENSIONS)}. Nothing was changed.")
            given = [name for name in ("values", "add", "without") if name in params]
            if len(given) != 1:
                raise PolicyChangeError("Say what to change in the allowlist with exactly one of: values (the whole list, or null to remove it; an empty list admits nothing), add (one name to admit) or "
                                        "without (one name to stop admitting). A page sends one name at a time so that a long list fits. Nothing was changed.")
            values = params.get("values")
            if "values" in params and values is not None and (not isinstance(values, list) or len(values) > 64 or any(not isinstance(item, str) or not 1 <= len(item) <= 256 for item in values)):
                raise PolicyChangeError("values is a list of up to 64 names, or null to remove the allowlist (an empty list admits nothing). Nothing was changed.")
            for name in ("add", "without"):
                if name in params and (not isinstance(params[name], str) or not 1 <= len(params[name]) <= 256 or any(ord(character) < 32 for character in params[name])):
                    raise PolicyChangeError(f"{name} is one name of up to 256 characters. Nothing was changed.")
        elif op == "set_limit":
            if params.get("limit") not in LIMIT_NAMES:
                raise PolicyChangeError(f"The limit is one of: {', '.join(LIMIT_NAMES)}. Nothing was changed.")
            if "value" not in params:
                raise PolicyChangeError("Say the new value (value), or null to remove the limit. Nothing was changed.")
            if params["value"] is not None:
                _integer(params["value"], f"The limit {params['limit']}", 1, 1_000_000_000)
        elif op == "set_retry":
            if target not in {item.value for item in FailureClass}:
                raise PolicyChangeError(f"The failure class is one of: {', '.join(item.value for item in FailureClass)}. Nothing was changed.")
            if "operating" in params and (not isinstance(params["operating"], str) or not params["operating"]):
                raise PolicyChangeError("operating is the id of an existing operating profile, for example example-profile-v1. Nothing was changed.")
            if "remove" in params:
                if params["remove"] is not True or not params.get("operating"):
                    raise PolicyChangeError("remove is true, and only together with operating (it removes that operating profile's retry rule for the failure class; the shared retry rules are never removed). Nothing was changed.")
                if {"max_retries", "delays", "action"} & set(params):
                    raise PolicyChangeError("remove takes no other change. Nothing was changed.")
            elif not {"max_retries", "delays", "action"} & set(params):
                raise PolicyChangeError("Say what to change: max_retries, delays or action. Nothing was changed.")
            if params.get("operating") and "delays" in params:
                raise PolicyChangeError("An operating profile's retry rule holds a retry count and an action, not delays. Say max_retries, action or remove. Nothing was changed.")
            if "max_retries" in params:
                _integer(params["max_retries"], "max_retries", 0, 1000)
            if "delays" in params and (not isinstance(params["delays"], list) or any(isinstance(item, bool) or not isinstance(item, int) for item in params["delays"])):
                raise PolicyChangeError("delays is a list of whole numbers of seconds, for example [30, 120, 300]. Nothing was changed.")
            if "action" in params and params["action"] not in {item.value for item in RetryAction}:
                raise PolicyChangeError(f"The action is one of: {', '.join(item.value for item in RetryAction)}. Nothing was changed.")
        elif op == "create_profile":
            if not VERSIONED_ID.fullmatch(target):
                raise PolicyChangeError("A new profile gets a versioned id such as example-profile-v1 (lowercase letters, digits, . _ - and a final -v and a number). Nothing was changed.")
            if params.get("layer", "policy") == "policy" and (not isinstance(params.get("source"), str) or not params["source"]):
                raise PolicyChangeError("Say which existing profile to copy (source). Nothing was changed.")
            if "source" in params and params["source"] is not None and not isinstance(params["source"], str):
                raise PolicyChangeError("The profile to copy (source) is the name of an existing profile. Nothing was changed.")
            if params.get("operating") is not None and (not isinstance(params["operating"], str) or not params["operating"]):
                raise PolicyChangeError("The operating profile to use (operating) is the name of an existing operating profile. Nothing was changed.")
        elif op == "set_profile":
            if not isinstance(params.get("profile"), str) or not params["profile"]:
                raise PolicyChangeError("Say which policy profile to use (profile). Nothing was changed.")
            if "plan_digest" in params and (not isinstance(params["plan_digest"], str) or step_up_module.PLAN_DIGEST.fullmatch(params["plan_digest"]) is None):
                raise PolicyChangeError("plan_digest is the digest the preview returned: 64 lowercase hexadecimal characters. Preview the change again. Nothing was changed.")
            if target.startswith(GROUP_PREFIX):
                if not GROUP_ID.fullmatch(target[len(GROUP_PREFIX):]):
                    raise PolicyChangeError(f"A group target is written group:{'example-group'}. Nothing was changed.")
        elif op == "set_profile_option":
            given = [name for name in OPTION_NAMES if name in params]
            if len(given) != 1:
                raise PolicyChangeError(f"Say exactly one option of the policy profile to change: min_qualification_kind ({', '.join(QUALIFICATION_KINDS)}), operating (an operating profile id, or null to detach it) or review_policy (a review policy id, or null for the built-in default). Nothing was changed.")
            if given[0] == "review_policy" and params["review_policy"] is not None and (not isinstance(params["review_policy"], str) or not params["review_policy"]):
                raise PolicyChangeError("review_policy is the id of an existing review policy, or null to use the built-in default. Nothing was changed.")
            if given[0] == "min_qualification_kind" and params["min_qualification_kind"] not in QUALIFICATION_KINDS:
                raise PolicyChangeError(f"The minimum qualification is one of: {', '.join(QUALIFICATION_KINDS)}, not {str(params['min_qualification_kind'])[:40]!r}. Nothing was changed.")
            if given[0] == "operating" and params["operating"] is not None and (not isinstance(params["operating"], str) or not params["operating"]):
                raise PolicyChangeError("operating is the id of an existing operating profile, or null to detach it. Nothing was changed.")
        elif op == "set_check":
            if params.get("remove") is True:
                if "argv" in params:
                    raise PolicyChangeError("remove takes nothing else. Nothing was changed.")
            elif "remove" in params or not argv_valid(params.get("argv")):
                raise PolicyChangeError("Give the program and its arguments after `--`: 1 to 32 items, each 1 to 512 characters with no new line, for example "
                                        "`forgecommand policy set check example/repo/lint -- /usr/bin/example-tool --strict`, or use --remove. Nothing was changed.")
            elif not params["argv"][0].startswith("/"):
                raise PolicyChangeError("The program must be an absolute path (it starts with /), because the controller runs it without searching for it. Nothing was changed.")
        elif op == "create_review_policy":
            if "copy" in params and params["copy"] is not None and (not isinstance(params["copy"], str) or not params["copy"]):
                raise PolicyChangeError("The review policy to copy (copy) is the id of an existing review policy. Nothing was changed.")
        elif op == "set_review_rule":
            if not isinstance(params.get("rule_id"), str) or not params["rule_id"]:
                raise PolicyChangeError("Say which rule (rule_id). Nothing was changed.")
            if "remove" in params:
                if params["remove"] is not True or set(params) - {"based_on", "rule_id", "remove", "actor", "reason"}:
                    raise PolicyChangeError("remove is true and takes nothing else. Nothing was changed.")
            elif not set(RULE_FIELDS) & set(params) and "position" not in params:
                raise PolicyChangeError(f"Say what to change in the rule: {', '.join(RULE_FIELDS)} or position, or remove it. Nothing was changed.")
            if "position" in params:
                _integer(params["position"], "position", 1, MAX_RULES)
        elif op == "set_operating_option":
            if not set(OPERATING_OPTION_NAMES) & set(params):
                raise PolicyChangeError(f"Say what to change in the operating profile: {', '.join(OPERATING_OPTION_NAMES)} (null clears one). Nothing was changed.")
            allowed = {"minimum_review": tuple(MODE_STRICTNESS), "verification_depth": VERIFICATION_DEPTHS, "min_qualification_kind": QUALIFICATION_KINDS}
            for name, choices in allowed.items():
                if name in params and params[name] is not None and params[name] not in choices:
                    raise PolicyChangeError(f"{name} is one of: {', '.join(choices)} (or null to clear it), not {str(params[name])[:40]!r}. Nothing was changed.")
        elif op == "set_pool":
            if "on_unknown" in params and params["on_unknown"] not in ON_UNKNOWN:
                raise PolicyChangeError(f"on_unknown is one of: {', '.join(ON_UNKNOWN)}, not {str(params['on_unknown'])[:40]!r}. Nothing was changed.")
            if not POOL_ID.fullmatch(target) or target == PARALLELISM_POOL_ID:
                raise PolicyChangeError(f"A pool id is 1 to 64 letters, digits and . _ - (and not {PARALLELISM_POOL_ID!r}, which the controller keeps). Nothing was changed.")
            if "limit" not in params:
                raise PolicyChangeError("Say the pool's limit (limit): how many slots its matching work may use together. Nothing was changed.")
            _integer(params["limit"], "A pool's limit", 0, 1_000_000_000)
            if "scope" in params and params["scope"] not in SCOPES:
                raise PolicyChangeError(f"The scope is one of: {', '.join(SCOPES)}. Nothing was changed.")
            if params.get("scope") in {"repository", "group"} and not isinstance(params.get("value"), str):
                raise PolicyChangeError(f"Say which {params['scope']} the pool limits (value). Nothing was changed.")

    # -------------------------------------------------------------------------------------------------------- editing
    def _edit(self, op: str, target: str, params: Mapping[str, Any], docs: dict[str, dict[str, Any]], connection: Any | None, protected: set[str] | None = None) -> tuple[list[str], set[str]]:
        """Apply the change to private copies of the documents.  Returns (the lines that describe it, the document keys it touched)."""
        policies, retry, capacity = docs[POLICIES], docs[RETRY], docs[CAPACITY]
        if op == "set_check":
            return self._edit_check(target, params, policies, connection)
        if op == "set_flag":
            layer, flag, value = params.get("layer", "policy"), str(params["flag"]), _bool(params["value"], "A flag")
            flag = POLICY_FLAG_RENAMES.get(flag, flag)          # either spelling is accepted as input
            if flag in RETIRED_REQUIREMENT_FLAGS:
                raise PolicyChangeError(f"The flag {flag} was retired and does nothing, so it cannot be set. Nothing was changed.")
            if layer == "policy":
                body = (policies.get("profiles") or {}).get(target)
                if not isinstance(body, dict):
                    raise PolicyChangeError(f"There is no policy profile called {target[:60]!r}. The profiles are: {', '.join(sorted(policies.get('profiles') or {})[:8]) or 'none'}. Nothing was changed.")
                if flag not in (*PERMISSION_FLAGS, *ACTIVE_REQUIREMENT_FLAGS):
                    raise PolicyChangeError(f"{flag[:60]!r} is not a flag a policy profile has. The flags are: {', '.join((*PERMISSION_FLAGS, *ACTIVE_REQUIREMENT_FLAGS))}. Nothing was changed.")
                was_flags, conflicts = neutral_flags(body)
                if conflicts:
                    raise PolicyChangeError(f"The policy profile {target[:60]!r} cannot be changed: {conflict_words(conflicts)} Nothing was changed.")
                # The spelling the stored profile already holds is the one written (a profile holding neither follows the document), so an edit never turns a document an earlier release can read into one it refuses.
                for key in spellings_to_write(body, flag, neutral_elsewhere=document_holds_neutral_flag(policies)):
                    body[key] = value
                return [f"Profile {target}: {flag} {_show(was_flags.get(flag))} → {_show(value)}"], {POLICIES}
            entry = (policies.get(CATALOG_KEY) or {}).get(target)
            if not isinstance(entry, dict):
                raise PolicyChangeError(f"There is no operating profile called {target[:60]!r}. The operating profiles are: {', '.join(sorted(policies.get(CATALOG_KEY) or {})[:8]) or 'none'}. Nothing was changed.")
            if flag in ACTIVE_REQUIREMENT_FLAGS:
                section = "requirements"
            elif flag in (*PERMISSION_FLAGS, policy_rules.PUBLISH):
                section = "permissions"
            else:
                raise PolicyChangeError(f"{flag[:60]!r} is not a flag an operating profile has. Nothing was changed.")
            was_entry, conflicts = neutral_operating(entry)
            if conflicts:
                raise PolicyChangeError(f"The operating profile {target[:60]!r} cannot be changed: {conflict_words(conflicts)} Nothing was changed.")
            was = (was_entry.get(section) or {}).get(flag)
            written = entry.setdefault(section, {})
            for key in spellings_to_write(written, flag, neutral_elsewhere=document_holds_neutral_flag(policies)):
                written[key] = value
            return [f"Operating profile {target}: {flag} {_show(was)} → {_show(value)}"], {POLICIES}
        if op == "set_gate":
            body = (policies.get("profiles") or {}).get(target)
            if not isinstance(body, dict):
                raise PolicyChangeError(f"There is no policy profile called {target[:60]!r}. The profiles are: {', '.join(sorted(policies.get('profiles') or {})[:8]) or 'none'}. Nothing was changed.")
            was = policy_rules.gate_of(body.get(GATE_KEY))
            now = {"enabled": params["enabled"] if "enabled" in params else was["enabled"], "block_at": str(params["block_at_severity"]).strip().lower() if "block_at_severity" in params else was["block_at"]}
            if now != was or (GATE_KEY in body and gate_problem(body[GATE_KEY]) is not None):         # (a gate that already reads this way is left as stored, so the change is "nothing would change")
                body[GATE_KEY] = {"enabled": now["enabled"], "block_at_severity": now["block_at"]}
            problem = gate_problem(body[GATE_KEY]) if GATE_KEY in body else None
            if problem:
                raise PolicyChangeError(f"The assessment gate would not be valid: {problem}. Nothing was changed.")
            return [f"Profile {target}: assessment gate {policy_rules.gate_words(was)} → {policy_rules.gate_words(now)}"], {POLICIES}
        if op in {"set_allowlist", "set_limit"}:
            entry = (policies.get(CATALOG_KEY) or {}).get(target)
            if not isinstance(entry, dict):
                raise PolicyChangeError(f"There is no operating profile called {target[:60]!r}. Allowlists and limits belong to operating profiles: {', '.join(sorted(policies.get(CATALOG_KEY) or {})[:8]) or 'none exist yet'}. "
                                        "Create one by copying an existing one (forgecommand policy set create-profile, or Create a profile on the Admin page). Nothing was changed.")
            if op == "set_allowlist":
                dimension = str(params["dimension"])
                section = entry.setdefault("allowlists", {})
                was = section.get(dimension)
                if "add" in params:
                    values = sorted(set(was or []) | {str(params["add"])})
                elif "without" in params:
                    if was is None:
                        raise PolicyChangeError(f"The operating profile {target} has no allowlist for {dimension}, so there is nothing to take {str(params['without'])[:60]!r} out of. Nothing was changed.")
                    values = sorted(set(was) - {str(params["without"])})
                else:
                    values = params["values"]
                if len(values or []) > 64:
                    raise PolicyChangeError("An allowlist holds at most 64 names. Nothing was changed.")
                if values is None:
                    section.pop(dimension, None)
                else:
                    section[dimension] = sorted(set(values))
                if not section:
                    entry.pop("allowlists", None)
                return [f"Operating profile {target}: allowed {dimension} {_listed(was)} → {_listed(None if values is None else sorted(set(values)))}"], {POLICIES}
            name, value = str(params["limit"]), params["value"]
            section = entry.setdefault("limits", {})
            was = section.get(name)
            if value is None:
                section.pop(name, None)
            else:
                section[name] = _integer(value, f"The limit {name}", 1, 1_000_000_000)
            if not section:
                entry.pop("limits", None)
            return [f"Operating profile {target}: {name} {_show(was)} → {_show(section.get(name))}"], {POLICIES}
        if op == "set_profile_option":
            body = (policies.get("profiles") or {}).get(target)
            if not isinstance(body, dict):
                raise PolicyChangeError(f"There is no policy profile called {target[:60]!r}. The profiles are: {', '.join(sorted(policies.get('profiles') or {})[:8]) or 'none'}. Nothing was changed.")
            if "operating" in params:
                chosen = params["operating"]
                if chosen is not None and chosen not in (policies.get(CATALOG_KEY) or {}):
                    raise PolicyChangeError(f"There is no operating profile called {str(chosen)[:60]!r}. The operating profiles are: {', '.join(sorted(policies.get(CATALOG_KEY) or {})[:8]) or 'none exist yet'}. "
                                            "Create one first: forgecommand policy set create-profile --empty example-profile-v1 --layer operating. Nothing was changed.")
                was = body.get("operating_profile")
                if chosen is None:
                    body.pop("operating_profile", None)
                else:
                    body["operating_profile"] = chosen
                return [f"Profile {target}: operating profile {_show(was)} → {_show(chosen)}"], {POLICIES}
            if "review_policy" in params:
                chosen = params["review_policy"]
                if chosen is not None and chosen not in (policies.get("review_policies") or {}):
                    raise PolicyChangeError(f"There is no review policy called {str(chosen)[:60]!r}. The review policies are: {', '.join(sorted(policies.get('review_policies') or {})[:8]) or 'none exist yet'}. "
                                            "Create one first: forgecommand policy set review-policy create example-review-policy. Nothing was changed.")
                was = body.get("review_policy")
                if chosen is None:
                    body.pop("review_policy", None)
                else:
                    body["review_policy"] = chosen
                return [f"Profile {target}: review policy {_show(was) if was else 'the built-in default'} → {chosen or 'the built-in default'}"], {POLICIES}
            kind = params["min_qualification_kind"]
            was = body.get("min_qualification_kind")
            body["min_qualification_kind"] = kind
            return [f"Profile {target}: minimum qualification {_show(was)} → {kind}"], {POLICIES}
        if op in {"create_review_policy", "delete_review_policy", "set_review_rule"}:
            return self._edit_review(op, target, params, policies)
        if op == "set_operating_option":
            entry = (policies.get(CATALOG_KEY) or {}).get(target)
            if not isinstance(entry, dict):
                raise PolicyChangeError(f"There is no operating profile called {target[:60]!r}. The operating profiles are: {', '.join(sorted(policies.get(CATALOG_KEY) or {})[:8]) or 'none exist yet'}. "
                                        "Create one first: forgecommand policy set create-profile --empty example-profile-v1 --layer operating. Nothing was changed.")
            lines = []
            options: tuple[tuple[str, str | None, str], ...] = (("minimum_review", "review", "minimum_mode"), ("verification_depth", "verification", "minimum_depth"), ("min_qualification_kind", None, "min_qualification_kind"))
            for name, sub, key in options:
                if name not in params:
                    continue
                holder = entry if sub is None else entry.setdefault(sub, {})
                was, value = holder.get(key), params[name]
                if value is None:
                    holder.pop(key, None)
                else:
                    holder[key] = value
                if sub is not None and not holder:
                    entry.pop(sub, None)
                lines.append(f"Operating profile {target}: {name.replace('_', ' ')} {_show(was)} → {_show(value)}")
            return lines, {POLICIES}
        if op == "set_retry" and params.get("operating"):
            entry = (policies.get(CATALOG_KEY) or {}).get(params["operating"])
            if not isinstance(entry, dict):
                raise PolicyChangeError(f"There is no operating profile called {str(params['operating'])[:60]!r}. The operating profiles are: {', '.join(sorted(policies.get(CATALOG_KEY) or {})[:8]) or 'none exist yet'}. Nothing was changed.")
            section = entry.setdefault("retry", {})
            was = dict(section[target]) if isinstance(section.get(target), dict) else None
            if params.get("remove"):
                if was is None:
                    raise PolicyChangeError(f"The operating profile {params['operating']} has no retry rule for {target}, so there is nothing to remove. Nothing was changed.")
                del section[target]
                if not section:
                    entry.pop("retry", None)
                return [f"Operating profile {params['operating']}: retry rule {target} {_overlay_rule(was)} → removed (the shared retry rule applies)"], {POLICIES}
            rule = section.setdefault(target, {})
            if "max_retries" in params:
                rule["max_retries"] = _integer(params["max_retries"], "max_retries", 0, 1000)
            if "action" in params:
                rule["action"] = str(params["action"])
            return [f"Operating profile {params['operating']}: retry rule {target} {_overlay_rule(was)} → {_overlay_rule(rule)}"], {POLICIES}
        if op == "set_retry":
            rules = explicit_rules(retry)
            if not isinstance(rules, dict):
                raise PolicyChangeError("The stored retry rules are not in the expected form. Import a corrected file: forgecommand policy import policies.json. Nothing was changed.")
            retry["rules"] = rules          # (the compact generated form means "no retries at all"; it is made explicit before one rule is edited)
            rule = rules.get(target)
            if not isinstance(rule, dict):
                raise PolicyChangeError(f"There is no retry rule for {target}. Nothing was changed.")
            was = dict(rule)
            if "max_retries" in params:
                rule["max_retries"] = _integer(params["max_retries"], "max_retries", 0, 1000)
            if "delays" in params:
                rule["delays_seconds"] = [_integer(item, "A delay", 0, 7 * 24 * 3600) for item in params["delays"]]
                if not rule["delays_seconds"]:
                    rule.pop("delays_seconds")
            if "action" in params:
                rule["action"] = str(params["action"])
            return [f"Retry rule {target}: {_rule(was)} → {_rule(rule)}"], {RETRY}
        if op == "create_profile":
            layer = params.get("layer", "policy")
            source = str(params.get("source") or "")
            if layer == "policy":
                profiles = policies.setdefault("profiles", {})
                if target in profiles:
                    raise PolicyChangeError(f"There is already a policy profile called {target!r}. Choose a new versioned id. Nothing was changed.")
                if not isinstance(profiles.get(source), dict):
                    raise PolicyChangeError(f"There is no policy profile called {source[:60]!r} to copy. The profiles are: {', '.join(sorted(profiles)[:8]) or 'none'}. Nothing was changed.")
                profiles[target] = copy.deepcopy(profiles[source])
                lines = [f"Create the policy profile {target} as a copy of {source}."]
                operating = params.get("operating")
                if operating:
                    if operating not in (policies.get(CATALOG_KEY) or {}):
                        raise PolicyChangeError(f"There is no operating profile called {str(operating)[:60]!r}. Nothing was changed.")
                    profiles[target]["operating_profile"] = operating
                    lines.append(f"It uses the operating profile {operating}.")
                return lines, {POLICIES}
            catalog = policies.setdefault(CATALOG_KEY, {})
            if target in catalog:
                raise PolicyChangeError(f"There is already an operating profile called {target!r}. Choose a new versioned id. Nothing was changed.")
            if not source:
                catalog[target] = {"schema_version": "1.0", "profile_id": target, "version": "1"}      # empty: it tightens nothing until a rule is added to it
                return [f"Create the operating profile {target}, with no rules yet. No policy profile uses it until one names it."], {POLICIES}
            if not isinstance(catalog.get(source), dict):
                raise PolicyChangeError(f"There is no operating profile called {source[:60]!r} to copy. The operating profiles are: {', '.join(sorted(catalog)[:8]) or 'none'}. Nothing was changed.")
            catalog[target] = {**copy.deepcopy(catalog[source]), "profile_id": target, "version": "1"}
            return [f"Create the operating profile {target} as a copy of {source}. No policy profile uses it until one names it."], {POLICIES}
        if op == "delete_profile":
            layer = params.get("layer", "policy")
            if layer == "policy":
                profiles = policies.get("profiles") or {}
                if target not in profiles:
                    raise PolicyChangeError(f"There is no policy profile called {target[:60]!r}. Nothing was changed.")
                blocked = self._profile_deletion_problem(target, connection, protected)
                if blocked is not None:
                    raise PolicyChangeError(blocked[0])
                del profiles[target]
                return [f"Delete the policy profile {target}. Its history stays in the earlier versions."], {POLICIES}
            catalog = policies.get(CATALOG_KEY) or {}
            if target not in catalog:
                raise PolicyChangeError(f"There is no operating profile called {target[:60]!r}. Nothing was changed.")
            using = sorted(name for name, body in (policies.get("profiles") or {}).items() if isinstance(body, dict) and body.get("operating_profile") == target)
            if using:
                raise PolicyChangeError(f"The operating profile {target} is used by the policy profile(s) {', '.join(using[:5])}, so it cannot be deleted. Change those first. Nothing was changed.")
            del catalog[target]
            if not catalog:
                policies.pop(CATALOG_KEY, None)
            return [f"Delete the operating profile {target}."], {POLICIES}
        if op == "set_pool":
            pools = capacity.setdefault("pools", [])
            limit = _integer(params["limit"], "A pool's limit", 0, 1_000_000_000)
            existing = next((pool for pool in pools if pool.get("pool_id") == target), None)
            scope, value = params.get("scope"), params.get("value")
            if existing is not None:
                was = existing["limit"]
                if scope is not None and _pool_scope(existing) != (scope, value if scope != "all" else None):
                    raise PolicyChangeError(f"The pool {target} already limits {_pool_words(existing)}. Only its limit can be changed here; to limit something else, use another pool id. Nothing was changed.")
                existing["limit"] = limit
                lines = [f"Pool {target} ({_pool_words(existing)}): limit {was} → {limit}"] if limit != was or "on_unknown" not in params else []
                if "on_unknown" in params:
                    was_unknown = existing.get("on_unknown", "refuse")
                    existing["on_unknown"] = params["on_unknown"]
                    if was_unknown != params["on_unknown"]:
                        lines.append(f"Pool {target}: work whose details are unknown is {_unknown_words(was_unknown)} → {_unknown_words(params['on_unknown'])}")
                return [*lines, *_ZERO_NOTE[:limit == 0]], {CAPACITY}
            if scope is None:
                raise PolicyChangeError(f"There is no pool called {target}. To create one, say what it limits: all work (--all), one repository (--repository ID) or a group (--group ID) at the command line, or the same choice on the Admin page. Nothing was changed.")
            if scope == "all":
                selector: dict[str, list[str]] = {"global": ["all"]}
            elif scope == "repository":
                if value not in self._repositories(connection):
                    raise PolicyChangeError(f"{str(value)[:80]!r} is not a registered repository (see `forgecommand repo list`). Nothing was changed.")
                selector = {"repository": [str(value)]}
            else:
                if value not in self.groups.state(connection):
                    raise PolicyChangeError(f"There is no group called {str(value)[:60]!r}. Create it first: forgecommand groups create example-group --label 'Example group' at the workstation, or in Groups on the Admin page. Nothing was changed.")
                selector = {GROUP_DIMENSION: [str(value)]}
            pool = {"pool_id": target, "selector": selector, "group_by": [], "limit": limit, "unit": "slots", "on_unknown": params.get("on_unknown", "refuse")}
            pools.append(pool)
            return [f"Create the pool {target}: at most {limit} slot(s) at a time for {_pool_words(pool)}, counted together.", *([f"Work whose details are unknown is {_unknown_words(pool['on_unknown'])}."] if pool["on_unknown"] != "refuse" else []), *_ZERO_NOTE[:limit == 0]], {CAPACITY}
        if op == "remove_pool":
            pools = capacity.get("pools") or []
            existing = next((pool for pool in pools if pool.get("pool_id") == target), None)
            if existing is None:
                raise PolicyChangeError(f"There is no pool called {target[:60]!r}. Nothing was changed.")
            capacity["pools"] = [pool for pool in pools if pool is not existing]
            still = "The remaining pools and the worker limit still apply to it." if capacity["pools"] else "No pool limits that work together any more. The worker limit and each model's slots still apply."
            return [f"Remove the pool {target} ({_pool_words(existing)}, limit {existing['limit']}). {still}"], {CAPACITY}
        raise PolicyChangeError("That is not a change this controller makes. Nothing was changed.")

    def _edit_check(self, target: str, params: Mapping[str, Any], policies: dict[str, Any], connection: Any | None) -> tuple[list[str], set[str]]:
        """Add, replace or remove one repository-bound entry of the check catalog.  Lines carry the digest of the command, never the command."""
        catalog = policies.get("check_catalog")
        if not isinstance(catalog, dict):
            catalog = policies["check_catalog"] = {"schema_version": "1.0", "checks": {}}
        checks = catalog.setdefault("checks", {})
        if params.get("remove"):
            if target not in checks:
                raise PolicyChangeError(f"There is no check {target[:100]!r} in the check catalog (see `forgecommand policy show`). Nothing was changed.")
            was = checks.pop(target)
            note = " It is not tied to a repository (it was approved before checks named one)." if not isinstance(was, dict) or "repository" not in was else ""
            return [f"Remove the check {target} (command digest {argv_sha256(was['argv'])[:16]}).{note} A FULL-verified repository runs a different set of checks."], {POLICIES}
        registered = self._repositories(connection)
        repository = max((name for name in registered if target.startswith(name + "/")), key=len, default=None)
        example = "example/repo/lint"
        if repository is None or not CHECK_NAME.fullmatch(target[len(repository) + 1:]):
            raise PolicyChangeError(f"A check is named <repository id>/<check>, for example {example}, where the repository id is registered (see `forgecommand repo list`) and the check is 1 to 64 letters, digits, . _ - . "
                                    f"{target[:100]!r} does not name a registered repository that way. Nothing was changed.")
        argv = list(params["argv"])
        inspected = check_program_rules.resolve_and_inspect(argv[0])
        if isinstance(inspected, check_program_rules.Refused):
            raise PolicyChangeError(f"{inspected.words} Nothing was changed.")
        entry = {"argv": argv, "repository": repository}
        if not entry_shape_ok(target, entry):
            raise PolicyChangeError(f"{target[:100]!r} is not a usable check id (at most 200 characters). Nothing was changed.")
        was = checks.get(target)
        checks[target] = entry
        verb = "Replace" if was is not None else "Add"
        return [f"{verb} the check {target}: it runs for the repository {repository} only (command digest {argv_sha256(argv)[:16]}).",
                CHECK_GUARANTEE], {POLICIES}

    @staticmethod
    def _edit_review(op: str, target: str, params: Mapping[str, Any], policies: dict[str, Any]) -> tuple[list[str], set[str]]:
        """Create or delete a review policy, or change one of its rules.  Whether a rule or a policy is valid is decided by the review policy parser alone."""
        catalog = policies.get("review_policies")
        if catalog is None:
            catalog = {}
        known = ", ".join(sorted(catalog)[:8]) or "none exist yet"
        if op == "create_review_policy":
            if target in catalog:
                raise PolicyChangeError(f"There is already a review policy called {target[:60]!r}. Choose a new id. Nothing was changed.")
            source = params.get("copy")
            if source:
                if not isinstance(catalog.get(source), dict):
                    raise PolicyChangeError(f"There is no review policy called {str(source)[:60]!r} to copy. The review policies are: {known}. Nothing was changed.")
                rules = copy.deepcopy(catalog[source].get("rules"))
                line = f"Create the review policy {target} as a copy of {source}. No policy profile uses it until one names it."
            else:
                rules = [{"rule_id": "legacy-default", "match": {"risk": ["LOW", "MEDIUM"]}, "mode": "CROSS_MODEL", "reviewer": {"role": "review", "min_tier": None, "independence": "MODEL"}, "on_unavailable": ON_UNAVAILABLE}]
                line = f"Create the review policy {target} with the built-in default's rules (LOW and MEDIUM risk get a cross-model review). No policy profile uses it until one names it."
            body = {"schema_version": "1.0", "policy_id": target, "version": "1", "rules": rules}
            try:
                parse_review_policy(body)
            except ConfigurationError as exc:
                raise PolicyChangeError(f"{exc}. Nothing was changed.") from None
            policies["review_policies"] = {**catalog, target: body}
            return [line], {POLICIES}
        body = catalog.get(target)
        if not isinstance(body, dict):
            raise PolicyChangeError(f"There is no review policy called {target[:60]!r}. The review policies are: {known}. Nothing was changed.")
        if op == "delete_review_policy":
            using = sorted(name for name, profile in (policies.get("profiles") or {}).items() if isinstance(profile, dict) and profile.get("review_policy") == target)
            if using:
                raise PolicyChangeError(f"The review policy {target} is used by the policy profile(s) {', '.join(using[:5])}{' and more' if len(using) > 5 else ''}, so it cannot be deleted. Point each one at another review policy, "
                                        f"or at the built-in default, first: forgecommand policy set profile-option {using[0]} --no-review-policy. Nothing was changed.")
            del catalog[target]
            if not catalog:
                policies.pop("review_policies", None)
            return [f"Delete the review policy {target}. Its history stays in the earlier versions."], {POLICIES}
        rules = body.setdefault("rules", [])
        rule_id = str(params["rule_id"])
        index = next((position for position, item in enumerate(rules) if isinstance(item, dict) and item.get("rule_id") == rule_id), None)
        if params.get("remove"):
            if index is None:
                raise PolicyChangeError(f"The review policy {target} has no rule called {rule_id[:60]!r}. Its rules are: {', '.join(str(item.get('rule_id')) for item in rules[:8] if isinstance(item, dict)) or 'none'}. Nothing was changed.")
            was = rules.pop(index)
            return [f"Review policy {target}: remove the rule {rule_id} ({_review_rule_words(was)})"], {POLICIES}
        existing = rules[index] if index is not None else None
        if existing is None and "mode" not in params:
            raise PolicyChangeError(f"The review policy {target} has no rule called {rule_id[:60]!r}. To add it, say its mode (mode) and the risks it covers (risk). Nothing was changed.")
        raw = copy.deepcopy(existing) if existing is not None else {"rule_id": rule_id, "match": {}, "mode": None, "reviewer": None, "on_unavailable": ON_UNAVAILABLE}
        match = raw.setdefault("match", {})
        for name, key in (("risk", "risk"), ("task_kinds", "task_kinds"), ("repositories", "repositories"), ("max_changed_files", "max_changed_files"), ("max_changed_bytes", "max_changed_bytes")):
            if name in params:
                if params[name] is None:
                    match.pop(key, None)
                else:
                    match[key] = params[name]
        if "mode" in params:
            raw["mode"] = params["mode"]
        reviewer = raw.get("reviewer") if isinstance(raw.get("reviewer"), dict) else None
        if raw["mode"] in MODEL_MODES or "reviewer_role" in params or "min_tier" in params:
            reviewer = dict(reviewer or {"role": "review", "min_tier": None})
            if "reviewer_role" in params:
                reviewer["role"] = params["reviewer_role"]
            if "min_tier" in params:
                reviewer["min_tier"] = params["min_tier"]
            reviewer["independence"] = _INDEPENDENCE.get(raw["mode"])
        else:
            reviewer = None
        raw["reviewer"] = reviewer
        try:
            parse_review_rule(raw)
        except ConfigurationError as exc:
            raise PolicyChangeError(f"{exc}. Nothing was changed.") from None
        was = rules.pop(index) if index is not None else None
        place = index if index is not None else len(rules)
        if "position" in params:
            place = int(params["position"]) - 1
            if place > len(rules):
                raise PolicyChangeError(f"The review policy {target} has {len(rules) + (0 if was is None else 1)} rule(s), so the position is from 1 to {len(rules) + (0 if was is None else 1)}. Nothing was changed.")
        rules.insert(place, raw)
        if was is None:
            return [f"Review policy {target}: add the rule {rule_id} at position {place + 1}: {_review_rule_words(raw)}"], {POLICIES}
        lines = []
        if was != raw:
            lines.append(f"Review policy {target}: rule {rule_id}: {_review_rule_words(was)} → {_review_rule_words(raw)}")
        if place != index:
            lines.append(f"Review policy {target}: rule {rule_id} moves from position {index + 1} to position {place + 1}")
        return lines or [f"Review policy {target}: rule {rule_id} is unchanged"], {POLICIES}

    # --------------------------------------------------------------------------------------------------------- planning
    def plan(self, op: str, target: str, params: Mapping[str, Any], *, via: str, connection: Any | None = None, protected: set[str] | None = None, catalog_proof: bool = False) -> Plan:
        """What the change would do, in plain words, and every rule it weakens.  Read-only.  ``connection`` is the write transaction when the change is about to be made.

        ``catalog_proof`` (P8-04 b1b) says that a step-up proof is, or will be, presented for a check-catalog change: for an admin session only, and only when that is the change's sole
        workstation-only reason, it is then not blocked (see ``catalog_accepted``)."""
        self.validate(op, target, params)
        params = {key: value for key, value in params.items() if key not in {"actor", "reason", "step_up"}}
        plan = Plan(op, target, dict(params))
        if op == "set_check" and argv_valid(params.get("argv")):
            plan.argv_sha256 = argv_sha256(params["argv"])
        plan.command = workstation_command(op, target, params)
        try:
            bundle = self._bundle(connection)
        except PolicyStoreError as exc:
            plan.blocked = str(exc)
            return plan
        plan.heads = {key: current.version for key, current in bundle.items()}
        if op == "set_profile":
            return self._plan_profile(plan, bundle, connection, via)
        key = POLICIES if op in POLICY_OPS or (op == "set_retry" and params.get("operating")) else RETRY if op == "set_retry" else CAPACITY
        if int(params["based_on"]) != bundle[key].version:
            plan.blocked = f"These {WORDS[key].replace('the ', '')} changed since you looked (you saw version {params['based_on']}, the newest is {bundle[key].version}); review them again."
        docs = {name: copy.deepcopy(current.document) for name, current in bundle.items()}
        try:
            lines, touched = self._edit(op, target, params, docs, connection, protected)
        except PolicyChangeError as exc:
            plan.blocked = plan.blocked or str(exc)
            plan.title = _TITLES[op]
            return plan
        plan.unchanged = all(digest_of(docs[name]) == bundle[name].digest for name in touched)       # (before the version label moves: the same rule is not a new version)
        plan.lines = lines
        plan.docs = {name: docs[name] for name in touched}
        plan.title, plan.confirm = _TITLES[op], _CONFIRMS[op]
        for name in touched:
            found = problems_of(name, docs[name])
            if found and plan.blocked is None:
                plan.blocked = (f"{WORDS[name].capitalize()} would not be valid after this change: {'; '.join(found[:2])}. A document that is not valid is never stored, so this is not done.")
        if plan.unchanged and plan.blocked is None:
            plan.blocked = UNCHANGED.format(what="the rule already has this value.")
        if op == "set_gate" and plan.blocked is None and "plan_digest" in params and params["plan_digest"] != plan.plan_digest:
            plan.blocked = "The change you previewed is not the change that would be made now: the policies changed since you looked. Review it again."          # (a confirm is bound to the preview it was shown)
        before = {name: bundle[name].document for name in touched}
        self._weakened(plan, before, plan.docs, bundle, connection)
        plan.reasons = policy_rules.workstation_only_reasons(bundle[POLICIES].document, docs[POLICIES]) if POLICIES in touched else []
        self._finish(plan, via, catalog_proof)
        if POLICIES in touched:
            plan.notes.extend(_review_reach(before[POLICIES], plan.docs[POLICIES], _same_names(before[POLICIES], plan.docs[POLICIES])))
        else:
            plan.notes.append(RETRY_NOW if RETRY in touched else CAPACITY_NOW)
        return plan

    @staticmethod
    def catalog_accepted(op: str, reasons: list[str], via: str, catalog_proof: bool) -> bool:
        """Whether a check-catalog change may go ahead for someone who is not at the workstation: a proof is presented, the person is an administrator's Admin page session, and the check
        catalog is the ONLY reason it is workstation-only (a request that also grants an authority flag stays workstation-only)."""
        return bool(catalog_proof and op == "set_check" and via == VIA_ADMIN_PAGE and reasons == [policy_rules.CHECK_CATALOG_REASON])

    def _finish(self, plan: Plan, via: str, catalog_proof: bool = False) -> None:
        """The workstation-only rule is stated before any other reason: for every principal but the workstation the change is blocked, with the exact command."""
        if plan.reasons and via != VIA_WORKSTATION and not self.catalog_accepted(plan.op, plan.reasons, via, catalog_proof):
            plan.blocked = workstation_refusal(plan.reasons, plan.command, via)

    def _weakened(self, plan: Plan, before: Mapping[str, Mapping[str, Any]], after: Mapping[str, Mapping[str, Any]], bundle: Mapping[str, Current], connection: Any | None) -> None:
        items: list[dict[str, Any]] = []
        if POLICIES in after:
            old, new = before[POLICIES], after[POLICIES]
            for name in sorted(set(old.get("profiles") or {}) & set(new.get("profiles") or {})):
                items.extend(policy_rules.weakened_rules(policy_rules.view_of_policy_profile(old["profiles"][name]), policy_rules.view_of_policy_profile(new["profiles"][name]), where=f"profile {name}"))
            for name in sorted(set(old.get(CATALOG_KEY) or {}) & set(new.get(CATALOG_KEY) or {})):
                items.extend(policy_rules.weakened_rules(policy_rules.view_of_operating_profile(old[CATALOG_KEY][name]), policy_rules.view_of_operating_profile(new[CATALOG_KEY][name]),
                                                         where=f"operating profile {name}"))
            changed = {name for name in set(old.get("profiles") or {}) | set(new.get("profiles") or {}) if (old.get("profiles") or {}).get(name) != (new.get("profiles") or {}).get(name)}
            changed_operating = {name for name in set(old.get(CATALOG_KEY) or {}) | set(new.get(CATALOG_KEY) or {}) if (old.get(CATALOG_KEY) or {}).get(name) != (new.get(CATALOG_KEY) or {}).get(name)}
            changed |= {name for name, body in {**(old.get("profiles") or {}), **(new.get("profiles") or {})}.items() if isinstance(body, dict) and body.get("operating_profile") in changed_operating}
            profiles_in_use = self._repositories(connection)
            using = sorted(repo for repo, profile in profiles_in_use.items() if profile in changed)
            plan.affected = using
            for repository in using[:SAMPLE]:
                profile = profiles_in_use[repository]
                was, now = self._compose(old, profile), self._compose(new, profile)
                if was is None or now is None:
                    continue
                effect = policy_rules.weakened_rules(policy_rules.view_of_effective(was), policy_rules.view_of_effective(now), where=f"repository {repository}")
                items.extend(effect)
            # P8-04 c1b: what the review a change gets would now be, judged on the outcome of the decision itself, for every registered repository.
            review = policy_rules.review_outcome_weakenings(old, new, profiles_in_use)
            items.extend(review)
            plan.affected = sorted(set(plan.affected) | {item["where"][len("repository "):] for item in review if item["where"].startswith("repository ")})
        if POLICIES in after:
            items.extend(policy_rules.weakened_checks(before[POLICIES], after[POLICIES]))
        if RETRY in after:
            items.extend(policy_rules.weakened_rules(policy_rules.view_of_retry_document(before[RETRY]), policy_rules.view_of_retry_document(after[RETRY]), where="the retry rules"))
        if CAPACITY in after:
            items.extend(policy_rules.weakened_rules(policy_rules.view_of_capacity_document(before[CAPACITY]), policy_rules.view_of_capacity_document(after[CAPACITY]), where="the capacity pools"))
        plan.weakened = items
        plan.gate_weakened = any(item.get("kind") in policy_rules.GATE_KINDS for item in items)

    def _plan_profile(self, plan: Plan, bundle: Mapping[str, Current], connection: Any | None, via: str) -> Plan:
        params, target = plan.params, plan.target
        document = bundle[POLICIES].document
        plan.title, plan.confirm = _TITLES["set_profile"], _CONFIRMS["set_profile"]
        profile = str(params["profile"])
        if int(params["based_on"]) != bundle[POLICIES].version:
            plan.blocked = f"The policies changed since you looked (you saw version {params['based_on']}, the newest is {bundle[POLICIES].version}); review them again."
        if profile not in (document.get("profiles") or {}):
            plan.blocked = plan.blocked or f"There is no policy profile called {profile[:60]!r}. The profiles are: {', '.join(sorted(document.get('profiles') or {})[:8]) or 'none'}."
            return plan
        new_effective = self._compose(document, profile)
        if new_effective is None:
            plan.blocked = plan.blocked or f"The policy profile {profile} cannot be used as it is (its rules do not compose), so no repository is given it."
            return plan
        repositories = self._repositories(connection)
        group = None
        if target.startswith(GROUP_PREFIX):
            group = target[len(GROUP_PREFIX):]
            try:
                plan.members = list(self.groups.members(group, connection))
            except GroupError as exc:
                plan.blocked = plan.blocked or str(exc)
                return plan
            if not plan.members:
                plan.blocked = plan.blocked or f"The group {group!r} has no members yet, so there is nothing to assign."
                return plan
            targets = plan.members
        else:
            if target not in repositories:
                plan.blocked = plan.blocked or f"{target[:80]!r} is not a registered repository (see `forgecommand repo list`)."
                return plan
            targets = [target]
        changes: list[str] = []
        judged: dict[str, dict[str, list[dict[str, Any]]]] = {}
        for was_profile in sorted({repositories[repository] for repository in targets} - {profile}):
            moving = {repository: profile for repository in targets if repositories[repository] == was_profile}
            judged[was_profile] = self._review_judged(document, was_profile, profile, moving)
        for repository in targets:
            current = repositories[repository]
            old_effective = self._compose(document, current)
            via_group = self._via_group(repository, connection)
            detach = current == profile and via_group is not None and group is None
            entry = {"repository": repository, "was": current, "now": profile, "changes": current != profile or detach, "weakened": [], "reasons": []}
            if current == profile and not detach:
                plan.per_repository.append(entry)
                continue
            if detach:
                entry["detach"] = True
                changes.append(f"{repository}: already uses {profile}; this records it as assigned on its own, no longer through the group {via_group}")
                plan.per_repository.append(entry)
                continue
            items = policy_rules.weakened_rules(policy_rules.view_of_effective(old_effective), policy_rules.view_of_effective(new_effective), where=f"repository {repository}") \
                if old_effective else [policy_rules.unreadable_current_rules(f"repository {repository}")]
            items = [*items, *self._review_of_assignment(document, current, profile, repository, judged)]
            profiles = document.get("profiles") or {}
            was_body = profiles.get(current)
            if policy_rules.gate_weakens(policy_rules.gate_of(was_body.get(GATE_KEY)) if isinstance(was_body, dict) else None, policy_rules.gate_of(profiles[profile].get(GATE_KEY))):
                entry["weakens_gate"], plan.gate_weakened = True, True      # (S1: an assignment is a way to weaken the gate, so it is held to the gate's rule)
            reasons = policy_rules.effective_authority_reasons(old_effective, new_effective)
            entry["weakened"], entry["reasons"] = [item["words"] for item in items], reasons
            plan.weakened.extend(items)
            for reason in reasons:
                if reason not in plan.reasons:
                    plan.reasons.append(reason)
            plan.affected.append(repository)
            line = f"{repository}: policy profile {current} → {profile}"
            if items:
                line += f" (weakens {len(items)} rule{'s' if len(items) != 1 else ''})"
            changes.append(line)
            plan.per_repository.append(entry)
        plan.lines = changes
        if group is not None:
            plan.lines.insert(0, f"Assign {profile} to the {len(targets)} current member(s) of the group {group!r}. A repository added to the group later gets nothing.")
        if not changes:
            plan.unchanged = True
            plan.blocked = plan.blocked or UNCHANGED.format(what=f"{'every repository' if group else 'the repository'} already uses {profile}.")
        plan.notes.extend(_review_reach(document, document, [(entry["was"], entry["now"]) for entry in plan.per_repository]))
        plan.notes.append("The registry file is not rewritten; the controller keeps the assignment as a versioned record, and a repository's earlier assignments stay in its history.")
        self._finish(plan, via)
        if plan.blocked is None and "plan_digest" in params and params["plan_digest"] != plan.plan_digest:
            plan.blocked = "The change you previewed is not the change that would be made now: the policies, the profile assignments or the group's members changed since you looked. Review it again."
        return plan

    @staticmethod
    def _review_judged(document: Mapping[str, Any], was_profile: str, profile: str, moving: Mapping[str, str]) -> dict[str, list[dict[str, Any]]]:
        """P8-04 c1c: the review a change gets for repositories that move from ``was_profile`` to ``profile``, judged by the one c1b judge: before, the new profile's name holds the old
        profile's rules, so the judge compares what each repository gets on the outcome of the decision.  Items for an unregistered repository are dropped (nobody is moved there)."""
        before = copy.deepcopy(dict(document))
        before["profiles"] = {**(document.get("profiles") or {}), profile: (document.get("profiles") or {}).get(was_profile)}
        found: dict[str, list[dict[str, Any]]] = {}
        for item in policy_rules.review_outcome_weakenings(before, document, moving):
            if item["where"].startswith("repository "):
                found.setdefault(item["where"][len("repository "):], []).append(item)
        return found

    @staticmethod
    def _review_of_assignment(document: Mapping[str, Any], was_profile: str, profile: str, repository: str, judged: Mapping[str, Mapping[str, list[dict[str, Any]]]]) -> list[dict[str, Any]]:
        return list(judged.get(was_profile, {}).get(repository, []))

    def _via_group(self, repository: str, connection: Any | None) -> str | None:
        rows = self.db.query("SELECT via_group FROM repository_profile_assignments WHERE repository_id=? ORDER BY version DESC LIMIT 1", (repository,), connection=connection)
        return None if not rows or rows[0][0] is None else str(rows[0][0])

    # ---------------------------------------------------------------------------------------------------------- doing
    def apply(self, op: str, target: str, params: Mapping[str, Any], *, via: str, actor: str, reason: str, step_up: step_up_module.Spend | None = None,
              fallback_reason: str | None = None) -> dict[str, Any]:
        """Carry the change out in one transaction, judged again inside it: the version, the validity, the workstation-only rule and the references are all read under the write lock.

        The workstation-only rule is enforced here, in the service layer, whoever asks and however the request arrived.  ``step_up`` (P8-04 b1b, Sol S1/S4) is how an Admin page session
        confirms a change to the check catalog: a keyword only ``IntentService`` sets, never a request parameter, and not a record this method has to believe.  It is a way to spend the
        session's single-use proof for ONE target.  Inside the transaction, after this method's own plan and inspection have passed, it works out that target itself (the check id and the
        digest of the program it is about to store, or ``remove``), asks for the proof to be spent for exactly it, and checks that what comes back is a proof of this purpose, account, session and
        target.  So a proof is never spent when the final inspection refuses, and one earned for another check or program does not confirm this one.  Only an Admin page session, and only the check
        catalog as the sole workstation-only reason, is accepted; the method and the proof's id go into the version's record."""
        supplied = (reason or "").strip()
        reason = supplied[:300] or fallback_reason or "changed"
        if step_up is not None and not isinstance(step_up, step_up_module.Spend):
            raise PolicyChangeError("A confirmation is accepted only as a way to spend the session's proof for this change, so nothing was approved. Nothing was changed.")
        params = {key: value for key, value in params.items() if key != "step_up"}
        source = "workstation" if via == VIA_WORKSTATION else "admin-page"
        protected = set(self._protected())      # (asked before the write lock is taken: it may need the controller's settings)
        with self.db.transaction() as connection:
            plan = self.plan(op, target, params, via=via, connection=connection, protected=protected, catalog_proof=step_up is not None)
            if plan.reasons and via != VIA_WORKSTATION and not self.catalog_accepted(op, plan.reasons, via, step_up is not None):
                raise PolicyChangeError(workstation_refusal(plan.reasons, plan.command, via))
            if plan.blocked is not None:
                message = plan.blocked if "Nothing was changed" in plan.blocked else plan.blocked + " Nothing was changed."
                raise (PolicyOutdated if "changed since you looked" in plan.blocked else PolicyChangeError)(message)
            proof: dict[str, str] | None = None
            if plan.gate_weakened and via != VIA_WORKSTATION:
                # PX-6a (Sol S1, S3): a change that weakens an assessment gate is the workstation's, or an administrator's Admin page session with a fresh proof for exactly this plan.  This holds for every
                # caller of ``apply``, whatever route reached it; the proof is spent here, after the final inspection above, for the digest worked out from this plan.
                purpose = GATE_PURPOSES.get(op)
                if purpose is None or via != VIA_ADMIN_PAGE or plan.plan_digest is None:
                    raise PolicyChangeError(workstation_refusal(["it weakens an assessment gate"], plan.command, via))
                if step_up is None:
                    raise PolicyChangeError(step_up_module.GATE_MISSING)
                if not supplied:
                    raise PolicyChangeError(GATE_REASON_WORDS)
                proof = self._spend(step_up, plan.plan_digest, purpose, plan.command, via)
                reason = f"{reason} (confirmed with {proof['reauthenticated_by']}, {proof['step_up_id']})"[:300]
            elif step_up is not None and op in GATE_PURPOSES:
                pass      # (a tightening or a gate-neutral change asks for no proof and spends none)
            elif step_up is not None:
                if op != "set_check" or via != VIA_ADMIN_PAGE or plan.binding is None:
                    raise PolicyChangeError(workstation_refusal(plan.reasons or [policy_rules.CHECK_CATALOG_REASON], plan.command, via))
                proof = self._spend(step_up, step_up_module.check_target(target, str(plan.binding)), step_up_module.POLICY_SET_CHECK, plan.command, via)
                reason = f"{reason} (confirmed with {proof['reauthenticated_by']}, {proof['step_up_id']})"[:300]
            if op == "set_gate" and via != VIA_WORKSTATION and not supplied:
                raise PolicyChangeError(GATE_REASON_WORDS)
            if op == "set_profile":
                return self._apply_profile(connection, plan, actor=actor, reason=reason, proof=proof)
            versions: dict[str, int] = {}
            was: dict[str, int] = {}
            for name, document in plan.docs.items():
                recorded = self.store.record(name, document, based_on=plan.heads[name], source=source, actor=actor, reason=reason, connection=connection,
                                             details={"change": op, "target": target, "via": via, "weakened": [item["words"] for item in plan.weakened][:12],
                                                      **({"binding": plan.binding if op == "set_check" else plan.plan_digest, **proof} if proof is not None else {})})
                versions[name], was[name] = recorded["version"], recorded["was_version"]
            return {"op": op, "target": target, "versions": versions, "was_versions": was, "changes": plan.lines, "weakened": [item["words"] for item in plan.weakened], "unchanged": False,
                    **(proof or {})}

    def _spend(self, step_up: step_up_module.Spend, expected: str, purpose: str, command: str, via: str) -> dict[str, str]:
        """Spend the session's proof for ``expected`` on the controller's own ``StepUpProofs`` (Sol R2 S1): the caller supplies only the raw proof, never a way to spend or a record, so a hand-made
        record cannot confirm anything.  With no ``StepUpProofs`` (the workstation command line) nothing can be spent and the change is refused with the workstation words."""
        if self.step_ups is None:
            raise PolicyChangeError(workstation_refusal(["it needs a confirmation this command line cannot spend"], command, via))
        step_up.asked = expected
        found = self.step_ups.consume(step_up.proof, session=step_up.session, account_id=step_up.account_id, purpose=purpose, target=expected)
        step_up.spent = found
        return {"reauthenticated_by": found.method, "step_up_id": found.step_up_id}

    def _apply_profile(self, connection: Any, plan: Plan, *, actor: str, reason: str, proof: Mapping[str, str] | None = None) -> dict[str, Any]:
        profile, target = str(plan.params["profile"]), plan.target
        group = target[len(GROUP_PREFIX):] if target.startswith(GROUP_PREFIX) else None
        now = self._clock().astimezone(UTC).isoformat(timespec="seconds")
        document = self.store.require(POLICIES, connection).document
        project_profiles(connection, document, now)
        policies_version = plan.heads[POLICIES]
        done = []
        for entry in plan.per_repository:
            if not entry["changes"]:
                continue
            repository = entry["repository"]
            last = connection.execute("SELECT COALESCE(MAX(version),0) FROM repository_profile_assignments WHERE repository_id=?", (repository,)).fetchone()[0]
            connection.execute("INSERT INTO repository_profile_assignments(repository_id,version,profile,was_profile,based_on,policies_version,via_group,assigned_at,assigned_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (repository, last + 1, profile, entry["was"], last, policies_version, group, now, actor[:128], reason))
            connection.execute("UPDATE repositories SET policy_profile=?,updated_at=? WHERE repository_id=?", (profile, now, repository))
            self.db.audit(connection, actor=actor, event_type="REPOSITORY_PROFILE_ASSIGNED", reason=reason, controller_version=__version__, policy_version=POLICY, repository_id=repository,
                          details={"profile": profile, "was": entry["was"], "version": last + 1, "via_group": group, "weakened": entry["weakened"][:10],
                                  **({"plan_digest": plan.plan_digest, **proof} if proof is not None else {})})
            done.append(repository)
        if group is not None:
            self.groups.record_action(connection, group, "PROFILE_ASSIGNED", {"profile": profile}, list(plan.members), actor=actor)
        return {"op": "set_profile", "target": target, "profile": profile, "assigned": done, "changes": plan.lines, "weakened": [item["words"] for item in plan.weakened], "unchanged": False, **(proof or {})}

    # ------------------------------------------------------------------------------------------------------ import/export
    @staticmethod
    def detect(document: Any) -> str:
        if not isinstance(document, dict):
            raise PolicyChangeError("The file must hold one JSON object: the policies, the retry rules or the capacity pools. Nothing was changed.")
        if document.get("kind") == "CapacityPolicy" or ("pools" in document and "rules" not in document):
            return CAPACITY
        if "rules" in document and "profiles" not in document:
            return RETRY
        if "profiles" in document or "check_catalog" in document or CATALOG_KEY in document:
            return POLICIES
        raise PolicyChangeError("This file is not recognized: the policies hold 'profiles', the retry rules hold 'rules' and the capacity pools hold 'pools'. Nothing was changed.")

    def plan_import(self, document: Any, *, via: str) -> Plan:
        """Show what importing a file would change.  Workstation only: the file may change the commands the controller runs and the authority profiles grant."""
        key = self.detect(document)
        plan = Plan("import", key, {})
        plan.title, plan.confirm = f"Import {WORDS[key]} from a file", "Import the file"
        plan.command = "forgecommand policy import policies.json"
        try:
            bundle = self._bundle()
        except PolicyStoreError as exc:
            plan.blocked = str(exc)
            return plan
        plan.heads = {name: current.version for name, current in bundle.items()}
        current = bundle[key]
        found = problems_of(key, document)
        if found:
            plan.blocked = f"The file would not be valid: {'; '.join(found[:3])}. A document that is not valid is never stored, so nothing was changed."
            return plan
        if key == POLICIES:
            refusal = self._import_check_problem(document, current.document, None)
            if refusal:
                plan.blocked = refusal
                return plan
        if key == CAPACITY:
            document = validate_capacity(document)
        plan.docs = {key: json.loads(json.dumps(document))}
        plan.lines = describe_change(key, current.document, document)
        if digest_of(document if key == CAPACITY else {**document, "version": current.document.get("version")}) == current.digest:      # (the version label is the controller's to stamp)
            plan.unchanged = True
            plan.blocked = UNCHANGED.format(what="the file holds what the controller already has.")
            return plan
        if key == POLICIES:
            deleting = self.import_deletion_reasons(current.document, document)
            if deleting:
                plan.blocked = self._import_deletion_sentence(deleting)
                return plan
        self._weakened(plan, {key: current.document}, plan.docs, bundle, None)
        plan.reasons = policy_rules.workstation_only_reasons(current.document, document) if key == POLICIES else []
        if key == POLICIES:
            plan.notes.extend(_review_reach(current.document, document, _same_names(current.document, document)))
        else:
            plan.notes.append(RETRY_NOW if key == RETRY else CAPACITY_NOW)
        if via != VIA_WORKSTATION:
            plan.blocked = ("Importing a file can be done only at the workstation, never from the Admin page, because a file can change the commands the controller runs and the authority "
                            "profiles grant. At the workstation run: forgecommand policy import policies.json")
        return plan

    def _import_check_problem(self, document: Mapping[str, Any], current: Mapping[str, Any], connection: Any | None) -> str | None:
        """A file may keep a check as it is; a new or edited check must be bound to a registered repository, which only `policy set check` writes."""
        def checks(body: Mapping[str, Any]) -> Mapping[str, Any]:
            catalog = body.get("check_catalog")
            found = catalog.get("checks") if isinstance(catalog, Mapping) else None
            return found if isinstance(found, Mapping) else {}
        old, new, registered = checks(current), checks(document), None
        for check_id in sorted(new):
            entry = new[check_id]
            if check_id in old and check_canonical(old[check_id]) == check_canonical(entry):
                continue
            fix = f"add it with `forgecommand policy set check {str(check_id)[:100]} -- PROGRAM [ARG ...]`, naming the check with the full id of a registered repository (for example example/repo/lint)"
            if not isinstance(entry, Mapping) or "repository" not in entry:
                return f"The file has the check {str(check_id)[:100]!r} new or changed without naming a repository, and an import can only keep a check as it is; leave it out and {fix}. Nothing was changed."
            registered = self._repositories(connection) if registered is None else registered
            if entry["repository"] not in registered:
                return f"The file's check {str(check_id)[:100]!r} names the repository {str(entry['repository'])[:100]!r}, which is not registered (see `forgecommand repo list`); register it, or leave the check out and {fix}. Nothing was changed."
            program = entry.get("argv")
            if isinstance(program, list) and program and isinstance(program[0], str):
                inspected = check_program_rules.resolve_and_inspect(program[0])
                if isinstance(inspected, check_program_rules.Refused):
                    return f"The file's check {str(check_id)[:100]!r}: {inspected.words} Nothing was changed."
        return None

    def apply_import(self, document: Any, *, based_on: int, via: str, actor: str, reason: str) -> dict[str, Any]:
        """``based_on`` is the version the differences were shown against (``plan.heads``): a change committed since then is refused, so what was approved is what is stored."""
        if via != VIA_WORKSTATION:
            raise PolicyChangeError("Importing a file can be done only at the workstation. At the workstation run: forgecommand policy import policies.json. Nothing was changed.")
        key = self.detect(document)
        protected = set(self._protected())      # (asked before the write lock is taken: it may need the controller's settings)
        with self.db.transaction() as connection:
            bundle = self._bundle(connection)
            problems = problems_of(key, document)
            if problems:
                raise PolicyInvalid(f"The file would not be valid: {'; '.join(problems[:3])}. A document that is not valid is never stored, so nothing was changed.")
            if key == POLICIES:
                refusal = self._import_check_problem(document, bundle[key].document, connection)
                if refusal:
                    raise PolicyInvalid(refusal)
                deleting = self.import_deletion_reasons(bundle[key].document, document, connection, protected)
                if deleting:
                    raise PolicyChangeError(self._import_deletion_sentence(deleting))
            body = validate_capacity(document) if key == CAPACITY else json.loads(json.dumps(document))
            shown = Plan("import", key, {})
            self._weakened(shown, {key: bundle[key].document}, {key: body}, bundle, connection)
            recorded = self.store.record(key, body, based_on=based_on, source="import", actor=actor, reason=reason, connection=connection,
                                         details={"via": via, "weakened": [item["words"] for item in shown.weakened][:12]})
        return {"document": key, "versions": {key: recorded["version"]}, "was_versions": {key: recorded["was_version"]}, **recorded}

    def export(self, key: str) -> dict[str, Any]:
        """The current version of a document, as the file format that ``import`` reads (and ``config/`` holds), plus its version and digest."""
        if key not in DOCUMENT_KEYS:
            raise PolicyChangeError(f"The documents are: {', '.join(DOCUMENT_KEYS)}. Nothing was exported.")
        current = self.store.require(key)
        return {"document": key, "version": current.version, "digest": current.digest, "content": current.document}

    # ------------------------------------------------------------------------------------------------------------ views
    @staticmethod
    def _review_policies_view(policies: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Each review policy with its parsed rules in order (no secrets: a rule holds modes, risks, filters and a reviewer role and tier only)."""
        shown = []
        for name, body in sorted((policies.get("review_policies") or {}).items()):
            used_by = sorted(profile for profile, entry in (policies.get("profiles") or {}).items() if isinstance(entry, dict) and entry.get("review_policy") == name)
            try:
                parsed = parse_review_policy(body)
            except ConfigurationError:
                shown.append({"id": name, "version": body.get("version") if isinstance(body, dict) else None, "valid": False, "rules": [], "used_by": used_by})
                continue
            shown.append({"id": name, "version": parsed.version, "valid": True, "used_by": used_by, "rules": [
                {"position": position, "rule_id": rule.rule_id, "mode": rule.mode, "risk": list(rule.risks) if rule.risks is not None else None,
                 "task_kinds": list(rule.task_kinds) if rule.task_kinds is not None else None, "repositories": list(rule.repositories) if rule.repositories is not None else None,
                 "max_changed_files": rule.max_files, "max_changed_bytes": rule.max_bytes,
                 "reviewer_role": "review" if rule.mode in MODEL_MODES else None, "min_tier": rule.min_tier} for position, rule in enumerate(parsed.rules, start=1)]})
        return shown

    def overview(self, *, with_history: int = 10) -> dict[str, Any]:
        """The Policies and Limits sections' data.  Secret-free: the check catalog is shown as the names of its checks, never a program or an argument."""
        try:
            bundle = self._bundle()
        except PolicyStoreError as exc:
            return {"readable": False, "problem": str(exc), "versions": {}}
        policies = bundle[POLICIES].document
        repositories = self._repositories()
        by_profile: dict[str, list[str]] = {}
        for repository, profile in repositories.items():
            by_profile.setdefault(profile, []).append(repository)
        profiles = []
        for name, body in sorted((policies.get("profiles") or {}).items()):
            if not isinstance(body, dict):
                continue
            effective = self._compose(policies, name)
            view = policy_rules.view_of_policy_profile(body)          # one reading of the flags for the overview and for the weakening check
            stored = body.get(GATE_KEY)
            problem = None if stored is None else gate_problem(stored)
            gate = {**view["gate"], "words": policy_rules.gate_words(view["gate"]), "valid": problem is None,          # (PX-6a: an invalid stored gate reads as on, and the row says so)
                    "note": None if problem is None else f"The stored gate is not valid ({problem}), so it is read as on. Changing the gate replaces it with a valid one."}
            profiles.append({"id": name, "gate": gate, "requirements": view["requirements"], "permissions": view["permissions"],
                             "operating_profile": body.get("operating_profile"), "review_policy": body.get("review_policy"), "min_qualification_kind": body.get("min_qualification_kind"),
                             "repositories": by_profile.get(name, []), "valid": effective is not None, "effective_digest": None if effective is None else effective.digest})
        operating = []
        for name, entry in sorted((policies.get(CATALOG_KEY) or {}).items()):
            if not isinstance(entry, dict):
                continue
            shown, conflicts = neutral_operating(entry)
            conflicted = {neutral for _earlier, neutral in conflicts}          # a flag that disagrees with itself shows no value
            operating.append({"id": name, "version": entry.get("version"), "description": entry.get("description"), "allowlists": {key: list(values) for key, values in (entry.get("allowlists") or {}).items()},
                              "limits": dict(entry.get("limits") or {}), "conflicts": sorted(conflicted), "valid": not conflicts,
                              "requirements": {key: value for key, value in (shown.get("requirements") or {}).items() if key not in conflicted},
                              "permissions": {key: value for key, value in (shown.get("permissions") or {}).items() if key not in conflicted},
                              "retry": {key: dict(rule) for key, rule in (entry.get("retry") or {}).items()}, "review_mode": (entry.get("review") or {}).get("minimum_mode"),
                              "verification": (entry.get("verification") or {}).get("minimum_depth"), "min_qualification_kind": entry.get("min_qualification_kind"),
                              "used_by": sorted(profile for profile, body in (policies.get("profiles") or {}).items() if isinstance(body, dict) and body.get("operating_profile") == name)})
        catalog_checks = (policies.get("check_catalog") or {}).get("checks") or {}
        checks = sorted(catalog_checks)
        # names only, never the program or its arguments (P8-04 b2a); an entry with no ``repository`` is a legacy short form that needs its repository name
        refused = {check_id for check_id, _words in check_program_rules.catalog_problems(policies)}          # ids only: the words and the program stay out of the overview
        registered = sorted(repositories)
        check_rows = []
        for name, entry in sorted(catalog_checks.items()):
            bound = isinstance(entry, dict) and isinstance(entry.get("repository"), str)
            check_rows.append({"name": name, "bound": bound, "repository": entry.get("repository") if bound else None, "runs": name not in refused,
                               "suggested_id": None if bound else _suggested_check_id(name, registered)})
        rules = explicit_rules(bundle[RETRY].document) or {}
        retry = [{"failure_class": name, "action": rule.get("action"), "max_retries": rule.get("max_retries"), "delays": list(rule.get("delays_seconds") or [])}
                 for name, rule in sorted(rules.items()) if isinstance(rule, dict)]
        capacity = bundle[CAPACITY].document
        history = []
        for key in (POLICIES, RETRY, CAPACITY):
            history.extend({**item, "document": key} for item in self.store.history(key, with_history))
        history.sort(key=lambda item: (item["changed_at"], item["version"]), reverse=True)
        return {"readable": True, "problem": None, "versions": {key: current.version for key, current in bundle.items()},
                "digests": {key: current.digest for key, current in bundle.items()},
                "policies": {"version": bundle[POLICIES].version, "label": policies.get("version"), "changed_at": bundle[POLICIES].changed_at, "changed_by": bundle[POLICIES].changed_by,
                             "reason": bundle[POLICIES].reason, "source": bundle[POLICIES].source, "profiles": profiles, "operating_profiles": operating, "check_names": checks, "checks": check_rows,
                             "review_policies": self._review_policies_view(policies)},
                "retry": {"version": bundle[RETRY].version, "label": bundle[RETRY].document.get("version"), "changed_at": bundle[RETRY].changed_at, "changed_by": bundle[RETRY].changed_by, "rules": retry},
                "capacity": {"version": bundle[CAPACITY].version, "changed_at": bundle[CAPACITY].changed_at, "changed_by": bundle[CAPACITY].changed_by,
                             "pools": [{**pool, "words": _pool_words(pool)} for pool in capacity.get("pools") or []]},
                "history": history[:with_history * 2],
                "workstation_only": {"authority_flags": list(policy_rules.AUTHORITY_FLAGS), "also": [policy_rules.HUMAN_APPROVAL_HIGH, "the check catalog", "creating or assigning a profile that does any of these"],
                                     "import": "forgecommand policy import policies.json", "set": "forgecommand policy set …", "limits": "forgecommand limits set-pool …"},
                "flags": {"requirements": list(ACTIVE_REQUIREMENT_FLAGS), "permissions": list(PERMISSION_FLAGS), "operating_permissions": [*PERMISSION_FLAGS, policy_rules.PUBLISH],
                          "allowlist_dimensions": list(ALLOWLIST_DIMENSIONS), "gate_levels": list(BLOCK_LEVELS), "limits": list(LIMIT_NAMES), "failure_classes": [item.value for item in FailureClass],
                          "actions": [item.value for item in RetryAction],
                          "qualification_kinds": list(QUALIFICATION_KINDS), "review_modes": list(MODE_STRICTNESS), "verification_depths": list(VERIFICATION_DEPTHS),
                          "review_risks": list(REVIEW_RISKS), "review_tiers": ["basic", "standard", "advanced"], "review_roles": ["review"]}}


def _suggested_check_id(check_id: str, registered: list[str]) -> str | None:
    """For an unbound short-form id, the exact ``<repository id>/<check>`` when exactly one registered repository's id or last segment is the short owner, else None."""
    owner, _sep, check = check_id.rpartition("/")
    if not owner or not check or "/" in owner:
        return None
    matches = [repository for repository in registered if repository == owner or repository.rsplit("/", 1)[-1] == owner]
    return f"{matches[0]}/{check}" if len(matches) == 1 else None


# ---- small words
_TITLES = {
    "set_flag": "Change a policy flag", "set_gate": "Change an assessment gate", "set_allowlist": "Change an allowlist", "set_limit": "Change a limit", "set_retry": "Change a retry rule", "create_profile": "Create a profile",
    "delete_profile": "Delete a profile", "set_profile": "Assign a policy profile", "set_pool": "Set a capacity pool", "remove_pool": "Remove a capacity pool", "set_profile_option": "Change a policy profile's option", "set_operating_option": "Change an operating profile's option",
    "create_review_policy": "Create a review policy", "delete_review_policy": "Delete a review policy", "set_review_rule": "Change a review rule", "set_check": "Change a check in the check catalog",
}
_CONFIRMS = {
    "set_flag": "Change the flag", "set_gate": "Change the gate", "set_allowlist": "Change the allowlist", "set_limit": "Change the limit", "set_retry": "Change the retry rule", "create_profile": "Create the profile",
    "delete_profile": "Delete the profile", "set_profile": "Assign the profile", "set_pool": "Set the pool", "remove_pool": "Remove the pool", "set_profile_option": "Change the option", "set_operating_option": "Change the option",
    "create_review_policy": "Create the review policy", "delete_review_policy": "Delete the review policy", "set_review_rule": "Change the rule", "set_check": "Change the check",
}


def _show(value: Any) -> str:
    return "not set" if value is None else ("on" if value is True else "off" if value is False else str(value))


def _overlay_rule(rule: Mapping[str, Any] | None) -> str:
    if not rule:
        return "not set"
    return ", ".join(part for part in (str(rule.get("action")) if rule.get("action") else "", f"up to {rule['max_retries']} time(s)" if "max_retries" in rule else "") if part) or "not set"


def _review_rule_words(rule: Mapping[str, Any]) -> str:
    """A review rule in one line, from its raw form (modes, risks, filters and the reviewer's tier only)."""
    match = rule.get("match") if isinstance(rule.get("match"), Mapping) else {}
    parts = [str(rule.get("mode"))]
    for key, label in (("risk", "risk"), ("task_kinds", "task kinds"), ("repositories", "repositories")):
        if key in match:
            parts.append(f"{label} {','.join(str(item) for item in match[key])}")
    for key, label in (("max_changed_files", "at most {} files"), ("max_changed_bytes", "at most {} bytes")):
        if key in match:
            parts.append(label.format(match[key]))
    reviewer = rule.get("reviewer")
    if isinstance(reviewer, Mapping) and reviewer.get("min_tier"):
        parts.append(f"reviewer tier {reviewer['min_tier']} or better")
    return ", ".join(parts)


def _unknown_words(value: Any) -> str:
    return "refused" if value == "refuse" else "matched (counted against the pool)"


def _listed(value: Any) -> str:
    return "not restricted" if value is None else (", ".join(value) or "nothing (everything is refused)")


def _rule(rule: Mapping[str, Any]) -> str:
    delays = rule.get("delays_seconds") or []
    return f"{rule.get('action')}, up to {rule.get('max_retries')} time(s)" + (f", waiting {', '.join(str(item) for item in delays)} s" if delays else "")


def _pool_scope(pool: Mapping[str, Any]) -> tuple[str, str | None]:
    selector = pool.get("selector") or {}
    if set(selector) == {"global"}:
        return "all", None
    if set(selector) == {"repository"} and len(selector["repository"]) == 1:
        return "repository", selector["repository"][0]
    if set(selector) == {GROUP_DIMENSION} and len(selector[GROUP_DIMENSION]) == 1:
        return "group", selector[GROUP_DIMENSION][0]
    return "other", None


def _pool_words(pool: Mapping[str, Any]) -> str:
    scope, value = _pool_scope(pool)
    if scope == "all":
        return "all work"
    if scope == "repository":
        return f"work in the repository {value}"
    if scope == "group":
        return f"work in the current members of the group {value}"
    selector = ", ".join(f"{name} {'/'.join(values)}" for name, values in sorted((pool.get("selector") or {}).items()))
    return f"work matching {selector or 'everything'}"
