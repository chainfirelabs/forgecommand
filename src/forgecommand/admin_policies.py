"""The Admin page's Groups, Policies and Limits sections (Stage 17b.3a, D-028 and D-041).

A mixin of ``AdminService``: the views the page shows and the intents behind them.  Every change here is previewed, confirmed and audited like every other admin change, with its
own audit events (``GROUP_*``, ``POLICY_VERSION_RECORDED``, ``REPOSITORY_PROFILE_ASSIGNED``, ``CAPACITY_POLICY_CHANGED``).  The rules live in the service layer
(``policy_admin``, ``groups``), not on the page: a change that only the workstation may make is refused here for an admin session, the emergency administrator and a device token
alike, with the exact workstation command, and a change that weakens a rule lists every weakened rule in its preview.  The overview never carries the check catalog's programs
or arguments.
"""
from __future__ import annotations

from functools import partial
from typing import Any, Callable, Mapping

from . import accounts as acc
from . import groups as groups_module
from . import policy_rules
from . import step_up as step_up_module
from .accounts import AccountError
from .admin_errors import AdminError, AdminInvalid
from .groups import GroupActions, Groups, GroupError
from .policy_admin import INTENT_OPS, PARAMS, GATE_PURPOSES, GATE_REASON_WORDS, SET_CHECK_INTENT, STEP_UP_OPS, VIA_ADMIN_PAGE, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError, via_of, workstation_command, workstation_refusal
from .policy_store import CAPACITY, PolicyOutdated, PolicyStoreError

GROUP_INTENTS = ("admin.groups.create", "admin.groups.rename", "admin.groups.delete", "admin.groups.add_members", "admin.groups.remove_members", "admin.groups.share", "admin.groups.unshare",
                 "admin.groups.cloud")
POLICY_INTENTS = tuple(INTENT_OPS)
SENSITIVE_INTENTS = frozenset({SET_CHECK_INTENT})      # (their params carry a program: never read from a web address, so the GET preview refuses them before reading a parameter)
NEW_SECTION_INTENTS = frozenset(GROUP_INTENTS) | frozenset(POLICY_INTENTS)
STEP_UP_PREVIEW_WORDS = ("Confirming asks for your password or authenticator code once more, because this changes a program the controller runs. "
                         "The confirmation works for this check and this program only, and lasts 2 minutes.")
GATE_STEP_UP_PREVIEW_WORDS = ("This weakens the assessment gate, so confirming asks for your password or authenticator code once more. The confirmation works for this change only, and lasts 2 minutes.")
EMERGENCY_GROUP_WORDS = ("The emergency administrator makes admin changes only and cannot share projects or change a repository's cloud access, for a group or otherwise. Do it from an "
                         "administrator's device, or at the workstation (forgecommand groups share, forgecommand groups cloud). Nothing was changed.")
GROUP_PARAMS = {
    "admin.groups.create": {"label"}, "admin.groups.rename": {"label"}, "admin.groups.delete": set(), "admin.groups.add_members": {"repositories"},
    "admin.groups.remove_members": {"repositories"}, "admin.groups.share": {"to", "level"}, "admin.groups.unshare": {"to"}, "admin.groups.cloud": {"grant"},
}


def _view(title: str, changes: list[str], *, warnings: list[str] | None = None, blocked: str | None = None, confirm: str = "Confirm") -> dict[str, Any]:
    return {"title": title, "changes": changes, "warnings": list(warnings or []), "blocked": blocked, "ends_your_session": False, "confirm_label": confirm}


class AdminPolicySections:
    """Mixed into ``AdminService``; expects ``self.db``, ``self._clock``, ``self.cloud``, ``self.accounts``, ``self._projects`` and ``self._account``."""

    share_rule: Callable[[Any], Callable[[str, str], str | None]] | None = None      # IntentService installs the owner-up-to-own-level rule
    limits_info: Callable[[], dict[str, Any]] | None = None                          # IntentService installs the read-only limits (worker limit, inference slots)
    protected_profiles: Callable[[], set[str]] | None = None

    def _init_policy_sections(self) -> None:
        self.groups = Groups(self.db, clock=self._clock)
        self.policies = PolicyAdmin(self.db, clock=self._clock, groups=self.groups, protected_profiles=lambda: (self.protected_profiles() if self.protected_profiles else set()))

    def policy_intents(self, intent_class: Any) -> list[Any]:
        """The AdminIntent entries of the three sections (``intent_class`` is ``admin.AdminIntent``)."""
        items = []
        for name in GROUP_INTENTS:
            items.append(intent_class(name, partial(self._v_group, name=name), partial(self._f_group, name=name), partial(self._p_group, name=name), partial(self._x_group, name=name)))
        for name, op in INTENT_OPS.items():
            items.append(intent_class(name, partial(self._v_policy, op=op), partial(self._f_policy, op=op), partial(self._p_policy, op=op), partial(self._x_policy, op=op)))
        return items

    # ================================================================================================= who may do what
    def policy_extra_refusal(self, intent_type: str, target: str | None, params: Mapping[str, Any], principal: Any) -> str | None:
        """A refusal that depends on who asks: a change only the workstation may make is refused for every other principal, with the exact command.  The same rule is applied
        again when the change is carried out (``PolicyAdmin.apply``), so it holds however the request arrives."""
        op = INTENT_OPS.get(intent_type)
        if op is not None and target is not None:
            via = via_of(principal)
            if via == VIA_WORKSTATION:
                return None
            proof = intent_type == SET_CHECK_INTENT and self.can_step_up(principal)      # (P8-04 b1b: only someone who can confirm with a password or code is not refused for the check catalog here)
            try:
                plan = self.policies.plan(op, target, dict(params), via=via, catalog_proof=proof)
            except (PolicyChangeError, PolicyStoreError):
                return None                      # a malformed request is reported by the change's own validation
            return plan.blocked if plan.reasons and not self.policies.catalog_accepted(op, plan.reasons, via, proof) else None
        if intent_type in {"admin.groups.share", "admin.groups.unshare", "admin.groups.cloud"} and getattr(principal, "auth_method", None) == "emergency":
            return EMERGENCY_GROUP_WORDS
        return None

    def can_step_up(self, principal: Any) -> bool:
        """Whether this principal can ever confirm a check-catalog change with a step-up proof: an Admin page session of an active account that has a password or an authenticator.  The emergency
        administrator, a device token and an account with neither factor cannot (they keep the workstation command)."""
        if via_of(principal) != VIA_ADMIN_PAGE or getattr(principal, "auth_method", None) in {"emergency", "local", "socket"} or not getattr(principal, "token_id", None):
            return False
        account = acc.account_of_principal(self.db, principal.principal_id)
        if account is None or account.get("state") != "active":
            return False
        return step_up_module.method_of(*step_up_module.factors_of(self.db, str(account["account_id"]))) is not None

    # ================================================================================================= views for the page
    def groups_overview(self, principal: Any = None) -> dict[str, Any]:
        try:
            capacity = self.policies.store.current(CAPACITY)
            listing = self.groups.listing(capacity_document=None if capacity is None else capacity.document)
        except (PolicyStoreError, GroupError) as exc:
            return {"readable": False, "problem": str(exc), "groups": []}
        emergency = principal is not None and getattr(principal, "auth_method", None) == "emergency"
        return {"readable": True, "problem": None, "groups": listing, "repositories": self._projects(), "levels": list(acc.LEVELS), "level_words": acc.LEVEL_WORDS,
                "max_members": groups_module.MAX_MEMBERS, "can_apply": not emergency,
                "words": "A group names several repositories for a change. It grants nobody anything. A change applied to a group is previewed, applies to the group's current members only, "
                         "and a repository added later gets nothing until someone applies it.",
                "workstation": {"create": "forgecommand groups create example-group --label 'Example group'", "list": "forgecommand groups list"}}

    def policies_overview(self, principal: Any = None) -> dict[str, Any]:
        view = self.policies.overview()
        if not view.get("readable"):
            return view
        rows = self.db.query("""SELECT a.repository_id,a.profile,a.version,a.via_group,a.assigned_at,a.assigned_by FROM repository_profile_assignments a
                                WHERE a.assignment_id=(SELECT MAX(assignment_id) FROM repository_profile_assignments WHERE repository_id=a.repository_id) ORDER BY a.repository_id""")
        assigned = {str(row["repository_id"]): {"version": int(row["version"]), "via_group": row["via_group"], "assigned_at": row["assigned_at"], "assigned_by": row["assigned_by"]} for row in rows}
        view["repositories"] = [{"repository_id": row[0], "profile": row[1], "assignment": assigned.get(str(row[0]))}
                                for row in self.db.query("SELECT repository_id,policy_profile FROM repositories ORDER BY repository_id")]
        view["can_change_authority"] = principal is not None and via_of(principal) == VIA_WORKSTATION
        return view

    def limits_overview(self, principal: Any = None, view: Mapping[str, Any] | None = None) -> dict[str, Any]:
        view = view if view is not None else self.policies.overview()
        if not view.get("readable"):
            return {"readable": False, "problem": view.get("problem")}
        from .capacity import usage_report
        usage: dict[str, Any] | None
        try:
            with self.db.transaction(immediate=False) as connection:
                usage = usage_report(connection)
        except Exception:  # noqa: BLE001 - usage is a courtesy; the pools are shown without it
            usage = None
        used = {pool["pool_id"]: sum(group["used"] for group in pool["groups"]) for pool in (usage or {}).get("pools", [])}
        pools = [{**pool, "in_use": used.get(pool["pool_id"])} for pool in view["capacity"]["pools"]]
        read_only = dict(self.limits_info()) if self.limits_info else {}
        return {"readable": True, "problem": None, "version": view["capacity"]["version"], "changed_at": view["capacity"]["changed_at"], "changed_by": view["capacity"]["changed_by"], "pools": pools,
                "groups": sorted(self.groups.state()), "repositories": self._projects(), "state": None if usage is None else usage.get("state"),
                "read_only": {**read_only, "how_to_change": {
                    "worker_limit": "Worker limit: use Change on the Settings card (Projects and cloud tab) under Workers at the same time, or run: forgecommand setup setting worker_limit --set VALUE (it shows the change first, then confirm it with the digest it prints). The running controller picks the new value up before it starts the next work, once no worker is running; no restart is needed.",
                    "inference_slots": "Model server slots: use Change on the Settings card (Projects and cloud tab) under Model requests at the same time, or run: forgecommand setup setting inference_slots --set VALUE. A model server that has its own slot count keeps that count, and this page cannot change it.",
                    "machine_concurrency": "Change the machine's manifest at the workstation and import it again: forgecommand machine import --manifest machine.json --actor operator --reason 'new concurrency'."}},
                "words": "A pool limits how many slots work may use together. A pool on a group counts the group's current members together, read fresh at every claim. "
                         "Attempt, runtime, turn and context limits belong to a profile (see Policies)."}

    # ================================================================================================= policy intents
    def _v_policy(self, target: str, params: dict[str, Any], *, op: str) -> None:
        """Only the shape (which fields): a value that is not allowed is explained in the preview, in plain words (``blocked``), where the person sees it; a refused preview request would not show it."""
        self._only(params, PARAMS[op] | ({"step_up"} if op in STEP_UP_OPS else set()) | ({"reason"} if op in GATE_PURPOSES else set()))
        if op in GATE_PURPOSES and "reason" in params and (not isinstance(params["reason"], str) or len(params["reason"]) > 200):
            raise AdminInvalid(GATE_REASON_WORDS)
        if op in STEP_UP_OPS and "step_up" in params and (not isinstance(params["step_up"], str) or not 1 <= len(params["step_up"]) <= 64):
            raise AdminInvalid("params.step_up must be the confirmation value the step-up gave you, unchanged (a text of at most 64 characters). Confirm again and use the new one. Nothing was changed.")

    def _f_policy(self, target: str, params: dict[str, Any], *, op: str) -> dict[str, Any]:
        return self.policies.facts(op, target, params)

    def _p_policy(self, target: str, params: dict[str, Any], principal: Any, *, op: str) -> dict[str, Any]:
        proof = op == "set_check" and self.can_step_up(principal)
        try:
            plan = self.policies.plan(op, target, params, via=via_of(principal), catalog_proof=proof)
        except PolicyChangeError as exc:
            return _view("Change the policies", [], blocked=str(exc))
        view = _view(plan.title, [*plan.lines, *plan.notes], warnings=policy_rules.weakened_lines(plan.weakened), blocked=plan.blocked, confirm=plan.confirm)
        if op == "set_check":
            view["argv_sha256"], view["binding"] = plan.argv_sha256, plan.binding      # (the digest the page's step-up names; the program itself is never returned)
            if proof and plan.blocked is None:
                view["changes"].append(STEP_UP_PREVIEW_WORDS)
        if op in GATE_PURPOSES and plan.blocked is None:
            view["plan_digest"], view["weakens"] = plan.plan_digest, plan.gate_weakened      # (PX-6a: the digest a step-up is earned for; a tightening or a gate-neutral assignment needs none)
            if plan.gate_weakened and via_of(principal) != VIA_WORKSTATION:
                if not self.can_step_up(principal):
                    view["blocked"] = step_up_module.PROFILE_NO_FACTOR if op == "set_profile" else step_up_module.GATE_NO_FACTOR
                elif op == "set_profile" and not str(params.get("reason") or "").strip():
                    view["blocked"] = GATE_REASON_WORDS
                else:
                    view["changes"].append(GATE_STEP_UP_PREVIEW_WORDS)
            if op == "set_gate" and via_of(principal) != VIA_WORKSTATION and view.get("blocked") is None and not str(params.get("reason") or "").strip():
                view["blocked"] = GATE_REASON_WORDS
        return view

    def _x_policy(self, principal: Any, target: str, params: dict[str, Any], *, op: str) -> dict[str, Any]:
        """The generic executor of every policy intent.  It never passes a way to spend a step-up proof, so a change that needs one (the check catalog, a weakened assessment gate) is refused here."""
        return self._apply_policy(principal, op, target, params, None)

    def apply_set_check(self, principal: Any, target: str, params: dict[str, Any], step_up: step_up_module.Spend | None) -> dict[str, Any]:
        """``IntentService``'s wrapper calls this with a way to spend the session's step-up proof (``None`` for the workstation, which needs none); ``PolicyAdmin.apply`` spends it itself, for the
        target it works out, after its own final inspection.  A refused proof (``StepUpRefused``) is the wrapper's to audit."""
        return self._apply_policy(principal, "set_check", target, params, step_up)

    def policies_words(self, target: str | None, params: Any, principal: Any) -> str:
        """The workstation-command refusal for a check catalog change (the plain words and exact command ``PolicyAdmin`` gives anyone who cannot confirm it on the page).  It never reads the program."""
        shown = {"remove": True} if isinstance(params, Mapping) and params.get("remove") is True else {}
        return workstation_refusal([policy_rules.CHECK_CATALOG_REASON], workstation_command("set_check", str(target or ""), shown), via_of(principal))

    def weakens_gate(self, intent_type: str, target: str, params: Any, principal: Any) -> bool:
        """Whether this gate change (``admin.policy.set_gate`` or ``admin.repos.set_profile``) WEAKENS an assessment gate, by the plan's own judgement (the one the preview and ``apply`` use).  A request
        that cannot be planned is not judged here: its own validation and ``apply`` refuse it."""
        op = INTENT_OPS.get(intent_type)
        if op not in GATE_PURPOSES or not isinstance(params, Mapping):
            return False
        try:
            return bool(self.policies.plan(op, target, {key: value for key, value in params.items() if key not in {"step_up", "reason"}}, via=via_of(principal)).gate_weakened)
        except (PolicyChangeError, PolicyStoreError, GroupError, AdminInvalid, KeyError, TypeError, ValueError):
            return False

    def gate_words(self, intent_type: str, principal: Any) -> str:
        """The workstation-command refusal for a change that weakens an assessment gate: the gate command for a gate change, the assignment command for a profile assignment.  No plan details."""
        op = INTENT_OPS.get(intent_type)
        command = step_up_module.PROFILE_WORKSTATION if op == "set_profile" else step_up_module.GATE_WORKSTATION
        return workstation_refusal(["it weakens an assessment gate"], command, via_of(principal))

    def apply_gated(self, principal: Any, op: str, target: str, params: dict[str, Any], step_up: step_up_module.Spend | None) -> dict[str, Any]:
        """``IntentService``'s wrapper for ``set_gate`` and ``set_profile`` calls this with a way to spend the session's step-up proof (``None`` for the workstation); ``PolicyAdmin.apply`` spends it itself, for
        the plan's digest, after its own final inspection, and only when the change weakens an assessment gate."""
        return self._apply_policy(principal, op, target, params, step_up)

    def _apply_policy(self, principal: Any, op: str, target: str, params: dict[str, Any], step_up: step_up_module.Spend | None) -> dict[str, Any]:
        try:
            given = params.get("reason") if op in GATE_PURPOSES else None      # (S4: the person's own reason goes into the history and the audit; ``apply`` refuses a gate weakening without one)
            done = self.policies.apply(op, target, {key: value for key, value in params.items() if key != "reason"}, via=via_of(principal), actor=principal.principal_id, step_up=step_up,
                                       reason=given.strip() if isinstance(given, str) else "", fallback_reason=f"changed on the admin page ({op.replace('_', ' ')} {target[:60]})")
        except PolicyOutdated as exc:
            raise AdminError(str(exc)) from None
        except (PolicyChangeError, PolicyStoreError, GroupError) as exc:
            raise AdminError(str(exc)) from None
        return dict(done)         # (the page reads the sections again after a change; a result carries only what was done)

    # ================================================================================================= group intents
    def _v_group(self, target: str, params: dict[str, Any], *, name: str) -> None:
        """Only the shape: a group id, a label or a repository that is not allowed is explained in the preview (``blocked``), where the person sees it."""
        self._only(params, GROUP_PARAMS[name])
        if name == "admin.groups.share" and params.get("level") not in acc.LEVEL_RANK:
            raise AdminInvalid(f"params.level must be one of: {', '.join(acc.LEVELS)}.")
        if name in {"admin.groups.share", "admin.groups.unshare"} and (not isinstance(params.get("to"), str) or not params["to"].strip() or len(params["to"]) > 40):
            raise AdminInvalid("Say which account (to): its name, as the Accounts list shows it.")
        if name == "admin.groups.cloud" and not isinstance(params.get("grant"), bool):
            raise AdminInvalid("Say whether to grant cloud access (grant: true) or make the repositories local-only (grant: false).")
        if name in {"admin.groups.create", "admin.groups.rename"} and "label" not in params:
            raise AdminInvalid("Say the group's label.")
        if name in {"admin.groups.add_members", "admin.groups.remove_members"} and "repositories" not in params:
            raise AdminInvalid("Say which repositories.")

    def _f_group(self, target: str, params: dict[str, Any], *, name: str) -> dict[str, Any]:
        found = self.groups.state().get(target)
        facts: dict[str, Any] = {"group": target, "exists": found is not None, "label": None if found is None else found["label"], "members": None if found is None else list(found["members"]),
                                 "params": {key: params[key] for key in sorted(params) if key != "actor"}}
        if found is not None and name in {"admin.groups.share", "admin.groups.unshare"}:
            shares = {share["project"]: share["level"] for share in self.accounts.shares() if share["account"] == params.get("to")}
            facts["levels"] = {member: shares.get(member) for member in found["members"]}
        if found is not None and name == "admin.groups.cloud":
            granted = self.cloud.granted_ids()
            facts["granted"] = {member: member in granted for member in found["members"]}
        if name == "admin.groups.delete":
            facts["references"] = self.groups.references(target, capacity_document=self.groups.capacity_document())
        if name in {"admin.groups.add_members", "admin.groups.remove_members"} and found is not None:
            # Only the membership of the repositories this request names: a long list goes in several requests that are confirmed together, and part one must not change what part two
            # was prepared against.  (The size limit is checked again when the members are written.)
            named = [item for item in (params.get("repositories") or []) if isinstance(item, str)]
            facts["members"] = [item for item in found["members"] if item in named]
            facts["registered"] = [item for item in self._projects() if item in named]
            facts["pools"] = self.groups.pools_naming(target)
            if name == "admin.groups.add_members":
                facts["actions"] = [action["action_id"] for action in self.groups.actions(target, None)]
        return facts

    def _p_group(self, target: str, params: dict[str, Any], principal: Any, *, name: str) -> dict[str, Any]:
        try:
            if name == "admin.groups.create":
                plan = self.groups.plan_create(target, params["label"])
                return _view(f"Create the group {target}", plan["lines"], blocked=plan["blocked"], confirm="Create the group")
            if name == "admin.groups.rename":
                plan = self.groups.plan_rename(target, params["label"])
                return _view(f"Rename the group {target}", plan["lines"], blocked=plan["blocked"], confirm="Rename the group")
            if name == "admin.groups.delete":
                plan = self.groups.plan_delete(target)
                return _view(f"Delete the group {target}", plan["lines"], blocked=plan["blocked"], confirm="Delete the group")
            if name in {"admin.groups.add_members", "admin.groups.remove_members"}:
                add = name == "admin.groups.add_members"
                plan = self.groups.plan_members(target, params["repositories"], add=add)
                return _view(f"{'Add repositories to' if add else 'Remove repositories from'} the group {target}", [*plan["lines"], *plan["notes"]],
                             warnings=policy_rules.weakened_lines(plan["weakened"]), blocked=plan["blocked"], confirm="Add them" if add else "Remove them")
            if name in {"admin.groups.share", "admin.groups.unshare"}:
                return self._preview_share(target, params, principal, grant=name == "admin.groups.share")
            return self._preview_cloud(target, params, principal)
        except GroupError as exc:
            return _view(f"Change the group {target}", [], blocked=str(exc))

    def _x_group(self, principal: Any, target: str, params: dict[str, Any], *, name: str) -> dict[str, Any]:
        actor = principal.principal_id
        try:
            if name == "admin.groups.create":
                done = self.groups.create(target, params["label"], actor=actor)
            elif name == "admin.groups.rename":
                done = self.groups.rename(target, params["label"], actor=actor)
            elif name == "admin.groups.delete":
                done = self.groups.delete(target, actor=actor)
            elif name in {"admin.groups.add_members", "admin.groups.remove_members"}:
                done = self.groups.set_members(target, params["repositories"], add=name == "admin.groups.add_members", actor=actor)
            elif name in {"admin.groups.share", "admin.groups.unshare"}:
                done = self._apply_share(target, params, principal, grant=name == "admin.groups.share")
            else:
                done = self._apply_cloud(target, params, principal)
        except (GroupError, AccountError) as exc:
            raise AdminError(str(exc)) from None
        return dict(done)

    # ---- group actions: they expand to the existing per-repository rules, for the group's current members only
    def _actions(self) -> GroupActions:
        return GroupActions(self.db, self.groups, self.accounts, self.cloud)

    def _preview_share(self, target: str, params: Mapping[str, Any], principal: Any, *, grant: bool) -> dict[str, Any]:
        may = self.share_rule(principal) if self.share_rule is not None else None
        plan = self._actions().plan_share(target, params["to"], str(params["level"]) if grant else None, may_grant=may, emergency=getattr(principal, "auth_method", None) == "emergency")
        return _view(plan["title"], [*plan["lines"], *plan["notes"]], blocked=plan["blocked"], confirm="Share them" if grant else "Stop sharing")

    def _apply_share(self, target: str, params: Mapping[str, Any], principal: Any, *, grant: bool) -> dict[str, Any]:
        may = self.share_rule(principal) if self.share_rule is not None else None
        return self._actions().apply_share(target, params["to"], str(params["level"]) if grant else None, may_grant=may, actor=principal.principal_id,
                                           emergency=getattr(principal, "auth_method", None) == "emergency")

    def _preview_cloud(self, target: str, params: Mapping[str, Any], principal: Any) -> dict[str, Any]:
        grant = bool(params["grant"])
        plan = self._actions().plan_cloud(target, grant, emergency=getattr(principal, "auth_method", None) == "emergency")
        return _view(plan["title"], [*plan["lines"], *plan["notes"]], blocked=plan["blocked"], confirm="Grant cloud access" if grant else "Make them local-only")

    def _apply_cloud(self, target: str, params: Mapping[str, Any], principal: Any) -> dict[str, Any]:
        return self._actions().apply_cloud(target, bool(params["grant"]), actor=principal.principal_id, emergency=getattr(principal, "auth_method", None) == "emergency")
