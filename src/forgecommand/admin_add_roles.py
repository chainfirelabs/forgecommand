"""R22-ADD-ROLES-ADMIN (ECO-D-226): the Admin page adds roles to a model server and qualifies the new Fleet version, the same action as ``setup endpoint add-roles``.

Two admin intents:

* ``admin.endpoints.add_roles`` (target = the endpoint id; params ``roles``, an optional ``reason`` and ``hold_seconds``, and ``plan_digest`` on confirm).  The preview is the
  read-only plan of ``setup_endpoint_add_roles.admin_plan``.  The confirm checks the digest, asks the requalify job to refuse whatever it can before anything is written, then runs the
  command line's own confirm (configuration, draft check, import) and starts the job for the new version.
* ``admin.fleet.qualify_version`` (target = the Fleet id; params ``plan_digest``, an optional ``reason`` and ``hold_seconds``) only starts the job, for a version that is already
  imported, for example after a start that failed.

Both are for a person signed in with an administrator account and a live admin session.  The emergency administrator, the workstation's own identity and automation are refused.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .admin_errors import AdminError, AdminInvalid
from .config import ConfigurationError
from .errors import ConductorError

ADD_ROLES_INTENT = "admin.endpoints.add_roles"
QUALIFY_VERSION_INTENT = "admin.fleet.qualify_version"
INTENTS = frozenset({ADD_ROLES_INTENT, QUALIFY_VERSION_INTENT})
_ADD_PARAMS = {"actor", "roles", "reason", "hold_seconds", "plan_digest"}
_VERSION_PARAMS = {"actor", "reason", "hold_seconds", "plan_digest"}
_REASON_LIMIT = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")
_FLEET_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
NOT_RUNNING = "The controller is not running in this process, so roles cannot be added from here. Use forgecommand setup endpoint add-roles at the workstation. Nothing was changed."
WHO_WORDS = ("Adding roles and qualifying a Fleet version is done by a person signed in with an administrator account and a live admin session. The emergency administrator, "
             "the workstation's own identity and automation tokens cannot do it. At the workstation use: forgecommand setup endpoint add-roles SERVER --role ROLE --plan. Nothing was changed.")


def refusal(principal: Any) -> str | None:
    """Who may never use the two intents, whatever their session: the emergency administrator, the workstation's own identity and anything that is not a person."""
    if getattr(principal, "auth_method", None) in {"emergency", "local", "socket"} or not getattr(principal, "is_human", False):
        return WHO_WORDS
    return None


def _check_common(params: dict[str, Any]) -> None:
    reason = params.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > _REASON_LIMIT or any(ord(char) < 32 for char in reason)):
        raise AdminInvalid(f"params.reason is one line of at most {_REASON_LIMIT} characters.")
    hold = params.get("hold_seconds")
    if hold is not None and (isinstance(hold, bool) or not isinstance(hold, (int, float)) or not 0 < hold <= 24 * 3600):
        raise AdminInvalid("params.hold_seconds is how long new work may stay paused, in seconds: more than 0 and at most 86400 (24 hours). Leave it out for 4 hours.")
    digest = params.get("plan_digest")
    if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
        raise AdminInvalid("params.plan_digest is the plan's digest from the preview: 64 lowercase hex characters.")


class AdminAddRolesSections:
    """Mixed into ``AdminService``; expects ``self._certificate_settings``, ``self.machine_controller`` and ``self.requalifier_provider`` (installed by ``IntentService``)."""

    requalifier_provider: Any = None

    def add_roles_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(ADD_ROLES_INTENT, self._v_add_roles, self._f_add_roles, self._p_add_roles, self._x_add_roles),
                intent_class(QUALIFY_VERSION_INTENT, self._v_version, self._f_version, self._p_version, self._x_version)]

    def _requalifier(self) -> Any:
        provider = self.requalifier_provider
        found = provider() if provider is not None else None
        if found is None:
            raise AdminError(NOT_RUNNING)
        return found

    # ================================================================================================= the page's data
    def pending_roles_versions(self) -> dict[str, Any]:
        """Imported Fleet versions that add roles and can be qualified now, for the Admin page (never raises)."""
        try:
            return {"readable": True, "versions": self._requalifier().pending_roles_versions()}
        except Exception as exc:  # noqa: BLE001 - the page shows "not read" and offers no button
            return {"readable": False, "versions": [], "problem": f"The imported Fleet versions could not be read ({type(exc).__name__}). Nothing was changed."}

    # ================================================================================================= add roles
    def _v_add_roles(self, target: str, params: dict[str, Any]) -> None:
        from .setup_endpoint import ENDPOINT_ID
        from .setup_endpoint_roles import KNOWN_ROLES
        if not ENDPOINT_ID.fullmatch(target):
            raise AdminInvalid("The target is a model server's id, as the first column of: forgecommand setup endpoint list")
        extra = sorted(set(params) - _ADD_PARAMS)
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Give roles (the roles to add), and optionally a reason and hold_seconds.")
        roles = params.get("roles")
        if not isinstance(roles, list) or not roles or len(roles) > len(KNOWN_ROLES) or any(role not in KNOWN_ROLES for role in roles) or len(set(roles)) != len(roles):
            raise AdminInvalid("params.roles is a list of the roles to add, each once, from: " + ", ".join(KNOWN_ROLES) + ".")
        _check_common(params)

    def _add_roles_plan(self, target: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, Any, str | None]:
        """(plan, fresh settings, None) or (None, None, why there is no plan).  Reads only."""
        from . import setup_endpoint_add_roles as sear
        from .config import Settings
        try:
            settings = self._certificate_settings()
            fresh = None if settings is None else Settings.from_root(Path(settings.root))
        except (ConductorError, OSError, ValueError):
            fresh = None
        if fresh is None:
            return None, None, NOT_RUNNING
        try:
            return sear.admin_plan(fresh, endpoint_id=target, roles=list(params.get("roles") or []), reason=params.get("reason") or None), fresh, None
        except (ConductorError, ConfigurationError, OSError, ValueError) as exc:
            return None, None, str(exc)[:900]

    def _f_add_roles(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """The plan's digest (or why there is none): a change to the configuration, the Fleet or anything the plan checked makes the preview stale.  Never raises."""
        try:
            plan, _fresh, problem = self._add_roles_plan(target, params)
        except Exception as exc:  # noqa: BLE001 - facts never raise
            plan, problem = None, f"The plan could not be made ({type(exc).__name__})."
        return {"id": target, "roles": sorted(params.get("roles") or []), "plan_digest": None if plan is None else plan["digest"], "problem": problem}

    def _p_add_roles(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        from . import setup_endpoint_add_roles as sear
        from .admin_machines import _view
        plan, _fresh, problem = self._add_roles_plan(target, params)
        title = f"Add roles to {target}"
        if plan is None:
            return _view(title, [], blocked=problem, confirm="Add the roles and qualify")
        kept = [role for role in plan["roles_in_new_version"] if role not in plan["roles_added"]]
        changes = [f"Model server: {target}", f"Roles added: {', '.join(plan['roles_added'])}", f"Roles kept: {', '.join(kept) or 'none'}",
                   f"New Fleet version: {plan['fleet_id']} (a new version of {plan['active_fleet_id']}, which stays active until you confirm the activation)",
                   sear.WHOLE_VERSION, "New work is paused while the servers are checked, then the page asks before activating."]
        view = _view(title, changes, confirm="Add the roles and qualify")
        view["plan_digest"] = plan["digest"]
        view["add_roles"] = {"endpoint_id": target, "roles_added": list(plan["roles_added"]), "roles_kept": kept, "fleet_id": plan["fleet_id"], "active_fleet_id": plan["active_fleet_id"],
                             "endpoint_ids": list(plan["endpoint_ids"]), "config_change": plan["config_change"], "qualification": sear.WHOLE_VERSION}
        return view

    def _x_add_roles(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import fleet_requalify as fr
        from . import setup_endpoint_add_roles as sear
        from .intents import ledger_actor
        from .model_change import ModelChangeRefusal
        words = refusal(principal)
        if words is not None:
            raise AdminError(words)
        shown = params.get("plan_digest")
        if shown is None:
            raise AdminError("params.plan_digest is required: it binds the confirm to the plan the preview showed. Make a preview and send its plan_digest back. Nothing was changed.")
        plan, fresh, problem = self._add_roles_plan(target, params)
        if plan is None:
            raise AdminError(str(problem))
        requalifier = self._requalifier()
        reason = params.get("reason") or f"Added {', '.join(plan['roles_added'])} to {target}"
        hold = params.get("hold_seconds")

        def before_write() -> None:
            requalifier.preflight_version(list(plan["endpoint_ids"]), hold)
        try:
            written = sear.confirm(fresh, plan, shown, actor=ledger_actor(principal.principal_id), reason=reason, controller=self.machine_controller() if self.machine_controller else None,
                                   before_write=before_write, again=sear.PAGE_AGAIN)
        except ModelChangeRefusal as exc:
            raise AdminError(str(exc).replace("make a new plan with --plan", "make a new preview")) from None
        except fr.RequalifyRefused as exc:
            raise AdminError(str(exc)) from None
        fleet_id = plan["fleet_id"]
        try:
            job = requalifier.start_version(principal.principal_id, fleet_id, reason=reason, hold_seconds=hold)
        except Exception as exc:  # noqa: BLE001 - whatever stopped the start, the person is told what is written and how to start it
            raise AdminError(f"The roles were added ({written['changed']}) and Fleet {fleet_id} is imported and not active, but its qualification did not start: "
                             f"{str(exc)[:600]} {plan['active_fleet_id']} stays active. Next: fix that. {sear.qualify_appears(fleet_id)}.") from None
        return {"endpoint_id": target, "roles_added": list(plan["roles_added"]), "fleet_id": fleet_id, "active_fleet_id": plan["active_fleet_id"], "changed": written["changed"], "job": job,
                "words": f"Added {', '.join(plan['roles_added'])} to {target} and imported Fleet {fleet_id}. Its qualification has started; the page asks before activating it."}

    # ================================================================================================= qualify an imported version
    def _v_version(self, target: str, params: dict[str, Any]) -> None:
        if not isinstance(target, str) or not _FLEET_ID.fullmatch(target):
            raise AdminInvalid("The target is the id of an imported Fleet version, as the Admin page lists it.")
        extra = sorted(set(params) - _VERSION_PARAMS)
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Give plan_digest on confirm, and optionally a reason and hold_seconds.")
        _check_common(params)

    def _f_version(self, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the state is the version's and the active Fleet's
        try:
            return {"fleet_id": target, "plan_digest": self._requalifier().version_plan(target)["digest"], "problem": None}
        except Exception as exc:  # noqa: BLE001 - facts never raise
            return {"fleet_id": target, "plan_digest": None, "problem": str(exc)[:300]}

    def _p_version(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:  # noqa: ARG002 - the preview depends on the version only
        from .admin_machines import _view
        title = f"Qualify Fleet version {target}"
        try:
            plan = self._requalifier().version_plan(target)
        except Exception as exc:  # noqa: BLE001 - shown as the preview's blocked words
            return _view(title, [], blocked=str(exc)[:900], confirm="Qualify this version")
        added = "; ".join(f"{endpoint_id}: {', '.join(roles)}" for endpoint_id, roles in sorted(plan["roles_added"].items()))
        servers = "; ".join(f"{item['endpoint_id']} ({', '.join(item['roles'])})" for item in plan["endpoints"])
        changes = [f"Roles added: {added}", f"Checked: {servers}", plan["qualification"],
                   f"{plan['active_fleet_id']} stays active until you confirm the activation. New work is paused while the servers are checked."]
        view = _view(title, changes, confirm="Qualify this version")
        view["plan_digest"] = plan["digest"]
        view["qualify_version"] = plan
        return view

    def _x_version(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        words = refusal(principal)
        if words is not None:
            raise AdminError(words)
        shown = params.get("plan_digest")
        if shown is None:
            raise AdminError("params.plan_digest is required: it binds the confirm to the version the preview showed. Make a preview and send its plan_digest back. Nothing was changed.")
        reason = params.get("reason") or f"qualify Fleet version {target}"
        try:
            job = self._requalifier().start_version(principal.principal_id, target, reason=reason, plan_digest=shown, hold_seconds=params.get("hold_seconds"))
        except (ConductorError, ConfigurationError) as exc:
            raise AdminError(str(exc)[:900]) from None
        return {"fleet_id": target, "job": job, "words": f"The qualification of Fleet {target} has started; the page asks before activating it."}
