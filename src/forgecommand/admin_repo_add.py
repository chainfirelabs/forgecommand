"""FC-REPO-ADD-LIVE b1: ``admin.repos.add`` registers an existing Git checkout while the controller runs.

One rule set: the plan is ``repo_register.build`` (after the D5 path checks), the same function the command line's ``repo add --plan`` uses, so its digest is the same value.
The write is ``Controller.add_planned_repository``: the registry lock, a fresh plan that must match, the backup and record, the atomic write with read-back and rollback, then
the controller's own publish steps.  Only the workstation may send it in this slice; every other principal is refused in words and again when the change is carried out.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from . import repo_register
from .admin_errors import AdminError, AdminInvalid
from .errors import ConductorError
from .model_change import ModelChangeRefusal
from .policy_admin import VIA_WORKSTATION, via_of

REPO_ADD_INTENT = "admin.repos.add"
_PARAMS = {"path", "visibility", "repository_id", "policy_profile", "credential_profile", "provider", "plan_digest"}
_LIMIT = 4096
NOT_RUNNING = "The controller is not running in this process, so a repository cannot be added from here. Nothing was changed."
WORKSTATION_COMMAND = "run forgecommand repo add with the checkout's full path, its --visibility and --plan, then the same command with --confirm and the digest it printed"


def _say(exc: BaseException) -> str:
    code = getattr(exc, "code", None)
    return f"{code}: {exc}" if code else str(exc)


class AdminRepoAddSections:
    """Mixed into ``AdminService``; expects ``self.machine_controller`` (the running Controller), ``self.current_principal`` (who the precondition is read for) and ``self._only``."""

    current_principal: Callable[[], Any] | None = None     # IntentService installs it
    machine_controller: Callable[[], Any] | None = None    # IntentService installs the provider of the Controller

    @staticmethod
    def _only(params: Mapping[str, Any], allowed: set[str]) -> None:       # (AdminService's own, which comes first in the order of bases, is used)
        extra = sorted(set(params) - allowed - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(allowed)) or 'none'}.")

    def repo_add_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(REPO_ADD_INTENT, self._v_repo_add, self._f_repo_add, self._p_repo_add, self._x_repo_add)]

    # ================================================================================================= who may send it
    @staticmethod
    def repo_add_refusal(principal: Any) -> str | None:
        """A refusal that depends on who asks.  Only the workstation may add a repository for now; applied again when the change is carried out."""
        if via_of(principal) == VIA_WORKSTATION:
            return None
        if getattr(principal, "auth_method", None) == "emergency":
            return ("EMERGENCY: The emergency administrator makes admin changes only and cannot add a repository, because the path would be read by the controller's own account. "
                    f"Do it at the workstation ({WORKSTATION_COMMAND}). Nothing was changed.")
        if not getattr(principal, "is_human", True):
            return ("AUTOMATION: An automation token cannot add a repository, because a new repository widens what work can change. "
                    f"Do it at the workstation ({WORKSTATION_COMMAND}). Nothing was changed.")
        return ("NOT_WORKSTATION: Only the workstation can add a repository to the running controller for now, because the path is read from the controller's own disk. "
                f"Do it at the workstation ({WORKSTATION_COMMAND}). Nothing was changed.")

    # ================================================================================================= the intent
    def _v_repo_add(self, target: str, params: dict[str, Any]) -> None:
        self._only(params, _PARAMS)
        if not repo_register.REPOSITORY_ID.fullmatch(target) or ".." in target or target.endswith("/"):
            raise AdminInvalid("The target is the repository id to register: letters, digits, dots, dashes, underscores and slashes (for example example/project).")
        if not isinstance(params.get("path"), str) or not params["path"] or len(params["path"]) > _LIMIT:
            raise AdminInvalid("params.path is required: the full path of the checkout, as text.")
        for key in ("visibility", "repository_id", "policy_profile", "credential_profile", "provider", "plan_digest"):
            if key in params and (not isinstance(params[key], str) or len(params[key]) > 200):
                raise AdminInvalid(f"params.{key} is text of at most 200 characters.")
        if "repository_id" in params and params["repository_id"] != target:
            raise AdminInvalid("params.repository_id, when given, is the same as the target.")
        digest = params.get("plan_digest")
        if not isinstance(digest, str) or not repo_register.DIGEST.fullmatch(digest):
            raise AdminInvalid("params.plan_digest is required: the digest that forgecommand repo add --plan printed, 64 lowercase hex characters.")

    def _repo_add_settings(self) -> Any:
        controller = self.machine_controller() if self.machine_controller else None
        return controller, getattr(controller, "settings", None)

    @staticmethod
    def _repo_add_inputs(target: str, params: Mapping[str, Any]) -> dict[str, Any]:
        return {"path": params.get("path"), "repository_id": target, "policy_profile": params.get("policy_profile"), "credential_profile": params.get("credential_profile"),
                "provider": params.get("provider"), "visibility": params.get("visibility")}

    def _repo_add_plan(self, target: str, params: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        """(plan, None) or (None, the sentence saying why there is no plan).  Never raises.  Who asks is judged first, then the path; Git runs only after both."""
        principal = self.current_principal() if self.current_principal else None
        refusal = self.repo_add_refusal(principal) if principal is not None else "NOT_WORKSTATION: Who is asking could not be determined, so nothing was read. Nothing was changed."
        if refusal is not None:
            return None, refusal
        _controller, settings = self._repo_add_settings()
        if settings is None:
            return None, NOT_RUNNING
        try:
            return repo_register.build_live(settings, self._repo_add_inputs(target, params)), None
        except (ConductorError, OSError, ValueError) as exc:
            return None, _say(exc)[:900]

    def _f_repo_add(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """The precondition: the plan (its digest is ``repo_register.build``'s own, the command line's), or the reason there is no plan.  Never raises."""
        plan, problem = self._repo_add_plan(target, params)
        if plan is None:
            return {"repository_id": target, "path": params.get("path"), "problem": problem}
        return repo_register.public(plan)

    def _p_repo_add(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        from .admin_machines import _view
        title = f"Add the repository {target}"
        plan, problem = self._repo_add_plan(target, params)
        if plan is None:
            return _view(title, [], blocked=problem, confirm="Add the repository")
        entry = plan["entry"]
        changes = [f"Register {entry['local_checkout']} as {target}.", f"Visibility: {entry['visibility']}. Policy profile: {entry['policy_profile']}. Credential profile: {entry['credential_profile']}.",
                   "It has no cloud access until an administrator grants it. The running controller uses it from the next dispatch cycle."]
        view = _view(title, changes, confirm="Add the repository")
        view["plan_digest"] = plan["digest"]
        if plan["digest"] != params.get("plan_digest"):
            view["blocked"] = "The digest given is not this plan's digest. Use the digest shown here, or make a new plan."
        return view

    def _x_repo_add(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        refusal = self.repo_add_refusal(principal)
        if refusal is not None:
            raise AdminError(refusal)
        controller, settings = self._repo_add_settings()
        if controller is None or settings is None or not hasattr(controller, "add_planned_repository"):
            raise AdminError(NOT_RUNNING)

        def replan() -> dict[str, Any]:
            return repo_register.build_live(controller.settings, self._repo_add_inputs(target, params))
        try:
            done = controller.add_planned_repository(params["plan_digest"], replan, actor=principal.principal_id)
        except ModelChangeRefusal as exc:
            raise AdminError(_say(exc)) from None
        except (ConductorError, OSError, ValueError) as exc:
            raise AdminError(str(exc)[:600]) from None
        return {"repository_id": target, "words": f"Registered {target}. The running controller uses it from the next dispatch cycle.", "plan_digest": params["plan_digest"], **done}
