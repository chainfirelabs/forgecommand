"""The Admin page turns picture input on or off for one model server, the same change as ``forgecommand setup endpoint pictures``.

One admin intent, ``admin.endpoints.pictures`` (target = the endpoint id; params ``on`` (true or false), ``max_pictures`` (with ``on`` only), a bounded ``reason`` and the preview's
``plan_digest``).  The pattern is the network card's (``admin_network``): the plan (``setup_endpoint_pictures.build``) is made in ``prepare`` before the execution lock is taken, and
execute applies that plan with ``setup_endpoint_pictures.apply``, which refuses when ``controller.json`` is no longer the file the plan read.  Who may use it is ``admin_add_roles.refusal``'s
rule: a person signed in with an administrator account and a live admin session, never the emergency administrator, the workstation's own identity or automation.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .admin_errors import AdminError, AdminInvalid
from .config import MAX_ENDPOINT_PICTURES, ConfigurationError
from .errors import ConductorError

PICTURES_INTENT = "admin.endpoints.pictures"
_PARAMS = {"actor", "on", "max_pictures", "reason", "plan_digest"}
_REASON_LIMIT = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")
NOT_RUNNING = "The controller is not running in this process, so picture input cannot be changed from here. Use forgecommand setup endpoint pictures at the workstation. Nothing was changed."
WHO_WORDS = ("Turning picture input on or off is done by a person signed in with an administrator account and a live admin session. The emergency administrator, the workstation's own identity "
             "and automation tokens cannot do it. At the workstation use: forgecommand setup endpoint pictures SERVER --on --plan. Nothing was changed.")


def refusal(principal: Any) -> str | None:
    """The add-roles rule (``admin_add_roles.refusal``), with this action's words."""
    from .admin_add_roles import refusal as add_roles_refusal
    return None if add_roles_refusal(principal) is None else WHO_WORDS


class AdminPicturesSections:
    """Mixed into ``AdminService``; expects ``self._certificate_settings`` (the running controller's settings) and ``self._prepared``."""

    def pictures_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(PICTURES_INTENT, self._v_pictures, self._f_pictures, self._p_pictures, self._x_pictures, self._prepare_pictures)]

    # ================================================================================================= the page's data
    def pictures_overview(self) -> dict[str, Any]:
        """Each configured model server's picture setting, read fresh from controller.json (admin-only).  Never raises."""
        from . import model_change as mc
        from .inference_policy import LOOPBACK_HOSTS
        from .setup_endpoint_pictures import _host
        try:
            settings = self._certificate_settings()
            if settings is None:
                return {"readable": False, "servers": {}}
            _raw, body, _status = mc.read_config(mc.controller_config_path(settings))
            pool = body.get("inference_endpoints")
            rows = [item for item in pool.get("endpoints", []) if isinstance(item, dict) and item.get("retired") is not True] if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list) else []
            servers = {str(row["endpoint_id"]): {"accepts_images": row.get("accepts_images") is True, "max_pictures": row.get("max_pictures", 1),
                                                 "vision": "vision" in (row.get("model_roles") if isinstance(row.get("model_roles"), list) else []),
                                                 "on_this_machine": _host(row.get("url")) in LOOPBACK_HOSTS}
                       for row in rows if isinstance(row.get("endpoint_id"), str)}
            return {"readable": True, "servers": servers, "max_pictures_limit": MAX_ENDPOINT_PICTURES}
        except Exception:  # noqa: BLE001 - the overview never fails for this: "not read" is shown as such, and no button is offered
            return {"readable": False, "servers": {}}

    # ================================================================================================= the intent
    def _v_pictures(self, target: str, params: dict[str, Any]) -> None:
        from .setup_endpoint import ENDPOINT_ID
        if not isinstance(target, str) or not ENDPOINT_ID.fullmatch(target):
            raise AdminInvalid("The target is a model server's id, as the first column of: forgecommand setup endpoint list")
        extra = sorted(set(params) - _PARAMS)
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Give on (true or false), and optionally max_pictures and a reason.")
        on = params.get("on")
        if not isinstance(on, bool):
            raise AdminInvalid("params.on is true to send pictures to this server, or false to stop.")
        count = params.get("max_pictures")
        if count is not None:
            if not on:
                raise AdminInvalid("params.max_pictures goes with on: true.")
            if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_ENDPOINT_PICTURES:
                raise AdminInvalid(f"params.max_pictures is a whole number from 1 to {MAX_ENDPOINT_PICTURES}: the most pictures one request may carry.")
        reason = params.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > _REASON_LIMIT or any(ord(char) < 32 or ord(char) == 127 for char in reason)):
            raise AdminInvalid(f"params.reason is one line of at most {_REASON_LIMIT} characters.")
        digest = params.get("plan_digest")
        if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise AdminInvalid("params.plan_digest is the plan's digest from the preview: 64 lowercase hex characters.")

    def _pictures_plan_for(self, target: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, Any, str | None]:
        """(plan, fresh settings, None) or (None, None, the sentence saying why there is no plan).  Reads only."""
        from . import setup_endpoint_pictures as sep
        from .config import Settings
        settings = self._certificate_settings()
        if settings is None:
            return None, None, NOT_RUNNING
        try:
            fresh = Settings.from_root(Path(settings.root))
        except (ConductorError, OSError, ValueError) as exc:
            return None, None, f"The controller's settings could not be read, so picture input cannot be changed from here ({str(exc)[:300]}). Nothing was changed. Check the controller with: forgecommand doctor."
        try:
            plan = sep.build(fresh, endpoint_id=target, on=params.get("on") is True, max_pictures=params.get("max_pictures"), reason=params.get("reason") or None)
        except (ConductorError, ConfigurationError, OSError, ValueError) as exc:
            return None, None, str(exc)[:900].replace("make a new plan with --plan", "make a new preview")
        return plan, fresh, None

    def _f_pictures(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """The plan's digest (or why there is none): a change to controller.json makes the preview stale.  Never raises."""
        try:
            plan, _fresh, problem = self._pictures_plan_for(target, params)
        except Exception as exc:  # noqa: BLE001 - facts never raise
            plan, problem = None, f"The plan could not be made ({type(exc).__name__})."
        return {"id": target, "on": params.get("on"), "plan_digest": None if plan is None else plan["digest"], "problem": problem}

    def _prepare_pictures(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        """The plan, made before the execution lock is taken; execute applies this plan, and ``apply`` checks the file again."""
        self._prepared.value = None
        plan, fresh, problem = self._pictures_plan_for(target, params)
        self._prepared.value = {"kind": "pictures", "target": target, "params": {key: params.get(key) for key in _PARAMS - {"actor", "plan_digest"}}, "plan": plan, "settings": fresh, "problem": problem}

    def _p_pictures(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        from .admin_machines import _view
        plan, _fresh, problem = self._pictures_plan_for(target, params)
        on = params.get("on") is True
        title = f"Send pictures to {target}" if on else f"Stop sending pictures to {target}"
        confirm = "Turn pictures on" if on else "Turn pictures off"
        if plan is None:
            return _view(title, [], blocked=problem, confirm=confirm)
        if on:
            changes = [f"{target} may be sent up to {plan['max_pictures_after']} picture{'s' if plan['max_pictures_after'] != 1 else ''} per request."]
        else:
            changes = [f"{target} is sent no more pictures. Its vision role stays."]
        changes += list(plan["fleet"])
        changes.append("It takes effect when the controller next reads its settings, once no worker is running.")
        view = _view(title, changes, confirm=confirm)
        view["plan_digest"] = plan["digest"]
        return view

    def _x_pictures(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import setup_endpoint_pictures as sep
        from .model_change import ModelChangeRefusal
        prepared = getattr(self._prepared, "value", None)
        self._prepared.value = None
        words = refusal(principal)
        if words is not None:
            raise AdminError(words)
        wanted = {key: params.get(key) for key in _PARAMS - {"actor", "plan_digest"}}
        if not isinstance(prepared, dict) or prepared.get("kind") != "pictures" or prepared.get("target") != target or prepared.get("params") != wanted:
            raise AdminError("The picture change was not planned for this request. Nothing was changed. Make a new preview and confirm again.")
        plan = prepared["plan"]
        if plan is None:
            raise AdminError(str(prepared["problem"]))
        shown = params.get("plan_digest")
        if shown is None:
            raise AdminError("params.plan_digest is required: it binds the confirm to the change the preview showed. Make a preview and send its plan_digest back. Nothing was changed.")
        if shown != plan["digest"]:
            raise AdminError("What the controller finds now is not what the preview showed (the settings file differs). Nothing was changed. Make a new preview and read it again.")
        try:
            done = sep.apply(prepared["settings"], plan, actor=principal.principal_id)
        except ModelChangeRefusal as exc:
            raise AdminError(str(exc).replace("make a new plan with --plan", "make a new preview")) from None
        except (ConductorError, OSError) as exc:
            raise AdminError(str(exc)[:600]) from None
        words = f"Changed: {target} is sent pictures once its picture check has passed." if plan["accepts_images_after"] else f"Changed: {target} is sent no more pictures."
        return {"endpoint_id": target, "on": plan["accepts_images_after"], "max_pictures": plan["max_pictures_after"], "words": words + " " + sep.RELOAD_NOTE,
                "next": list(plan["fleet"]), "backup": done["backup"], "record": done["record"], "plan_digest": plan["digest"]}
