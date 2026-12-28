"""FC-NOFILE NF3c: the Admin page's Settings card changes the controller settings ``forgecommand setup setting`` changes, with the same plan and apply.

One admin intent, ``admin.settings.set`` (target = the setting's name, closed to ``setup_setting.KEYS``; params ``value``, ``clear``, ``add``, ``remove``, ``account``, ``endpoint``, a bounded ``reason``
and the preview's ``plan_digest``).  The pattern is the telemetry source's: the plan (``setup_setting.build``) is made in ``prepare`` before the execution lock is taken; execute applies that plan with
``setup_setting.apply`` (backup, record, load check, put back on failure), which refuses when ``controller.json`` is no longer the file the plan read.  A refusal is shown in the setter's own words.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .admin_errors import AdminError, AdminInvalid
from .config import ConfigurationError
from .errors import ConductorError

SETTINGS_INTENT = "admin.settings.set"
SERVER_LIMIT_KEYS = ("capability_tier", "max_risk", "slots")      # a model server's tier, max risk and slots: decided by a signed-in administrator, never the emergency administrator
EMERGENCY_SERVER_LIMITS_WORDS = ("The emergency administrator cannot change a model server's tier, max risk or slots. Sign in as an administrator to change them, "
                                 "or run forgecommand setup setting at the controller's own terminal.")
_PARAMS = {"actor", "value", "clear", "add", "remove", "account", "endpoint", "allowed", "provider", "profiles", "networks", "reason", "plan_digest"}
_TEXT = ("value", "add", "remove", "account", "endpoint", "allowed", "provider", "profiles", "networks")
_TEXT_LIMIT = 600
_REASON_LIMIT = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")
NOT_RUNNING = "The controller is not running in this process, so its settings cannot be changed from here. Nothing was changed."


def _entry_words(item: dict[str, Any]) -> str:
    """A project source entry in plain words: a folder with who may add from it, or a Git host with its provider and profiles."""
    if "host" in item:
        extra = f"; also reachable on {', '.join(item['allowed_networks'])}" if item.get("allowed_networks") else ""
        return f"{item.get('scheme')}://{item.get('host')}:{item.get('port')} ({item.get('provider')}; profiles {', '.join(item.get('profiles') or [])}{extra})"
    allowed = item.get("allowed")
    return f"{item.get('path')} ({'everyone' if allowed == 'everyone' else 'only accounts ' + ', '.join(allowed or [])})"


def _words(value: Any) -> str:
    """A setting's value in plain words for the preview."""
    if value is None or value == "":
        return "not set"
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, dict):
        return ", ".join(f"{name}: {_words(item)}" for name, item in value.items()) or "none"
    if isinstance(value, list):
        if not value:
            return "none"
        return "; ".join(_entry_words(item) if isinstance(item, dict) and ("allowed" in item or "host" in item) else f"{item['path']} (for {'the workstation only' if item.get('account') is None else 'account ' + str(item['account'])})" if isinstance(item, dict) and "path" in item else str(item) for item in value)
    return str(value)


class AdminSettingsSections:
    """Mixed into ``AdminService``; expects ``self._certificate_settings`` (the running controller's settings) and ``self._prepared``."""

    def settings_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(SETTINGS_INTENT, self._v_setting, self._f_setting, self._p_setting, self._x_setting, self._prepare_setting)]

    # ================================================================================================= the page's data
    def settings_overview(self) -> dict[str, Any]:
        """Each changeable setting, its value now, what it does and when a change takes effect, read fresh from the controller's files (admin-only).  Never raises."""
        from . import setup_setting
        from .config import Settings
        try:
            settings = self._certificate_settings()
            if settings is None:
                return {"readable": False, "settings": [], "problem": NOT_RUNNING}
            saved = Settings.from_root(Path(settings.root))
            listed = setup_setting.listing(saved)["settings"]
            rows = [{**row, "does": str(row["does"]).split(" Change with ")[0], "kind": setup_setting.KEYS[row["key"]].kind, "terminal_only": setup_setting.KEYS[row["key"]].terminal_only,
                     **({"human": setup_setting.gib_words(int(row["current"])), "current_gib": int(row["current"]) // (1024 ** 3) if int(row["current"]) % (1024 ** 3) == 0 else None} if row["key"] == "workspace_estimate_default_bytes" else {}),
                     **({"start_line": self._start_line()} if row["key"] == "api_allow_origins" else {})} for row in listed]
            return {"readable": True, "settings": rows}
        except Exception as exc:  # noqa: BLE001 - the overview never fails for this: "not read" is shown as such, and no form is offered
            return {"readable": False, "settings": [], "problem": f"The controller's settings could not be read ({type(exc).__name__}: {str(exc)[:160]}). Nothing was changed."}

    def _start_line(self) -> list[str]:
        """The running listener's start-line dashboard addresses (issues row 151), in browser form; empty when none is known.  Never raises."""
        try:
            return [str(item).rstrip("/") for item in getattr(self, "_start_line_origins", lambda: [])()][:16]
        except Exception:  # noqa: BLE001 - unknown is shown as none
            return []

    # ================================================================================================= the intent
    def _v_setting(self, target: str, params: dict[str, Any]) -> None:
        from . import setup_setting
        if target not in setup_setting.KEYS:
            raise AdminInvalid(f"The target is the name of a setting this page changes: {setup_setting.key_names()}.")
        if setup_setting.KEYS[target].terminal_only:
            raise AdminInvalid(f"{setup_setting.KEYS[target].title} cannot be changed from this page. It decides which program workers launch on this machine, so it is changed only at the controller's own terminal. On the controller's machine run: forgecommand setup setting {target} --set /full/path")
        extra = sorted(set(params) - _PARAMS)
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Give value or clear (add or remove, and for writable_folders an account, for project_roots allowed, for project_git_hosts provider, profiles and networks; an endpoint for capability_tier), and an optional reason.")
        for name in _TEXT:
            item = params.get(name)
            if item is not None and (not isinstance(item, str) or len(item) > _TEXT_LIMIT or any(ord(char) < 32 for char in item)):
                raise AdminInvalid(f"params.{name} is one line of text of at most {_TEXT_LIMIT} characters.")
        if "clear" in params and not isinstance(params["clear"], bool):
            raise AdminInvalid("params.clear is true or false.")
        reason = params.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > _REASON_LIMIT or any(ord(char) < 32 for char in reason)):
            raise AdminInvalid(f"params.reason is one line of at most {_REASON_LIMIT} characters.")
        digest = params.get("plan_digest")
        if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise AdminInvalid("params.plan_digest is the plan's digest from the preview: 64 lowercase hex characters.")

    def _f_setting(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Local reads only (never raises): the file's digest, so a change to controller.json makes the preview stale."""
        facts: dict[str, Any] = {"key": target, "before_sha256": None}
        try:
            from . import model_change as mc
            settings = self._certificate_settings()
            if settings is None:
                facts["problem"] = NOT_RUNNING
                return facts
            raw, _body, _status = mc.read_config(mc.controller_config_path(settings))
            facts["before_sha256"] = hashlib.sha256(raw).hexdigest()
        except Exception as exc:        # noqa: BLE001 - facts never raise: whatever cannot be read is named, and the preview and confirm say why
            facts["problem"] = f"The configuration could not be read ({type(exc).__name__}: {str(exc)[:160]}). Nothing was changed."
        return facts

    def _setting_plan_for(self, target: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, Any, str | None]:
        """(plan, fresh settings, None) or (None, None, the sentence saying why there is no plan)."""
        from . import setup_setting
        from .config import Settings
        settings = self._certificate_settings()
        if settings is None:
            return None, None, NOT_RUNNING
        try:
            fresh = Settings.from_root(Path(settings.root))
        except (ConductorError, OSError, ValueError) as exc:
            return None, None, f"The controller's settings could not be read, so none can be changed from here ({str(exc)[:300]}). Nothing was changed. Check the controller with: forgecommand doctor."
        try:
            plan = setup_setting.build(fresh, key=target, value=params.get("value"), clear=params.get("clear") is True, reason=params.get("reason") or None,
                                       add=params.get("add"), remove=params.get("remove"), account=params.get("account"), endpoint=params.get("endpoint"),
                                       allowed=params.get("allowed"), provider=params.get("provider"), profiles=params.get("profiles"), networks=params.get("networks"))
        except (ConductorError, ConfigurationError, OSError, ValueError) as exc:
            return None, None, str(exc)[:900]
        return plan, fresh, None

    def _prepare_setting(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        """The plan, made before the execution lock is taken; execute applies this plan, and ``apply`` checks the file again."""
        self._prepared.value = None
        plan, fresh, problem = self._setting_plan_for(target, params)
        self._prepared.value = {"kind": "setting", "target": target, "params": {key: params.get(key) for key in _PARAMS - {"actor", "plan_digest"}}, "plan": plan, "settings": fresh, "problem": problem}

    def _p_setting(self, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        from . import setup_setting
        from .admin_machines import _view
        plan, _fresh, problem = self._setting_plan_for(target, params)
        name = setup_setting.KEYS[target].title if target in setup_setting.KEYS else target
        title = f"Change the setting {name}"
        if target in SERVER_LIMIT_KEYS and getattr(principal, "auth_method", None) == "emergency":
            return _view(title, [], blocked=EMERGENCY_SERVER_LIMITS_WORDS, confirm="Change the setting")
        if plan is None:
            return _view(title, [], blocked=problem, confirm="Change the setting")
        change = plan["changed_keys"][target]
        changes = [f"{name}: {_words(change['before'])} → {_words(change['after'])}", f"It takes effect {plan['takes_effect']}."]
        if plan.get("note"):
            changes.append(str(plan["note"]).split(" Give it one with:")[0].split(" To withdraw it, ")[0])      # the commands stay on the command line; the dialog says where
        view = _view(title, changes, confirm="Change the setting")
        if plan["unchanged"]:
            view["changes"] = [f"{name} already has that value."]
            view["blocked"] = "it already has that value, so there is nothing to change."
        view["plan_digest"] = plan["digest"]
        return view

    def _apply_live(self, actor: str) -> list[str] | None:
        """NF3e2a: the saved value reaches the running controller now.  None when the controller is not reachable or the saved file does not load (the next dispatch cycle applies it)."""
        controller = self.machine_controller() if self.machine_controller else None
        apply = getattr(controller, "apply_live_settings", None)
        if apply is None:
            return None
        try:
            return apply(actor=actor)
        except (ConductorError, OSError, ValueError):
            return None

    def _x_setting(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import setup_setting
        from .model_change import ModelChangeRefusal
        if target in SERVER_LIMIT_KEYS and getattr(principal, "auth_method", None) == "emergency":
            self._prepared.value = None
            raise AdminError(EMERGENCY_SERVER_LIMITS_WORDS + " Nothing was changed.")
        prepared = getattr(self._prepared, "value", None)
        self._prepared.value = None
        wanted = {key: params.get(key) for key in _PARAMS - {"actor", "plan_digest"}}
        if not isinstance(prepared, dict) or prepared.get("kind") != "setting" or prepared.get("target") != target or prepared.get("params") != wanted:
            raise AdminError("The setting was not planned for this change. Nothing was changed. Make a new preview and confirm again.")
        plan = prepared["plan"]
        if plan is None:
            raise AdminError(str(prepared["problem"]))
        shown = params.get("plan_digest")
        if shown is None:
            raise AdminError("params.plan_digest is required: it binds the confirm to the change the preview showed. Make a preview and send its plan_digest back.")
        if shown != plan["digest"]:
            raise AdminError("What the controller finds now is not what the preview showed (the settings file or a value differs). Nothing was changed. Make a new preview and read it again.")
        if plan["unchanged"]:
            raise AdminError(f"{target} already has that value, so there is nothing to change. Nothing was changed.")
        try:
            done = setup_setting.apply(prepared["settings"], plan, actor=principal.principal_id)
        except ModelChangeRefusal as exc:
            raise AdminError(str(exc)) from None
        except (ConductorError, OSError) as exc:
            raise AdminError(str(exc)[:600]) from None
        after = plan["changed_keys"][target]["after"]
        name = setup_setting.KEYS[target].title
        applied: list[str] | None = [] if target not in setup_setting.LIVE_KEYS else self._apply_live(principal.principal_id)
        words = f"Changed: {name} is now {_words(after)}. It takes effect {plan['takes_effect']}."
        if applied is None:
            words += " It could not be applied to the running controller just now, so it applies at the next dispatch cycle."
        return {"key": target, "words": words, "backup": done["backup"], "record": done["record"], "plan_digest": plan["digest"]}
