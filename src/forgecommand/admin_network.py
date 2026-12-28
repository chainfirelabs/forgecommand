"""FC-ADMIN-NETSTMT: the Admin page's "Model server network" card shows the inference network policy and changes the two things ``forgecommand setup endpoint network`` changes there with a plan.

One admin intent, ``admin.network.set`` (target closed to ``statement`` and ``clear_plain_http``; params ``statement`` (statement target only), a bounded ``reason`` and the preview's ``plan_digest``).
The pattern is the settings card's: the plan (``setup_endpoint_network.build_statement`` / ``build_clear``) is made in ``prepare`` before the execution lock is taken; execute applies that plan with
``setup_endpoint_network.apply``, which refuses when ``controller.json`` is no longer the file the plan read.  The text of a statement is never stored or echoed (only its sha256, as the plan has it).
Removing an address is not offered here: it is done on the command line.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .admin_errors import AdminError, AdminInvalid
from .config import ConfigurationError
from .errors import ConductorError

NETWORK_INTENT = "admin.network.set"
TARGETS = ("statement", "clear_plain_http")
_PARAMS = {"actor", "statement", "reason", "plan_digest"}
_STATEMENT_LIMIT = 600
_REASON_LIMIT = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")
NOT_RUNNING = "The controller is not running in this process, so its network policy cannot be changed from here. Nothing was changed."


def _line(value: Any, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit and not any(ord(char) < 32 or ord(char) == 127 for char in value)


class AdminNetworkSections:
    """Mixed into ``AdminService``; expects ``self._certificate_settings`` (the running controller's settings) and ``self._prepared``."""

    def network_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(NETWORK_INTENT, self._v_network, self._f_network, self._p_network, self._x_network, self._prepare_network)]

    # ================================================================================================= the page's data
    def network_overview(self) -> dict[str, Any]:
        """The inference network policy as ``setup endpoint network`` shows it, read fresh (admin-only).  Never raises."""
        from . import setup_endpoint_network as sen
        from .config import Settings
        try:
            settings = self._certificate_settings()
            if settings is None:
                return {"readable": False, "problem": NOT_RUNNING}
            shown = sen.show(Settings.from_root(Path(settings.root)))
            keep = ("policy", "summary", "private_targets", "tls", "allow_plain_http", "acknowledgement_held", "insecure_network", "plain_http_in_force", "plain_http_used_by")
            return {"readable": True, **{key: shown[key] for key in keep if key in shown}}
        except Exception as exc:  # noqa: BLE001 - the overview never fails for this: "not read" is shown as such, and no form is offered
            return {"readable": False, "problem": f"The network policy could not be read ({type(exc).__name__}: {str(exc)[:200]}). Nothing was changed."}

    # ================================================================================================= the intent
    def _v_network(self, target: str, params: dict[str, Any]) -> None:
        if target not in TARGETS:
            raise AdminInvalid("The target is what to change in the network policy: statement (replace the plain-HTTP statement) or clear_plain_http (switch plain HTTP off).")
        extra = sorted(set(params) - _PARAMS)
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Give statement (for the statement target only) and an optional reason.")
        statement = params.get("statement")
        if target == "statement":
            if not _line(statement, _STATEMENT_LIMIT) or not statement.strip():
                raise AdminInvalid(f"params.statement is one line of text, 1 to {_STATEMENT_LIMIT} characters: the sentence saying you accept unencrypted traffic.")
        elif statement is not None:
            raise AdminInvalid("params.statement is only for the statement target.")
        reason = params.get("reason")
        if reason is not None and not _line(reason, _REASON_LIMIT):
            raise AdminInvalid(f"params.reason is one line of at most {_REASON_LIMIT} characters.")
        digest = params.get("plan_digest")
        if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise AdminInvalid("params.plan_digest is the plan's digest from the preview: 64 lowercase hex characters.")

    def _f_network(self, target: str, _params: dict[str, Any]) -> dict[str, Any]:
        """Local reads only (never raises): the file's digest, so a change to controller.json makes the preview stale."""
        facts: dict[str, Any] = {"target": target, "before_sha256": None}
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

    def _network_plan_for(self, target: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, Any, str | None]:
        """(plan, fresh settings, None) or (None, None, the sentence saying why there is no plan)."""
        from . import setup_endpoint_network as sen
        from .config import Settings
        settings = self._certificate_settings()
        if settings is None:
            return None, None, NOT_RUNNING
        try:
            fresh = Settings.from_root(Path(settings.root))
        except (ConductorError, OSError, ValueError) as exc:
            return None, None, f"The controller's settings could not be read, so the network policy cannot be changed from here ({str(exc)[:300]}). Nothing was changed. Check the controller with: forgecommand doctor."
        try:
            reason = params.get("reason") or None
            plan = sen.build_statement(fresh, statement=params.get("statement"), reason=reason) if target == "statement" else sen.build_clear(fresh, reason=reason)
        except (ConductorError, ConfigurationError, OSError, ValueError) as exc:
            return None, None, str(exc)[:900]
        return plan, fresh, None

    def _prepare_network(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        """The plan, made before the execution lock is taken; execute applies this plan, and ``apply`` checks the file again."""
        self._prepared.value = None
        plan, fresh, problem = self._network_plan_for(target, params)
        self._prepared.value = {"kind": "network", "target": target, "params": {key: params.get(key) for key in _PARAMS - {"actor", "plan_digest"}}, "plan": plan, "settings": fresh, "problem": problem}

    def _p_network(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        from .admin_machines import _view
        plan, _fresh, problem = self._network_plan_for(target, params)
        replace = target == "statement"
        title = "Replace the plain-HTTP statement" if replace else "Switch plain HTTP off"
        confirm = "Replace the statement" if replace else "Switch plain HTTP off"
        if plan is None:
            return _view(title, [], blocked=problem, confirm=confirm)
        if replace:
            changes = ["The statement on record is replaced by the one you wrote. Only its sha256 fingerprint is kept; the text itself is not stored."]
        else:
            changes = ["Plain HTTP is switched off and the acknowledgment is removed. The private addresses and pinned certificates stay."]
        changes += [str(note) for note in plan["notes"]]
        changes.append("It takes effect when the controller next reads its settings, once no worker is running.")
        view = _view(title, changes, confirm=confirm)
        view["plan_digest"] = plan["digest"]
        return view

    def _x_network(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import setup_endpoint_network as sen
        from .model_change import ModelChangeRefusal
        prepared = getattr(self._prepared, "value", None)
        self._prepared.value = None
        wanted = {key: params.get(key) for key in _PARAMS - {"actor", "plan_digest"}}
        if not isinstance(prepared, dict) or prepared.get("kind") != "network" or prepared.get("target") != target or prepared.get("params") != wanted:
            raise AdminError("The network change was not planned for this request. Nothing was changed. Make a new preview and confirm again.")
        plan = prepared["plan"]
        if plan is None:
            raise AdminError(str(prepared["problem"]))
        shown = params.get("plan_digest")
        if shown is None:
            raise AdminError("params.plan_digest is required: it binds the confirm to the change the preview showed. Make a preview and send its plan_digest back.")
        if shown != plan["digest"]:
            raise AdminError("What the controller finds now is not what the preview showed (the settings file differs). Nothing was changed. Make a new preview and read it again.")
        try:
            done = sen.apply(prepared["settings"], plan, actor=principal.principal_id)
        except ModelChangeRefusal as exc:
            raise AdminError(str(exc)) from None
        except (ConductorError, OSError) as exc:
            raise AdminError(str(exc)[:600]) from None
        words = "Changed: the plain-HTTP statement was replaced." if target == "statement" else "Changed: plain HTTP is switched off and the acknowledgment was removed."
        return {"target": target, "words": words + " " + sen.RESTART_NOTE, "backup": done["backup"], "record": done["record"], "plan_digest": plan["digest"]}
