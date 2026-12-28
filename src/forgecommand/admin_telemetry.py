"""FC-49r4c r4c5 (R12): the Admin page shows where each model server's telemetry is read from and changes it with the same plan and apply as ``forgecommand setup endpoint telemetry``.

One admin intent, ``admin.endpoints.telemetry`` (target = the endpoint id; params ``form`` = ``local`` or ``machine`` with ``machine`` and ``service``, and a bounded ``reason``), built on the
certificate-replace pattern: the plan (and, for the local form, the lookup of the service that runs the model server) is made in ``prepare`` before the execution lock is taken; execute applies that
plan with ``setup_endpoint.apply`` (backup, record, load check, put back on failure), which refuses when ``controller.json`` is no longer the file the plan read.  Nothing is contacted and no access is granted.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .admin_errors import AdminError, AdminInvalid
from .config import ConfigurationError
from .errors import ConductorError

TELEMETRY_INTENT = "admin.endpoints.telemetry"
_PARAMS = {"actor", "form", "machine", "service", "reason", "plan_digest"}
_REASON_LIMIT = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")
LOOKUP_PROBLEM = "The controller is not running in this process, so the telemetry source cannot be changed from here. Use forgecommand setup endpoint telemetry at the workstation. Nothing was changed."


def source_words(entry: Any) -> str:
    """One entry of ``qualification_service_units`` in words (None means none is recorded)."""
    if isinstance(entry, dict) and isinstance(entry.get("machine"), str) and isinstance(entry.get("service"), str):
        return f"the service {entry['service']} on the enrolled machine {entry['machine']}"
    if isinstance(entry, dict) and isinstance(entry.get("unit"), str):
        scope = "system" if entry.get("system") is True else "user"
        container = entry.get("container")
        return f"the {scope} service {entry['unit']} on this machine" + (f", which runs the container {container}" if isinstance(container, str) and container else "")
    return "not recorded"


def source_view(entry: Any) -> dict[str, Any] | None:
    """The read shape of an entry: ``{form:"local",unit,system,container|null}``, ``{form:"machine",machine,service}`` or None."""
    if not isinstance(entry, dict):
        return None
    if isinstance(entry.get("machine"), str) and isinstance(entry.get("service"), str):
        return {"form": "machine", "machine": entry["machine"], "service": entry["service"]}
    if isinstance(entry.get("unit"), str):
        container = entry.get("container")
        return {"form": "local", "unit": entry["unit"], "system": entry.get("system") is True, "container": container if isinstance(container, str) and container else None}
    return None


class AdminTelemetrySections:
    """Mixed into ``AdminService``; expects ``self._certificate_settings`` (the running controller's settings), ``self._prepared`` and ``self._clock``."""

    def telemetry_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(TELEMETRY_INTENT, self._v_telemetry, self._f_telemetry, self._p_telemetry, self._x_telemetry, self._prepare_telemetry)]

    # ================================================================================================= the page's data
    def telemetry_overview(self) -> dict[str, Any]:
        """The recorded telemetry source of each configured model server, read fresh from controller.json (admin-only: this is part of the admin overview).  Never raises."""
        from . import model_change as mc
        try:
            settings = self._certificate_settings()
            if settings is None:
                return {"sources": {}, "readable": False}
            _raw, body, _status = mc.read_config(mc.controller_config_path(settings))
            pool = body.get("inference_endpoints")
            rows = [item for item in pool.get("endpoints", []) if isinstance(item, dict) and item.get("retired") is not True] if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list) else []
            units = body.get("qualification_service_units")
            units = units if isinstance(units, dict) else {}
            return {"sources": {str(row.get("endpoint_id")): source_view(units.get(row.get("endpoint_id"))) for row in rows if isinstance(row.get("endpoint_id"), str)}, "readable": True}
        except Exception:  # noqa: BLE001 - the overview never fails for this: "not read" is shown as such, and the buttons are not offered
            return {"sources": {}, "readable": False}

    # ================================================================================================= the intent
    def _v_telemetry(self, target: str, params: dict[str, Any]) -> None:
        from .setup_endpoint import ENDPOINT_ID, MACHINE_ID, SERVICE_NAME
        if not ENDPOINT_ID.fullmatch(target):
            raise AdminInvalid("The target is a model server's id, as the first column of: forgecommand setup endpoint list")
        extra = sorted(set(params) - _PARAMS)
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Give form (local or machine), for the machine form the machine and the service, and an optional reason. A unit name is never typed here.")
        form = params.get("form")
        if form == "local":
            if "machine" in params or "service" in params:
                raise AdminInvalid("The local form finds the service on this machine itself, so give no machine or service with it.")
        elif form == "machine":
            machine, service = params.get("machine"), params.get("service")
            if not isinstance(machine, str) or not MACHINE_ID.fullmatch(machine):
                raise AdminInvalid("params.machine is the id the machine was enrolled with: lower-case letters, digits and dashes, starting with a letter.")
            if not isinstance(service, str) or not SERVICE_NAME.fullmatch(service):
                raise AdminInvalid("params.service is the name that machine lists for the model server: lower-case letters, digits and dashes, starting with a letter. It is not a unit file name.")
        else:
            raise AdminInvalid("params.form is 'local' (the model server runs on this machine; the service is found, not typed) or 'machine' (a service on an enrolled machine).")
        reason = params.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > _REASON_LIMIT or any(ord(char) < 32 for char in reason)):
            raise AdminInvalid(f"params.reason is one line of at most {_REASON_LIMIT} characters.")
        digest = params.get("plan_digest")
        if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise AdminInvalid("params.plan_digest is the plan's digest from the preview: 64 lowercase hex characters.")

    def _f_telemetry(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Local reads only (never the network or the service lookup, never raises): the file's digest and the entry recorded now, so a change in either makes the preview's digest stale."""
        facts: dict[str, Any] = {"id": target, "form": params.get("form"), "machine": params.get("machine"), "service": params.get("service"), "before_sha256": None, "entry": None}
        try:
            from . import model_change as mc
            settings = self._certificate_settings()
            if settings is None:
                facts["problem"] = LOOKUP_PROBLEM
                return facts
            raw, body, _status = mc.read_config(mc.controller_config_path(settings))
            facts["before_sha256"] = hashlib.sha256(raw).hexdigest()
            units = body.get("qualification_service_units")
            facts["entry"] = units.get(target) if isinstance(units, dict) else None
        except Exception as exc:        # noqa: BLE001 - facts never raise: whatever cannot be read is named, and the preview and confirm say why
            facts["problem"] = f"The configuration could not be read ({type(exc).__name__}: {str(exc)[:160]}). Nothing was changed."
        return facts

    def _telemetry_plan_for(self, target: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, Any, str | None]:
        """(plan, fresh settings, None) or (None, None, the sentence saying why there is no plan).  The local form looks the service up on this machine: never call it with the execution lock held."""
        from . import setup_endpoint
        from .config import Settings
        try:
            settings = self._certificate_settings()
            fresh = None if settings is None else Settings.from_root(Path(settings.root))
        except (ConductorError, OSError, ValueError):
            fresh = None
        if fresh is None:
            return None, None, LOOKUP_PROBLEM
        reason = params.get("reason") or None
        try:
            if params.get("form") == "local":
                plan = setup_endpoint.build_telemetry_local(fresh, endpoint_id=target, reason=reason)
            else:
                plan = setup_endpoint.build_telemetry(fresh, endpoint_id=target, machine=str(params.get("machine")), service=str(params.get("service")), reason=reason)
        except (ConductorError, ConfigurationError, OSError, ValueError) as exc:
            return None, None, str(exc)[:700]
        return plan, fresh, None

    def _prepare_telemetry(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        """The service lookup and the plan, made before the execution lock is taken; execute applies this plan, and ``apply`` checks the file again."""
        self._prepared.value = None
        plan, fresh, problem = self._telemetry_plan_for(target, params)
        self._prepared.value = {"kind": "telemetry", "target": target, "form": params.get("form"), "machine": params.get("machine"), "service": params.get("service"),
                                "plan": plan, "settings": fresh, "problem": problem}

    def _p_telemetry(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        from .admin_machines import _view
        plan, _fresh, problem = self._telemetry_plan_for(target, params)
        title = f"Change the telemetry source of {target}"
        if plan is None:
            return _view(title, [], blocked=problem, confirm="Record the telemetry source")
        after = plan["changed_keys"]["qualification_service_units"]["after"]
        before = plan["changed_keys"]["qualification_service_units"]["before"]
        if params.get("form") == "local":
            first = f"The model server {plan['sentence']}."
        else:
            first = f"The model server's restarts, memory kills and swap use are read from {source_words(after)}."
        changes = [first, f"Telemetry source: {source_words(before)} → {source_words(after)}",
                   "Qualification and requalification use it from their next run. Nothing is contacted and no access is granted by this."]
        view = _view(title, changes, confirm="Record the telemetry source")
        if plan["unchanged"]:
            view["changes"] = [first, "Already recorded; nothing to change."]
            view["blocked"] = "it is already recorded as shown, so there is nothing to change."
        view["plan_digest"] = plan["digest"]
        return view

    def _x_telemetry(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import setup_endpoint
        from .model_change import ModelChangeRefusal
        prepared = getattr(self._prepared, "value", None)
        self._prepared.value = None
        if not isinstance(prepared, dict) or prepared.get("kind") != "telemetry" or prepared.get("target") != target or any(prepared.get(key) != params.get(key) for key in ("form", "machine", "service")):
            raise AdminError("The telemetry source was not planned for this change. Nothing was changed. Make a new preview and confirm again.")
        plan = prepared["plan"]
        if plan is None:
            raise AdminError(str(prepared["problem"]))
        shown = params.get("plan_digest")
        if params.get("form") == "local" and shown is None:
            raise AdminError("params.plan_digest is required for the local form: it binds the confirm to the service the preview found. Make a preview and send its plan_digest back.")
        if shown is not None and shown != plan["digest"]:
            raise AdminError("What the controller finds now is not what the preview showed (the service or the recorded source differs). Nothing was changed. Make a new preview and read it again.")
        if plan["unchanged"]:
            raise AdminError("It is already recorded as shown, so there is nothing to change. Nothing was changed.")
        try:
            done = setup_endpoint.apply(prepared["settings"], plan, actor=principal.principal_id, action="setup endpoint telemetry")
        except ModelChangeRefusal as exc:
            raise AdminError(str(exc)) from None
        after = plan["changed_keys"]["qualification_service_units"]["after"]
        words = f"Recorded: the telemetry source of {target} is {source_words(after)}. Qualification and requalification use it from their next run. No access was granted and nothing was contacted."
        if params.get("form") == "machine":
            words += (f" The administrator still makes the grant: forgecommand machine telemetry-grant --machine-id {plan['machine']} --endpoint {target} (with an actor and a reason).")
        return {"endpoint_id": target, "source": source_view(after), "words": words, "backup": done["backup"], "record": done["record"], "plan_digest": plan["digest"]}
