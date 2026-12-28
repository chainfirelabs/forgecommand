"""FC-AGENT-CONFIG-UI (row 11r, FC-34.1, D-089): the Admin page's "Agent setup" card shows which agent configuration applies to what, and changes the choices the command line changes.

Three admin intents, administrator only, nothing new in authority and no migration:

* ``admin.agent_setup.select``: target = a repository id (``level`` ``project``) or a task type (``level`` ``task_type``); params ``config_id``, ``clear``, ``fallback`` (``on`` or ``off``, projects only),
  a bounded ``reason`` and the preview's ``plan_digest``.  Task-level and request-level choices stay at the command line.
* ``admin.agent_setup.rollback``: target = a configuration id; params ``to_version``, ``reason`` and ``plan_digest``.
* ``admin.agent_setup.register`` (POSTM2-P12-08b, ECO-D-073 CLI = app parity): target = a configuration id (a new id is version 1, an existing id gets its next version); params are the command line's guided flags
  (``adapter``, ``description``, ``instructions``, ``skills``, ``model``, ``runtime_limit``, ``turn_limit``, ``context_limit``, ``roles``, ``offline_required``, ``projects``, ``remove``), ``reason`` and ``plan_digest``.
  It builds the spec with ``agent_config_cli.spec_from_fields`` (the same rules as the flags) and plans with ``plan_register``; this module checks only types and shapes.  Registering applies nothing by itself.

Both plan with the command line's own services (``agent_config_cli.plan_select``, ``plan_rollback``, then ``SettingsStore.plan``), so every refusal is in the command line's words, and execute with
``SettingsStore.change`` (one new settings version, one audit row with who made it, ``may_remove_lock=False``).  The plan is made in ``prepare``, before the execution lock; execute refuses when the plan
no longer matches the digest the preview showed.  * ``admin.agent_setup.switch`` (POSTM2-P12-08c): target = ``agents.configurations_enabled`` exactly; params ``state`` (``on`` or ``off``), ``reason`` and ``plan_digest``; the plan is ``SettingsStore.plan`` of that one setting, so the
  command line's rules and notes apply in the same words.  The same state again is blocked.  Task-level and request-level choices stay at the command line.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from . import agent_configurations as agents
from .admin_errors import AdminError, AdminInvalid
from .errors import ConductorError
from .settings_store import SettingsError, SettingsStore

SELECT_INTENT = "admin.agent_setup.select"
ROLLBACK_INTENT = "admin.agent_setup.rollback"
REGISTER_INTENT = "admin.agent_setup.register"
SWITCH_INTENT = "admin.agent_setup.switch"
_SELECT_PARAMS = {"actor", "level", "config_id", "clear", "fallback", "reason", "plan_digest"}
_ROLLBACK_PARAMS = {"actor", "to_version", "reason", "plan_digest"}
_REGISTER_PARAMS = {"actor", "adapter", "description", "instructions", "skills", "model", "runtime_limit", "turn_limit", "context_limit", "roles", "offline_required", "projects", "remove", "reason", "plan_digest"}
_SWITCH_PARAMS = {"actor", "state", "reason", "plan_digest"}
_LIMIT_PARAMS = {"runtime_limit": "runtime_limit_seconds", "turn_limit": "turn_limit", "context_limit": "context_limit"}
_LEVELS = ("project", "task_type")
_REASON_LIMIT = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_PROJECTS = 50            # the "what applies" table covers this many registered projects
MAX_ROWS = 200
MAX_VERSIONS = 20            # stored versions offered per configuration for a rollback
NOT_RUNNING = "The controller's settings are not available here, so agent setup cannot be shown or changed. Nothing was changed."
UNREADABLE = "The stored settings cannot be read safely, so nothing is applied and no agent setup can be changed from here. Check the controller with: forgecommand doctor."
CLI_ONLY = ("Choices for one task or one request are made at the controller's command line: forgecommand agent-config select ... --task TASK or --request REQUEST.")


_FOR_WORDS = {adapter_id: words for words, adapter_id in ((words, agents.ADAPTER_ALIASES[alias]) for alias, words in (("planner-reviewer", "the planner and the reviewer"), ("worker", "workers")))}


_KIND_OF = {adapter_id: alias for alias, adapter_id in agents.ADAPTER_ALIASES.items()}     # the adapter id back to the name the form sends (planner-reviewer, worker)


class _Snapshot:
    """One read of the settings, handed to ``agent_config_cli.explain`` so a whole table is explained from the same version."""

    def __init__(self, record: Any) -> None:
        self._record = record

    def current(self) -> Any:
        return self._record


def _setup_words(line: str) -> str:
    """A line of the command line's plan or refusal in this page's name for it ("agent setup").  A bare "a configuration" or "the configuration" in a refusal is renamed too; the field name `configuration` is not."""
    for old, new in (("agent configurations", "agent setups"), ("Agent configurations", "Agent setups"), ("agent configuration", "agent setup"), ("Agent configuration", "Agent setup")):
        line = line.replace(old, new)
    line = re.sub(r"\b([Aa]) configuration\b", lambda found: ("An" if found.group(1) == "A" else "an") + " agent setup", line)
    return re.sub(r"\b([Tt]he|[Tt]his|[Tt]hat|[Ee]ach|[Aa]ny|[Oo]ne|[Ww]hich|registered|stored|existing) configurations?\b", lambda found: found.group(0).replace("configuration", "agent setup"), line)


def _one_line(value: Any, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit and not any(ord(char) < 32 for char in value)


def _digest_of(parts: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()


class AdminAgentSetupSections:
    """Mixed into ``AdminService``; expects ``self.settings`` (the ``SettingsStore``), ``self._projects`` and ``self._prepared``."""

    def agent_setup_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(SELECT_INTENT, self._v_agent_select, self._f_agent_setup, self._p_agent_select, self._x_agent_select, self._prepare_agent_select),
                intent_class(ROLLBACK_INTENT, self._v_agent_rollback, self._f_agent_setup, self._p_agent_rollback, self._x_agent_rollback, self._prepare_agent_rollback),
                intent_class(REGISTER_INTENT, self._v_agent_register, self._f_agent_setup, self._p_agent_register, self._x_agent_register, self._prepare_agent_register),
                intent_class(SWITCH_INTENT, self._v_agent_switch, self._f_agent_setup, self._p_agent_switch, self._x_agent_switch, self._prepare_agent_switch)]

    # ================================================================================================= the page's data
    def agent_setup_overview(self) -> dict[str, Any]:
        """The Agent setup card's data, read fresh (admin-only).  Never raises; settings that cannot be read give one plain line and nothing else (fail closed)."""
        from . import agent_config_cli as cli_module
        try:
            store: SettingsStore = self.settings
            record = store.current()
            if not record.readable:
                return {"readable": False, "enabled": False, "problem": UNREADABLE}
            enabled = record.agent_configurations_enabled
            stored = cli_module.all_stored_versions(store)
            configurations = []
            for item in record.agent_configurations:
                view = cli_module.configuration_view(item)
                versions = sorted(stored.get(str(item["id"]), {}), reverse=True)[:MAX_VERSIONS]
                configurations.append({"id": view["id"], "version": view["version"], "adapter": view["adapter"], "for": _FOR_WORDS.get(str(view["adapter"]), "work"), "adapter_kind": _KIND_OF.get(str(view["adapter"]), ""), "description": view["description"], "roles": view["roles"],
                                       "fields": view["fields"], "versions": versions})
            selection = record.agent_selection
            choices = {"bindings": [item for item in selection["bindings"] if item["level"] in _LEVELS], "other_levels": sum(1 for item in selection["bindings"] if item["level"] not in _LEVELS),
                       "fallback_to_baseline": list(selection["fallback_to_baseline"])}
            projects = [str(item) for item in self._projects()][:MAX_PROJECTS]
            return {"readable": True, "enabled": enabled, "settings_version": record.version, "configurations": configurations,
                    "choices": choices, "projects": projects, "task_types": sorted({item["target"] for item in choices["bindings"] if item["level"] == "task_type"}),
                    "in_effect": self._agent_in_effect(store, record, projects, choices), "command_only": CLI_ONLY}
        except Exception as exc:  # noqa: BLE001 - the overview never fails for this: "not read" is shown as such, and no form is offered
            return {"readable": False, "enabled": False, "problem": f"Agent setup could not be read ({type(exc).__name__}: {str(exc)[:160]}). Nothing was changed."}

    @staticmethod
    def _agent_in_effect(store: SettingsStore, record: Any, projects: list[str], choices: dict[str, Any]) -> list[dict[str, Any]]:
        """For each project: who plans and reviews, who works, and the worker for each task type that has a choice; each from ``agent_config_cli.explain`` (reading only)."""
        from . import agent_config_cli as cli_module
        snapshot = _Snapshot(record)

        def trimmed(project: str, who: str, task_type: str | None, adapter: str, role: str) -> dict[str, Any]:
            found = cli_module.explain(snapshot, adapter=adapter, role=role, repository=project, task=None, request=None, task_type=task_type)    # type: ignore[arg-type]
            config = found.get("configuration")
            skipped = [line for line in found.get("trace") or [] if "skipped" in line][:2]
            if config:
                why = f"chosen at the {str(found.get('level')).replace('_', ' ')} level for {found.get('target')}"
            else:
                why = "no agent setup is chosen for this work, so it runs as it does without one" if found.get("trace") else str(found.get("reason") or "")
            if skipped:
                why += " (" + "; ".join(skipped) + ")"
            return {"project": project, "who": who, "task_type": task_type, "applies": bool(found.get("applies")), "would_apply": bool(found.get("would_apply", found.get("applies"))),
                    "configuration": None if not config else {"id": config["id"], "version": config["version"]}, "level": found.get("level"), "target": found.get("target"),
                    "reason": why[:300]}
        rows: list[dict[str, Any]] = []
        task_types = sorted({item["target"] for item in choices["bindings"] if item["level"] == "task_type"})
        for project in projects:
            planner = trimmed(project, "planner", None, "planner-reviewer", "planner")
            reviewer = trimmed(project, "reviewer", None, "planner-reviewer", "reviewer")
            same = all(planner[key] == reviewer[key] for key in ("applies", "would_apply", "configuration", "level", "target"))
            rows.extend([{**planner, "who": "planner and reviewer"}] if same else [planner, reviewer])
            rows.append(trimmed(project, "worker", None, "worker", "implementation"))
            rows.extend(trimmed(project, "worker", task_type, "worker", "implementation") for task_type in task_types)
            if len(rows) >= MAX_ROWS:
                break
        return rows[:MAX_ROWS]

    # ================================================================================================= validation
    @staticmethod
    def _agent_common(params: dict[str, Any], allowed: set[str]) -> None:
        extra = sorted(set(params) - allowed)
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(allowed - {'actor'}))}.")
        reason = params.get("reason")
        if reason is not None and (not _one_line(reason, _REASON_LIMIT)):
            raise AdminInvalid(f"params.reason is one line of at most {_REASON_LIMIT} characters.")
        digest = params.get("plan_digest")
        if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise AdminInvalid("params.plan_digest is the plan's digest from the preview: 64 lowercase hex characters.")

    def _v_agent_select(self, target: str, params: dict[str, Any]) -> None:
        self._agent_common(params, _SELECT_PARAMS)
        level = params.get("level")
        if level not in _LEVELS:
            raise AdminInvalid("params.level is project (the target is a repository id) or task_type (the target is a task type). Choices for one task or one request are made at the command line: forgecommand agent-config select.")
        if not _one_line(target, 128) or not target or not (agents.REPOSITORY if level == "project" else agents.TASK_TYPE).fullmatch(target):
            raise AdminInvalid("The target is a repository id for a project, or a task type such as implementation (lower-case letters, digits, hyphens and underscores).")
        config_id = params.get("config_id")
        if config_id is not None and (not isinstance(config_id, str) or not agents.ENTRY_ID.fullmatch(config_id)):
            raise AdminInvalid("params.config_id is the id of a registered agent setup.")
        if "clear" in params and not isinstance(params["clear"], bool):
            raise AdminInvalid("params.clear is true or false.")
        if params.get("fallback") not in (None, "on", "off"):
            raise AdminInvalid("params.fallback is on or off.")

    def _v_agent_rollback(self, target: str, params: dict[str, Any]) -> None:
        self._agent_common(params, _ROLLBACK_PARAMS)
        if not isinstance(target, str) or not agents.ENTRY_ID.fullmatch(target):
            raise AdminInvalid("The target is the id of a registered agent setup.")
        version = params.get("to_version")
        if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= agents.MAX_VERSION:
            raise AdminInvalid("params.to_version is a whole number of one or more: a stored version of the agent setup.")

    def _v_agent_register(self, target: str, params: dict[str, Any]) -> None:
        """Types and shapes only: every content rule (limits, lengths, counts, names) stays in ``plan_register`` so the command line and the page refuse in the same words."""
        self._agent_common(params, _REGISTER_PARAMS)
        if not isinstance(target, str) or not agents.ENTRY_ID.fullmatch(target):
            raise AdminInvalid("The target is the id of the agent setup to register: a new id, or a registered one to register its next version.")
        for field in ("adapter", "description", "model"):
            if params.get(field) is not None and (not isinstance(params[field], str) or len(params[field]) > 1_000):
                raise AdminInvalid(f"params.{field} is text.")
        if params.get("instructions") is not None and not isinstance(params["instructions"], str):
            raise AdminInvalid("params.instructions is text.")
        for field in ("skills", "roles", "projects", "remove"):
            value = params.get(field)
            if value is not None and (not isinstance(value, list) or len(value) > 64 or not all(isinstance(item, str) and len(item) <= 200 for item in value)):
                raise AdminInvalid(f"params.{field} is a list of names.")
        for field in _LIMIT_PARAMS:
            value = params.get(field)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
                raise AdminInvalid(f"params.{field} is a whole number.")
        if params.get("offline_required") not in (None, True):
            raise AdminInvalid("params.offline_required is true (it is left out to keep the stored value).")

    def _v_agent_switch(self, target: str, params: dict[str, Any]) -> None:
        self._agent_common(params, _SWITCH_PARAMS)
        if target != agents.ENABLED:
            raise AdminInvalid(f"The target is the setting {agents.ENABLED}: it is the only setting this switch changes.")
        if params.get("state") not in ("on", "off"):
            raise AdminInvalid("params.state is on or off.")

    def _f_agent_setup(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Local reads only (never raises): the settings version, so a change made meanwhile makes the preview stale."""
        facts: dict[str, Any] = {"target": target, "settings_version": None}
        try:
            facts["settings_version"] = self.settings.current().version
        except Exception as exc:  # noqa: BLE001 - facts never raise; the preview and confirm say why
            facts["problem"] = f"The settings could not be read ({type(exc).__name__}). Nothing was changed."
        return facts

    # ================================================================================================= planning
    def _agent_plan(self, kind: str, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """``{"plan": SettingsPlan | None, "planned": the command line's plan, "problem": words | None, "digest": str | None, "record": ...}``.  Never raises."""
        from . import agent_config_cli as cli_module
        store: SettingsStore = self.settings
        out: dict[str, Any] = {"kind": kind, "plan": None, "planned": None, "problem": None, "digest": None, "record": None}
        try:
            if not store.current().readable:
                out["problem"] = UNREADABLE
                return out
            if kind == "register":
                limits = {name: params[field] for field, name in _LIMIT_PARAMS.items() if params.get(field) is not None}
                spec = cli_module.spec_from_fields(store, config_id=target, adapter=params.get("adapter"), description=params.get("description"), instructions=params.get("instructions"), skills=params.get("skills"),
                                                   model=params.get("model"), limits=limits, roles=params.get("roles"), offline_required=params.get("offline_required") is True, projects=params.get("projects"),
                                                   remove=params.get("remove"))
                planned = cli_module.plan_register(store, spec)
                action, record = "register", planned["record"]
            elif kind == "select":
                level = params["level"]
                planned = cli_module.plan_select(store, config_id=params.get("config_id"), level=level, target=target, clear=params.get("clear") is True, fallback=params.get("fallback"))
                action, record = "select", None
            elif kind == "switch":
                planned = {"updates": {} if (store.current().agent_configurations_enabled and "on" or "off") == params["state"] else {agents.ENABLED: params["state"]}, "record": None}
                action, record = "switch", None
            else:
                planned = cli_module.plan_rollback(store, target, params["to_version"])
                action, record = "rollback", planned["record"]
            out["planned"], out["record"] = planned, record
            if not planned["updates"]:
                return out
            plan = store.plan(planned["updates"])
            if plan.blocked is not None:
                out["problem"] = _setup_words(plan.blocked)
                return out
            out["plan"] = plan
            out["action"] = action
            out["digest"] = _digest_of({"kind": kind, "target": target, "level": params.get("level"), "updates": planned["updates"], "based_on": plan.based_on, **({"record": planned["record"]["digest"]} if kind == "register" else {})})
        except (SettingsError, agents.AgentConfigurationInvalid, ConductorError, OSError, ValueError) as exc:
            out["problem"] = _setup_words(str(exc))[:900]
        return out

    def _agent_view(self, title: str, kind: str, target: str, params: dict[str, Any], confirm: str, made: dict[str, Any] | None = None) -> dict[str, Any]:
        from .admin_machines import _view
        from . import agent_config_cli as cli_module
        made = made if made is not None else self._agent_plan(kind, target, params)
        if made["problem"] is not None:
            return _view(title, [], blocked=made["problem"], confirm=confirm)
        if made["plan"] is None:
            view = _view(title, ["Nothing would change: these are already the current values."], blocked="these are already the current values, so there is nothing to change.", confirm=confirm)
            return view
        plan = made["plan"]
        lead = [_setup_words(line).replace("Configuration ", "Agent setup ", 1) for line in cli_module.preview_lines(made["planned"])] if kind == "register" else []
        view = _view(title, [*lead, *(_setup_words(line) for line in (*plan.lines, *plan.notes)), *(self._switch_lines(params["state"]) if kind == "switch" else [])], confirm=confirm)
        view["plan_digest"] = made["digest"]
        return view

    def _switch_lines(self, state: str) -> list[str]:
        """What the switch means for the registered projects, from the same reading the overview's "What applies now" table uses."""
        if state == "off":
            return ["No agent setup is applied any more: planning, review and work run as they do without one. Registered setups and choices are kept."]
        try:
            overview = self.agent_setup_overview()
            chosen = sorted({f"{row['configuration']['id']} (version {row['configuration']['version']}) for {row['who']} in {row['project']}" for row in overview.get("in_effect") or [] if row.get("configuration")})
        except Exception:  # noqa: BLE001 - the words are advice; the switch itself is judged by the plan
            chosen = []
        if not chosen:
            return ["No agent setup is chosen for any project yet, so work runs as it does now until one is chosen."]
        shown = "; ".join(chosen[:6]) + (f"; and {len(chosen) - 6} more" if len(chosen) > 6 else "")
        return [f"From the next dispatch these chosen agent setups are applied: {shown}."]

    def _p_agent_switch(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        return self._agent_view(f"Switch agent setup {params.get('state')}", "switch", target, params, f"Switch agent setup {params.get('state')}")

    def _prepare_agent_switch(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        self._prepared.value = {"kind": "agent_switch", "target": target, "params": _bound(params), "made": self._agent_plan("switch", target, params)}

    def _x_agent_switch(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._agent_execute("agent_switch", principal, target, params)

    def _p_agent_select(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        what = "project " + target if params.get("level") == "project" else "task type " + target
        title = f"Clear agent setup for the {what}" if params.get("clear") is True else f"Change agent setup for the {what}"
        return self._agent_view(title, "select", target, params, "Change agent setup")

    def _p_agent_rollback(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        return self._agent_view(f"Write version {params.get('to_version')} of the agent setup {target} again", "rollback", target, params, "Roll back")

    def _p_agent_register(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        made = self._agent_plan("register", target, params)
        record = made["record"]
        title = f"Register version {record['version']} of the agent setup {target}" if record is not None and record["version"] > 1 else f"Register the agent setup {target}"
        if made["planned"] is not None and made["planned"].get("unchanged"):
            title = f"Register the agent setup {target}"
        return self._agent_view(title, "register", target, params, "Register", made=made)

    def _prepare_agent_select(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        self._prepared.value = {"kind": "agent_select", "target": target, "params": _bound(params), "made": self._agent_plan("select", target, params)}

    def _prepare_agent_rollback(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        self._prepared.value = {"kind": "agent_rollback", "target": target, "params": _bound(params), "made": self._agent_plan("rollback", target, params)}

    # ================================================================================================= execute
    def _prepare_agent_register(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        self._prepared.value = {"kind": "agent_register", "target": target, "params": _bound(params), "made": self._agent_plan("register", target, params)}

    def _x_agent_select(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._agent_execute("agent_select", principal, target, params)

    def _x_agent_rollback(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._agent_execute("agent_rollback", principal, target, params)

    def _x_agent_register(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._agent_execute("agent_register", principal, target, params)

    def _agent_execute(self, kind: str, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        prepared = getattr(self._prepared, "value", None)
        self._prepared.value = None
        if not isinstance(prepared, dict) or prepared.get("kind") != kind or prepared.get("target") != target or prepared.get("params") != _bound(params):
            raise AdminError("The agent setup change was not planned for this request. Nothing was changed. Make a new preview and confirm again.")
        made = prepared["made"]
        if made["problem"] is not None:
            raise AdminError(str(made["problem"]))
        shown = params.get("plan_digest")
        if shown is None:
            raise AdminError("params.plan_digest is required: it binds the confirm to the change the preview showed. Make a preview and send its plan_digest back.")
        plan = made["plan"]
        if plan is None:
            raise AdminError("Nothing would change: these are already the current values. Nothing was changed.")
        if shown != made["digest"]:
            raise AdminError("What the controller finds now is not what the preview showed (the agent setup or the settings changed meanwhile). Nothing was changed. Make a new preview and read it again.")
        record = made["record"]
        extra = {"agent_configuration": {"action": made["action"], **({"id": record["id"], "version": record["version"], "digest": record["digest"][:16]} if record else {}), **({"state": params["state"]} if kind == "agent_switch" else {})}}
        try:
            done = self.settings.change(made["planned"]["updates"], based_on=plan.based_on, actor=principal.principal_id, reason=str(params.get("reason") or _default_reason(kind))[:300],
                                        may_remove_lock=False, audit_extra=extra)
        except (SettingsError, agents.AgentConfigurationInvalid, ConductorError, OSError, ValueError) as exc:
            raise AdminError(_setup_words(str(exc))[:600]) from None
        if kind == "agent_register":
            words = f"Registered {target} version {record['version']}. It is not used until it is chosen for a project or task type and agent setup is on."
        elif kind == "agent_switch":
            words = f"Agent setup is now {params['state']}." + (" Chosen agent setups apply from the next dispatch." if params["state"] == "on" else " No agent setup is applied any more.")
        else:
            words = "Agent setup changed." if kind == "agent_select" else f"Rolled back: {target} is now version {record['version']}, with the content of version {params['to_version']}."
        return {"words": words, "settings_version": done["version"], "lines": [_setup_words(line) for line in plan.lines], "plan_digest": made["digest"]}


def _bound(params: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in params.items() if key not in ("actor", "plan_digest")}


def _default_reason(kind: str) -> str:
    return {"agent_select": "agent setup changed from the Admin page", "agent_register": "agent setup registered from the Admin page", "agent_switch": "agent setup switched from the Admin page"}.get(kind, "agent setup rolled back from the Admin page")
