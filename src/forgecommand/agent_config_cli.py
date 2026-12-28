"""``forgecommand agent-config ...`` (FC-34.1, D-089): register, list, show, explain, select and roll back agent configurations, at the controller's own command line.

* ``register --id ID --adapter ... [--instructions-file FILE ...]`` (guided flags) or ``register --file FILE`` (a JSON file, for scripts): stores a configuration (a new id, or the next version of an existing one) in the versioned settings document.  The file is checked strictly: an unknown or unsupported field is
  refused for that adapter, never ignored.  Registering applies nothing: nothing happens until the feature is switched on (``forgecommand settings set agents.configurations_enabled on``) and the
  configuration is chosen.
* ``list`` and ``show ID [--version N]``: what is registered, and one configuration with its instructions.  Reading changes nothing.
* ``explain --adapter ADAPTER ...``: which configuration would apply to a piece of work, why, and what was looked at (explicit choice, then project, then task type).  Reading only.
* ``select``: choose a configuration for a project, a task type, one task or one request; ``--clear`` removes a choice; ``--fallback-to-baseline on|off`` says whether a project runs the baseline
  instead of stopping when a configuration cannot be honoured.
* ``rollback ID --to-version N``: writes the content of stored version N as a NEW version (the history is never rewritten).

Every change is shown and asked y/N (``--yes`` in a script), is one new version of the settings document, and is audited with who made it.  The commands open the database as the controller's own
local user, never through the network, and never upgrade it.  No command calls a model.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable

from . import adapter_builtins as adapters
from . import agent_configurations as agents
from .errors import ConductorError
from .settings_store import AGENTS_CONFIGURATIONS, AGENTS_ENABLED, AGENTS_SELECTION, SettingsError, SettingsStore

CODE = "AGENT_CONFIG"
MAX_FILE_BYTES = 64 * 1024
REMOVABLE = ("instructions", "skills", "model", "limits", "roles", "projects")
GUIDED_FLAGS = ("id", "adapter", "description", "instructions_file", "skill", "model", "runtime_limit", "turn_limit", "context_limit", "role", "offline_required", "project", "remove")
SEARCH_LIMIT = 1_000      # the newest settings versions searched for an older version of a configuration


def add_parser(sub: Any) -> None:
    root = sub.add_parser("agent-config", help="agent setups: a versioned, narrowing-only way to give the planner, the reviewer or a worker extra instructions or one model; for a worker also fewer skills or a lower runtime limit "
                                              "(register, list, show, explain, select, rollback); off until `forgecommand settings set agents.configurations_enabled on`")
    verbs = root.add_subparsers(dest="agent_config_command", required=True)
    register = verbs.add_parser("register", help="register an agent setup from guided flags (--id, --adapter, ...) or from a JSON file (--file, for scripts); a new id, or the next version of an existing one; it applies nothing by itself")
    register.add_argument("--file", default=None, help="a JSON file with the keys id, adapter, \"configuration\" and optionally description, compatibility and scope (for scripts; not with the guided flags)")
    register.add_argument("--id", default=None, help="the setup id (a new one, or an existing one to register its next version)")
    register.add_argument("--adapter", default=None, help="planner-reviewer or worker (needed for a new id)")
    register.add_argument("--description", default=None, help="a short description")
    register.add_argument("--instructions-file", default=None, metavar="FILE", help="a UTF-8 text file holding the instructions (at most 64 KiB read; 4,000 characters stored)")
    register.add_argument("--skill", action="append", default=None, metavar="NAME", help="a skill the setup allows (worker only; repeat for more)")
    register.add_argument("--model", default=None, metavar="NAME", help="the one model connection or endpoint to use (model_ref)")
    register.add_argument("--runtime-limit", type=int, default=None, metavar="SECONDS", help="lower the runtime limit (worker only)")
    register.add_argument("--turn-limit", type=int, default=None, metavar="N", help=f"lower the turn limit (worker only; recorded, but {agents.LIMIT_NOT_READ})")
    register.add_argument("--context-limit", type=int, default=None, metavar="N", help=f"lower the context limit (worker only; recorded, but {agents.LIMIT_NOT_READ})")
    register.add_argument("--role", action="append", default=None, metavar="ROLE", help="a role the setup serves (repeat for more)")
    register.add_argument("--offline-required", action="store_true", help="the setup may be used only where there is no network")
    register.add_argument("--project", action="append", default=None, metavar="REPOSITORY", help="limit the setup to this repository (repeat for more)")
    register.add_argument("--remove", action="append", default=None, choices=sorted(REMOVABLE), metavar="FIELD", help=f"with an existing id: drop a field ({', '.join(sorted(REMOVABLE))}); projects goes back to every repository, roles to the adapter's default")
    register.add_argument("--reason", default="agent configuration registered", help="why (kept in the audit trail)")
    register.add_argument("--yes", action="store_true", help="do not ask (for scripts)")
    verbs.add_parser("list", help="list the registered agent setups, the choices and whether the feature is on")
    show = verbs.add_parser("show", help="show one agent setup with its instructions")
    show.add_argument("config_id", metavar="id", help="the id of the agent setup to show (see `forgecommand agent-config list`)")
    show.add_argument("--version", type=int, default=None, help="an earlier stored version instead of the current one")
    explain = verbs.add_parser("explain", help="say which agent setup would apply to a piece of work, why, and what was looked at")
    explain.add_argument("--adapter", required=True, help="planner-reviewer (the planner and the reviewer), worker (a worker that runs a task), or an adapter id")
    explain.add_argument("--role", default=None, help="planner, reviewer or a model role such as implementation (default: the adapter's first role)")
    explain.add_argument("--repository", default=None, help="the repository id (forgecommand repo list)")
    explain.add_argument("--task", default=None, help="a task id")
    explain.add_argument("--request", default=None, help="a request id")
    explain.add_argument("--task-type", default=None, help="the task type of the plan step, for example implementation")
    select = verbs.add_parser("select", help="choose an agent setup for a project, a task type, one task or one request; clear a choice; or set a project's baseline fallback")
    select.add_argument("config_id", nargs="?", metavar="id", help="the setup to choose (not needed with --clear or when only --fallback-to-baseline is given)")
    where = select.add_mutually_exclusive_group(required=True)
    where.add_argument("--project", metavar="REPOSITORY", help="the repository id")
    where.add_argument("--task-type", metavar="TYPE", dest="for_task_type", help="a task type, for example implementation")
    where.add_argument("--task", metavar="TASK", help="one task (an explicit choice, which beats a project and a task type)")
    where.add_argument("--request", metavar="REQUEST", dest="for_request", help="one request (an explicit choice, used for planning)")
    select.add_argument("--clear", action="store_true", help="remove the choice (of the named setup, or every choice for that target)")
    select.add_argument("--fallback-to-baseline", choices=["on", "off"], default=None, help="with --project: run the baseline instead of stopping when a setup cannot be honored (default off)")
    select.add_argument("--reason", default="agent configuration choice changed")
    select.add_argument("--yes", action="store_true", help="do not ask (for scripts)")
    rollback = verbs.add_parser("rollback", help="write the content of a stored earlier version as a new version")
    rollback.add_argument("config_id", metavar="id", help="the id of the agent setup to roll back (see `forgecommand agent-config list`)")
    rollback.add_argument("--to-version", type=int, required=True, help="the stored version whose content is written again")
    rollback.add_argument("--reason", default="agent configuration rolled back")
    rollback.add_argument("--yes", action="store_true", help="do not ask (for scripts)")


def run(args: argparse.Namespace) -> int:
    from . import cli
    try:
        return _run(args, cli)
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (SettingsError, agents.AgentConfigurationInvalid) as exc:
        return cli._refuse(f"{CODE}_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


# ====================================================================================================== the services (also used by the tests)
def read_spec(path: str) -> Any:
    file = Path(path)
    try:
        data = file.read_bytes() if file.stat().st_size <= MAX_FILE_BYTES else None
    except OSError as exc:
        raise agents.AgentConfigurationInvalid(f"The file {path[:100]!r} could not be read ({type(exc).__name__}). Check the path and register again. Nothing was changed.") from None
    if data is None:
        raise agents.AgentConfigurationInvalid(f"The file {path[:100]!r} is larger than {MAX_FILE_BYTES // 1024} KiB, more than a configuration needs. Shorten it. Nothing was changed.")
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise agents.AgentConfigurationInvalid(f"The file {path[:100]!r} is not valid JSON. Fix it and register again. Nothing was changed.") from None


def read_instructions(path: str) -> str:
    file = Path(path)
    try:
        data = file.read_bytes() if file.stat().st_size <= MAX_FILE_BYTES else None
    except OSError as exc:
        raise agents.AgentConfigurationInvalid(f"The file {path[:100]!r} could not be read ({type(exc).__name__}). Check the path and register again. Nothing was changed.") from None
    if data is None:
        raise agents.AgentConfigurationInvalid(f"The file {path[:100]!r} is larger than {MAX_FILE_BYTES // 1024} KiB, more than instructions need. Shorten it. Nothing was changed.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise agents.AgentConfigurationInvalid(f"The file {path[:100]!r} is not UTF-8 text. Save the instructions as plain UTF-8 text and register again. Nothing was changed.") from None


def spec_from_flags(store: SettingsStore, args: argparse.Namespace) -> dict[str, Any]:
    """The raw spec the guided flags describe (a new id), or the stored content of an existing id with each given flag replacing its field.  It is validated by ``plan_register`` like a file."""
    if not args.id:
        raise agents.AgentConfigurationInvalid("Say which configuration to register: --id your-configuration --adapter worker (guided), or --file your-configuration.json (a JSON file, for scripts). Nothing was changed.")
    limits = {name: value for name, value in (("runtime_limit_seconds", args.runtime_limit), ("turn_limit", args.turn_limit), ("context_limit", args.context_limit)) if value is not None}
    return spec_from_fields(store, config_id=args.id, adapter=args.adapter, description=args.description, instructions=(lambda: read_instructions(args.instructions_file)) if args.instructions_file is not None else None,
                            skills=args.skill, model=args.model, limits=limits, roles=args.role, offline_required=bool(args.offline_required), projects=args.project, remove=args.remove)


def spec_from_fields(store: SettingsStore, *, config_id: str, adapter: str | None, description: str | None, instructions: str | Callable[[], str] | None, skills: list[str] | None, model: str | None,
                     limits: dict[str, int] | None, roles: list[str] | None, offline_required: bool, projects: list[str] | None, remove: Any) -> dict[str, Any]:
    """The one rule set for guided registering, shared by the command line's flags and the Admin page's form: a new id (``adapter`` required), or the stored content of an existing id with each given field replacing its own.

    ``instructions`` is the text, or a function that reads it (called only once everything else is accepted).  ``limits`` is keyed ``runtime_limit_seconds``/``turn_limit``/``context_limit``; a field given as ``None`` (or an empty list) is left as stored.  Validated afterwards by ``plan_register`` like a file."""
    removed = set(remove or ())
    limits = dict(limits or {})
    existing = agents.by_id(store.current().values[AGENTS_CONFIGURATIONS]).get(config_id)
    wanted = agents.support_for(adapter).adapter_id if adapter else None
    if existing is None:
        if adapter is None:
            raise agents.AgentConfigurationInvalid(f"{config_id!r} is not registered yet, so say what it is for: --adapter planner-reviewer or --adapter worker. Nothing was changed.")
        if removed:
            raise agents.AgentConfigurationInvalid(f"--remove drops a field from a registered configuration, and {config_id!r} is not registered yet. Leave out the flag for the field. Nothing was changed.")
        spec: dict[str, Any] = {"id": config_id, "adapter": adapter, "configuration": {}}
    else:
        if wanted is not None and wanted != existing["adapter"]:
            raise agents.AgentConfigurationInvalid(f"{config_id!r} is registered for {existing['adapter']}, and a configuration cannot change its adapter. Register the new one under a new id. Nothing was changed.")
        spec = json.loads(json.dumps({key: existing[key] for key in agents.TOP_KEYS}))
    body: dict[str, Any] = spec["configuration"]
    for flag, field, given in (("--instructions-file", "instructions", instructions is not None), ("--skill", "skills", bool(skills)), ("--model", "model", model is not None),
                               ("--runtime-limit/--turn-limit/--context-limit", "limits", bool(limits)), ("--role", "roles", bool(roles)), ("--project", "projects", bool(projects))):
        if given and field in removed:
            raise agents.AgentConfigurationInvalid(f"{flag} and --remove {field} contradict each other. Use one. Nothing was changed.")
    if description is not None:
        spec["description"] = description
    if instructions is not None:
        body["instructions"] = instructions() if callable(instructions) else instructions     # (the command line reads its file only after every other refusal, as it always did)
    if skills:
        body["skills"] = list(skills)
    if model is not None:
        body["model_ref"] = model
    if limits:
        body["limits"] = {**body.get("limits", {}), **limits}
    if roles:
        spec["compatibility"] = {**spec.get("compatibility", {}), "roles": list(roles)}
    if offline_required:
        spec["compatibility"] = {**spec.get("compatibility", {}), "offline_required": True}
    if projects:
        spec["scope"] = {"kind": "projects", "projects": list(projects)}
    for field in removed:
        if field == "roles":
            spec.get("compatibility", {}).pop("roles", None)
        elif field == "projects":
            spec["scope"] = {"kind": "deployment"}
        else:
            body.pop({"model": "model_ref"}.get(field, field), None)
    return spec


def preview_lines(planned: dict[str, Any]) -> list[str]:
    """What would be stored, shown before the question (never the instructions' text)."""
    record = planned["record"]
    config = record["configuration"]
    scope = record["scope"]
    return [f"Configuration {record['id']}, version {record['version']}, adapter {record['adapter']}",
            f"  roles: {', '.join(record['compatibility']['roles'])}" + (" (offline required)" if record["compatibility"]["offline_required"] else ""),
            f"  scope: {scope['kind']}" + (f" ({', '.join(scope['projects'])})" if scope["kind"] == "projects" else ""),
            f"  fields: {', '.join(sorted(config))}" + (f"; instructions: {len(config['instructions']):,} characters" if "instructions" in config else ""),
            f"  digest: {record['digest'][:16]}"]


def plan_register(store: SettingsStore, spec: Any) -> dict[str, Any]:
    """What registering ``spec`` would store: ``{updates, record, previous, unchanged}``.  Raises ``AgentConfigurationInvalid`` in plain words."""
    content = agents.canonical_content(spec)
    current = store.current()
    existing = agents.by_id(current.values[AGENTS_CONFIGURATIONS]).get(content["id"])
    if existing is not None and existing["digest"] == agents.content_digest(content):
        return {"updates": {}, "record": dict(existing), "previous": existing, "unchanged": True}
    others = [item for item in current.values[AGENTS_CONFIGURATIONS] if item["id"] != content["id"]]
    if existing is None and len(others) >= agents.MAX_CONFIGURATIONS:
        raise agents.AgentConfigurationInvalid(f"There are already {agents.MAX_CONFIGURATIONS} agent configurations, the most that are kept. Register the new content under an existing id (it becomes the next version). Nothing was changed.")
    record = agents.make_record(content, (existing["version"] + 1) if existing is not None else 1)
    return {"updates": {AGENTS_CONFIGURATIONS: [*others, record]}, "record": record, "previous": existing, "unchanged": False}


def all_stored_versions(store: SettingsStore) -> dict[str, dict[int, dict[str, Any]]]:
    """Every stored version of every configuration found in the newest settings versions (one pass): ``{id: {version: record}}``."""
    found: dict[str, dict[int, dict[str, Any]]] = {}
    rows = store.db.query("SELECT * FROM controller_settings_versions ORDER BY version DESC LIMIT ?", (SEARCH_LIMIT,))
    for row in rows:
        record = store._record(row)
        if not record.readable:
            continue
        for config_id, item in agents.by_id(record.values.get(AGENTS_CONFIGURATIONS)).items():
            found.setdefault(config_id, {}).setdefault(int(item["version"]), dict(item))
    return found


def stored_versions(store: SettingsStore, config_id: str) -> dict[int, dict[str, Any]]:
    """Every stored version of one configuration found in the newest settings versions: ``{version: record}``."""
    return all_stored_versions(store).get(config_id, {})


def plan_rollback(store: SettingsStore, config_id: str, to_version: int) -> dict[str, Any]:
    if isinstance(to_version, bool) or not isinstance(to_version, int) or to_version < 1:
        raise agents.AgentConfigurationInvalid("--to-version must be a whole number of one or more. Look at the versions with: forgecommand agent-config show your-configuration-id. Nothing was changed.")
    versions = stored_versions(store, config_id)
    if not versions:
        raise agents.AgentConfigurationInvalid(f"There is no agent configuration {config_id!r}. See the registered ones with: forgecommand agent-config list. Nothing was changed.")
    target = versions.get(to_version)
    if target is None:
        raise agents.AgentConfigurationInvalid(f"Version {to_version} of {config_id!r} is not in the stored history (versions found: {', '.join(str(item) for item in sorted(versions))}). A rollback reaches only versions kept within the newest {SEARCH_LIMIT:,} settings changes, so an older version cannot be restored this way. Nothing was changed.")
    return plan_register(store, {key: target[key] for key in agents.TOP_KEYS}) | {"from_version": to_version}


def plan_select(store: SettingsStore, *, config_id: str | None, level: str, target: str, clear: bool, fallback: str | None) -> dict[str, Any]:
    current = store.current()
    selection = json.loads(json.dumps(current.values[AGENTS_SELECTION]))
    configs = agents.by_id(current.values[AGENTS_CONFIGURATIONS])
    if config_id is not None and config_id not in configs:
        raise agents.AgentConfigurationInvalid(f"There is no agent configuration {config_id!r}. See the registered ones with: forgecommand agent-config list. Nothing was changed.")
    if not clear and fallback is None and config_id is None:
        raise agents.AgentConfigurationInvalid("Say which configuration to choose (for example: forgecommand agent-config select your-configuration-id --project your-repository), or use --clear or --fallback-to-baseline. Nothing was changed.")
    if fallback is not None and level != "project":
        raise agents.AgentConfigurationInvalid("--fallback-to-baseline is a decision for a project: use --project your-repository. Nothing was changed.")
    bindings = selection["bindings"]
    if clear:
        if config_id is None:
            bindings = [item for item in bindings if not (item["level"] == level and item["target"] == target)]
        else:
            bindings = [item for item in bindings if not (item["level"] == level and item["target"] == target and item["config_id"] == config_id)]
    elif config_id is not None:
        adapter = configs[config_id]["adapter"]
        bindings = [item for item in bindings if not (item["level"] == level and item["target"] == target and configs.get(item["config_id"], {}).get("adapter") == adapter)]
        bindings.append({"level": level, "target": target, "config_id": config_id})
    fallback_list = list(selection["fallback_to_baseline"])
    if fallback is not None:
        fallback_list = [item for item in fallback_list if item != target]
        if fallback == "on":
            fallback_list.append(target)
    updated = agents.canonical_selection({"bindings": bindings, "fallback_to_baseline": fallback_list})
    return {"updates": {AGENTS_SELECTION: updated} if updated != current.values[AGENTS_SELECTION] else {}, "selection": updated}


def explain(store: SettingsStore, *, adapter: str, role: str | None, repository: str | None, task: str | None, request: str | None, task_type: str | None) -> dict[str, Any]:
    support = agents.support_for(adapter)
    adapter = support.adapter_id
    role = role or support.default_roles[0]
    record = store.current()
    if not record.readable:
        return {"enabled": False, "applies": False, "reason": "the stored settings cannot be read, so nothing is applied", "trace": []}
    values = {**record.values, AGENTS_ENABLED: "on"}
    selection, trace = agents.resolve(values, adapter=adapter, role=role, repository_id=repository, task_id=task, request_id=request, task_type=task_type)
    enabled = record.agent_configurations_enabled
    answer: dict[str, Any] = {"enabled": enabled, "adapter": adapter, "role": role, "applies": selection is not None and enabled, "trace": trace, "how": support.words}
    if not enabled:
        answer["reason"] = f"agent setup is switched off, so none is applied now. Switch it on with: {agents.FLAG_COMMAND}"
        answer["would_apply"] = selection is not None
    if selection is not None:
        config = selection.config
        answer.update(configuration={"id": config["id"], "version": config["version"], "digest": config["digest"]}, level=selection.level, target=selection.target,
                      reason=selection.reason if enabled else answer["reason"], fallback_to_baseline=selection.fallback_to_baseline,
                      fields={"applied": sorted(config["configuration"]), "recorded_only": ["mcp_refs"] if config["configuration"].get("mcp_refs") else [],
                              "note": f"mcp_refs are {agents.MCP_NOTE}" if config["configuration"].get("mcp_refs") else None},
                      checked_at_dispatch="whether the worker that would run the task honors an agent setup, and that the model is qualified")
    else:
        answer.setdefault("reason", "no agent setup is chosen for this work, so it runs exactly as it does without one")
    return answer


# ====================================================================================================== the command
def _open(args: argparse.Namespace, verb: str, *, reading: bool) -> tuple[Any, SettingsStore, str]:
    from . import jobs_cli
    settings, database, actor = jobs_cli._open(args, "agent-config", verb, reading=reading)
    return settings, SettingsStore(database, settings=settings), actor


def _view(record: dict[str, Any]) -> dict[str, Any]:
    return {"id": record["id"], "version": record["version"], "digest": record["digest"], "adapter": record["adapter"], "description": record["description"],
            "roles": record["compatibility"]["roles"], "offline_required": record["compatibility"]["offline_required"], "scope": record["scope"],
            "fields": sorted(record["configuration"])}


def configuration_view(record: dict[str, Any]) -> dict[str, Any]:
    """One configuration as the list command and the Admin page show it (never its instructions)."""
    return _view(record)


def _apply(args: argparse.Namespace, cli: Any, store: SettingsStore, actor: str, planned: dict[str, Any], action: str, record: dict[str, Any] | None, question: str, *, preview: list[str] | None = None) -> int:
    updates = planned["updates"]
    if not updates:
        cli.emit({"status": "UNCHANGED", "message": "These are already the current values; nothing would change.", **({"configuration": _view(record)} if record else {})})
        return 0
    plan = store.plan(updates)
    if plan.blocked is not None:
        return cli._refuse(f"{CODE}_REFUSED", plan.blocked)
    if not cli._confirm_account_change(args, [*(preview or []), *plan.lines, *plan.notes], question, subject="Changing agent configurations"):
        cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."})
        return 0
    extra = {"agent_configuration": {"action": action, **({"id": record["id"], "version": record["version"], "digest": record["digest"][:16]} if record else {})}}
    done = store.change(updates, based_on=plan.based_on, actor=actor, reason=str(args.reason)[:300], may_remove_lock=False, audit_extra=extra)
    cli.emit({"status": "CHANGED", "settings_version": done["version"], "lines": [*(preview or []), *plan.lines], "notes": list(plan.notes), **({"configuration": _view(record)} if record else {})})
    return 0


def _run(args: argparse.Namespace, cli: Any) -> int:
    verb = args.agent_config_command
    reading = verb in {"list", "show", "explain"}
    _settings, store, actor = _open(args, verb, reading=reading)
    if verb == "list":
        record = store.current()
        cli.emit({"enabled": record.agent_configurations_enabled, "switch": AGENTS_ENABLED, "settings_version": record.version,
                  "configurations": [_view(item) for item in record.agent_configurations], "selection": record.agent_selection,
                  "note": None if record.agent_configurations_enabled else f"Agent configurations are off, so none is applied. Switch them on with: {agents.FLAG_COMMAND}"})
        return 0
    if verb == "show":
        versions = stored_versions(store, args.config_id)
        if not versions:
            return cli._refuse(f"{CODE}_REFUSED", f"There is no agent configuration {args.config_id!r}. See the registered ones with: forgecommand agent-config list.")
        wanted = args.version if args.version is not None else max(versions)
        item = versions.get(wanted)
        if item is None:
            return cli._refuse(f"{CODE}_REFUSED", f"Version {wanted} of {args.config_id!r} is not in the stored history (versions found: {', '.join(str(v) for v in sorted(versions))}; only the newest {SEARCH_LIMIT:,} settings changes are searched).")
        cli.emit({"configuration": item, "current_version": max(versions), "versions": sorted(versions), "mcp_note": agents.MCP_NOTE if item["configuration"].get("mcp_refs") else None})
        return 0
    if verb == "explain":
        cli.emit(explain(store, adapter=args.adapter, role=args.role, repository=args.repository, task=args.task, request=args.request, task_type=args.task_type))
        return 0
    if verb == "register":
        guided = [flag for flag in GUIDED_FLAGS if getattr(args, flag) not in (None, False)]
        if args.file is not None and guided:
            return cli._refuse(f"{CODE}_REFUSED", f"Use either --file or the guided flags, not both (you gave --file and --{guided[0].replace('_', '-')}). Nothing was changed.")  # noqa: SLF001 - the cli module's shared root and refusal helpers, used by every command module
        if args.file is None and not guided:
            return cli._refuse(f"{CODE}_REFUSED", f"Say what to register: guided, {agents.REGISTER_COMMAND}; or from a JSON file, forgecommand agent-config register --file your-configuration.json. Nothing was changed.")  # noqa: SLF001 - the cli module's shared root and refusal helpers, used by every command module
        planned = plan_register(store, read_spec(args.file) if args.file is not None else spec_from_flags(store, args))
        return _apply(args, cli, store, actor, planned, "register", planned["record"], f"Register {planned['record']['id']} (version {planned['record']['version']})?", preview=preview_lines(planned))
    if verb == "rollback":
        planned = plan_rollback(store, args.config_id, args.to_version)
        return _apply(args, cli, store, actor, planned, "rollback", planned["record"], f"Write version {args.to_version} of {args.config_id} again as version {planned['record']['version']}?")
    # select
    level, target = (("project", args.project) if args.project else ("task_type", args.for_task_type) if args.for_task_type else ("explicit", f"task:{args.task}") if args.task else ("explicit", f"request:{args.for_request}"))
    planned = plan_select(store, config_id=args.config_id, level=level, target=target, clear=bool(args.clear), fallback=args.fallback_to_baseline)
    return _apply(args, cli, store, actor, planned, "select", None, "Make this change?")
