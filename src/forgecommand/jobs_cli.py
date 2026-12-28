"""``forgecommand models ...`` and ``forgecommand jobs ...`` (Stage 17b.1, D-027, D-028, D-038).

* ``models list|add|change|remove|test``: the model connections (administrator-owned).  Each change is shown and asked y/N (``--yes`` in a script).  The program a connection runs
  (``--executable``) can be set only here, at the workstation command line, never from the admin page.
* ``jobs show|assign|qualify``: the ordered list of connections each job uses (operator-owned).  An entry that is not qualified for its job is refused, with the command that
  qualifies it.  ``jobs qualify CONNECTION JOB [JOB ...]`` (or ``--all-needed``) puts a connection to an agent command-line tool through each job's short synthetic cases, one job
  after another; it runs only while cloud connections are on and the air-gapped lock is off, because it calls the cloud route.

Both are workstation-only and never go through the network.  They read and change the controller's stored settings; nothing here starts a worker or touches a repository.
"""
from __future__ import annotations

import argparse
import types
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import agent_tools
from . import connections as connections_module
from . import job_qualification as jq
from .adapter_builtins import HOSTED_KIND
from .connections import JOB_ROLES, JOB_WORDS, JOBS, LOCAL_MODEL
from .errors import ConductorError
from .job_routes import JobRoutes, endpoint_role_fix, held_roles
from .settings_store import JOBS_ASSIGNMENTS, MODELS_CONNECTIONS, SettingsError, SettingsStore, display_lines
from .structured_agents import StructuredAgentError, StructuredAgentUnavailable


def _open(args: argparse.Namespace, group: str, verb: str, *, reading: bool) -> tuple[Any, Any, str]:
    """``(settings, database, actor)``: read-only for a reading verb; for a change the database is opened as the workstation's own principal and never upgraded."""
    from . import cli
    from .config import Settings
    from .database import CURRENT_SCHEMA_VERSION, Database, ReadOnlyDatabase
    from .intents import local_principal
    settings = Settings.from_root(cli._root(args.root))
    if reading:
        cli._readable_database(args, f"{group} {verb}")
        return settings, ReadOnlyDatabase(settings.database), ""
    principal = local_principal(Path(settings.database).parent)
    database_path = Path(settings.database)
    if database_path.exists():
        observed = cli._peek_schema_version(database_path)
        if observed != CURRENT_SCHEMA_VERSION:
            raise cli._CliRefusal("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. "
                                  f"`{group} {verb}` never upgrades a database, so it changed nothing. Use the matching release, or run the explicit, backed-up `forgecommand upgrade plan`.")
    database = Database(settings.database)
    database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
    return settings, database, principal.principal_id


def _routes(settings: Any, database: Any) -> JobRoutes:
    holder = types.SimpleNamespace(db=database, settings=settings)
    return JobRoutes(lambda: holder)


def _usage(record: Any) -> dict[str, list[str]]:
    assignments = record.assignments
    return {item["id"]: connections_module.jobs_using(assignments, item["id"]) for item in record.connections}


def _service_for(settings: Any, database: Any) -> Any:
    from .key_service import KeyService
    return KeyService(database, state_dir=Path(settings.database).parent)


def _key_versions(settings: Any, database: Any) -> dict[str, str | None]:
    """The current version id of every stored key (for the lines about hosted connections); empty when the keys cannot be read."""
    try:
        return {item.name: item.current_version for item in _service_for(settings, database).store.all()}
    except Exception:  # noqa: BLE001 - the version is a courtesy in a line of words
        return {}


def _connection_view(connection: dict[str, Any], used_by: list[str], key_versions: dict[str, str | None] | None = None) -> dict[str, Any]:
    shown = {key: value for key, value in connection.items() if key != "executable"}
    shown["program"] = ("set at the workstation: " + connection["executable"]) if connection.get("executable") else ("the controller's PATH" if connection["kind"] not in {LOCAL_MODEL, HOSTED_KIND} else None)
    shown.update(description=connections_module.describe(connection, key_versions), cloud_route=connections_module.is_cloud(connection), used_by=[JOB_WORDS[job] for job in used_by])
    if connection["kind"] == HOSTED_KIND:
        shown["host"] = connections_module.base_host(str(connection.get("base_url")))
        shown["key_version"] = (key_versions or {}).get(str(connection.get("key")))
    return shown


# ================================================================================================================ models
def run_models(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.models_command
    try:
        settings, database, actor = _open(args, "models", verb, reading=verb in {"list", "test"})
        store = SettingsStore(database)
        record = store.current()
        known = connections_module.by_id(record.connections)
        declined = {"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."}
        if verb == "list":
            usage = _usage(record)
            versions = _key_versions(settings, database)
            cli.emit({"version": record.version, "readable": record.readable, "problem": record.problem, "cloud_state": record.state,
                      "kinds": list(connections_module.kinds()), "connections": [_connection_view(item, usage[item["id"]], versions) for item in record.connections]})
            return 0
        if verb == "test":
            item = known.get(args.id)
            if item is None:
                return cli._refuse("MODEL_UNKNOWN", f"There is no model connection called {args.id!r}. See them with: forgecommand models list")
            report = _test_connection(settings, database, item)
            cli.emit(report)
            return 1 if item["kind"] == HOSTED_KIND and not report.get("ok") else 0
        if verb == "add":
            new = {"id": args.id, "kind": args.kind, "label": args.label, "endpoint_id": args.endpoint, "model": args.model, "effort": args.effort, "executable": args.executable,
                   "api": args.api, "base_url": args.base_url, "key": args.key}
            new = {key: value for key, value in new.items() if value not in (None, "")}
            if args.id in known:
                return cli._refuse("MODEL_EXISTS", f"There is already a model connection called {args.id!r}. Change it with: forgecommand models edit {args.id} ... Nothing was changed.")
            updates = {MODELS_CONNECTIONS: [*record.connections, new]}
        elif verb == "edit":
            current = known.get(args.id)
            if current is None:
                return cli._refuse("MODEL_UNKNOWN", f"There is no model connection called {args.id!r}. See them with: forgecommand models list")
            changed = dict(current)
            for name, value in (("label", args.label), ("endpoint_id", args.endpoint), ("model", args.model), ("effort", args.effort), ("executable", args.executable), ("api", args.api),
                                ("base_url", args.base_url), ("key", args.key)):
                if value is None:
                    continue
                if value in ("", "none"):
                    changed.pop(name, None)
                else:
                    changed[name] = value
            if changed == current:
                return cli._refuse("MODEL_UNCHANGED", "Nothing was named to change. Give at least one of --label, --endpoint, --model, --effort, --executable, --api, --base-url, --key (use none to clear an effort or program).")
            updates = {MODELS_CONNECTIONS: [changed if item["id"] == args.id else item for item in record.connections]}
        else:   # remove
            if args.id not in known:
                return cli._refuse("MODEL_UNKNOWN", f"There is no model connection called {args.id!r}. See them with: forgecommand models list")
            updates = {MODELS_CONNECTIONS: [item for item in record.connections if item["id"] != args.id]}
        plan = store.plan(updates)
        if plan.blocked is not None:
            return cli._refuse("MODEL_REFUSED", plan.blocked)
        if not plan.changed:
            cli.emit({"status": "UNCHANGED", "version": plan.based_on, "notes": list(plan.notes)})
            return 0
        if not cli._confirm_account_change(args, [*display_lines(plan.lines), *plan.notes], "Make this change?", subject="Changing the model connections"):
            cli.emit(declined)
            return 0
        done = store.change(updates, based_on=plan.based_on, actor=actor, reason=args.reason, may_remove_lock=True)
        after = store.current()
        versions = _key_versions(settings, database)
        cli.emit({"status": "CHANGED", "version": done["version"], "lines": list(plan.lines), "notes": list(plan.notes), "connections": [_connection_view(item, _usage(after)[item["id"]], versions) for item in after.connections]})
        return 0
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (SettingsError, connections_module.ConnectionInvalid) as exc:
        return cli._refuse("MODEL_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _test_connection(settings: Any, database: Any, connection: dict[str, Any]) -> dict[str, Any]:
    """Check that a connection can be found and identified.  Nothing is sent to any model; no account is used."""
    base = {"id": connection["id"], "description": connections_module.describe(connection), "asked_a_model": False}
    if connection["kind"] == LOCAL_MODEL:
        try:
            endpoint = settings.endpoint(str(connection["endpoint_id"]))
        except ConductorError:
            return {**base, "ok": False, "words": f"The model endpoint {connection['endpoint_id']!r} is not in this controller's configuration, so this connection cannot be used (forgecommand fleet status)."}
        return {**base, "ok": True, "words": f"The endpoint {endpoint.endpoint_id} is configured ({endpoint.model_identity}). Whether it is running is shown by `forgecommand doctor`; whether it holds the job roles is shown by `forgecommand jobs show`."}
    if connection["kind"] == HOSTED_KIND:      # one model-list call with the stored key; no prompt is sent
        return {**base, **_service_for(settings, database).test_connection(connection)}
    unsupported = agent_tools.unsupported_reason(connection["kind"])
    if unsupported is not None:
        return {**base, "ok": False, "words": unsupported}
    routes = _routes(settings, database)
    try:
        identity = routes.tool_identity(connection)
    except StructuredAgentError as exc:
        return {**base, "ok": False, "words": str(exc)}
    return {**base, "ok": True, "version": identity["version"],
            "words": f"The program was found and reports version {identity['version']}. No model was asked and no account was used. Qualify it for a job with: forgecommand jobs qualify {connection['id']} <job>"}


# ================================================================================================================ jobs
def _require_cloud(routes: JobRoutes) -> None:
    if routes.record().state != "on":
        raise StructuredAgentUnavailable("Cloud connections were turned off (or the air-gapped lock was set) while the cases were running, so the run stopped.")


def run_jobs(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.jobs_command
    try:
        settings, database, actor = _open(args, "jobs", verb, reading=verb == "show")
        store = SettingsStore(database)
        record = store.current()
        routes = _routes(settings, database)
        known = connections_module.by_id(record.connections)
        if verb == "show":
            if args.job and args.job not in JOBS:
                return cli._refuse("JOB_UNKNOWN", f"{args.job!r} is not a job. The jobs are: {', '.join(JOBS)}.")
            overview = routes.overview()
            if args.job:
                overview["jobs"] = [item for item in overview["jobs"] if item["job"] == args.job]
            cli.emit(overview)
            return 0
        if verb == "qualify":
            return _qualify(args, cli, settings, store, record, routes, known, actor)
        if args.job not in JOBS:
            return cli._refuse("JOB_UNKNOWN", f"{args.job!r} is not a job. The jobs are: {', '.join(JOBS)}.")
        return _assign(args, cli, store, record, routes, known, actor)
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (SettingsError, connections_module.ConnectionInvalid) as exc:
        return cli._refuse("JOB_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _names(args: argparse.Namespace) -> list[str]:
    out: list[str] = []
    for item in args.entries or []:
        out.extend(part.strip() for part in str(item).split(",") if part.strip())
    return out


def _assign(args: argparse.Namespace, cli: Any, store: SettingsStore, record: Any, routes: JobRoutes, known: dict[str, Any], actor: str) -> int:
    wanted = [] if args.clear else _names(args)
    if not wanted and not args.clear:
        return cli._refuse("JOB_NEEDS_ENTRIES", f"Name the connections in the order they should be tried, for example: forgecommand jobs assign {args.job} first,second. "
                           f"To empty the list: forgecommand jobs assign {args.job} --clear. See the connections with: forgecommand models list")
    refusal = routes.assignment_refusal(args.job, wanted)
    if refusal is not None:
        return cli._refuse(*refusal)
    assignments = record.assignments
    if wanted:
        assignments[args.job] = wanted
    else:
        assignments.pop(args.job, None)
    updates = {JOBS_ASSIGNMENTS: assignments}
    plan = store.plan(updates)
    if plan.blocked is not None:
        return cli._refuse("JOB_REFUSED", plan.blocked)
    if not plan.changed:
        cli.emit({"status": "UNCHANGED", "version": plan.based_on, "notes": ["That list is already assigned; nothing would change."]})
        return 0
    if not cli._confirm_account_change(args, [*display_lines(plan.lines), *plan.notes], "Make this change?", subject="Changing a job list"):
        cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."})
        return 0
    done = store.change(updates, based_on=plan.based_on, actor=actor, reason=args.reason, may_remove_lock=True)
    cli.emit({"status": "CHANGED", "version": done["version"], "lines": list(plan.lines), "notes": list(plan.notes), **routes.overview()})
    return 0


def _qualify(args: argparse.Namespace, cli: Any, settings: Any, store: SettingsStore, record: Any, routes: JobRoutes, known: dict[str, Any], actor: str) -> int:
    """``jobs qualify CONNECTION JOB [JOB ...]`` or ``--all-needed`` (FC-31.4).  Every refusal is judged before anything is asked of the tool; the jobs then run one after another."""
    requested = list(dict.fromkeys(args.job_names or []))                       # duplicates are folded, order kept
    all_needed = bool(getattr(args, "all_needed", False))
    if all_needed and requested:
        return cli._refuse("JOB_QUALIFY_CHOICE", "Name the jobs, or use --all-needed to pick every job that needs it, but not both. Nothing was run.")
    if not all_needed and not requested:
        return cli._refuse("JOB_NEEDS_JOB", f"Name at least one job ({', '.join(JOBS)}), or use --all-needed to qualify every job that needs it. Nothing was run.")
    unknown = [name for name in requested if name not in JOBS]
    if len(unknown) == 1:
        return cli._refuse("JOB_UNKNOWN", f"{unknown[0]!r} is not a job. The jobs are: {', '.join(JOBS)}.")
    if unknown:
        return cli._refuse("JOB_UNKNOWN", f"{', '.join(repr(name) for name in unknown)} are not jobs. The jobs are: {', '.join(JOBS)}. Nothing was run.")
    connection = known.get(args.connection)
    if connection is None:
        return cli._refuse("JOB_UNKNOWN_CONNECTION", f"{args.connection!r} is not a model connection. See them with: forgecommand models list")
    if connection["kind"] == LOCAL_MODEL:
        wanted = requested or [name for name in JOBS if args.connection in connections_module.entries_of(record.assignments, name)]      # --all-needed: the jobs whose list holds it
        fix = endpoint_role_fix(str(connection.get("endpoint_id") or "") or None, JOB_ROLES[wanted[0]] if wanted else None, (*(JOB_ROLES[name] for name in wanted[1:]), *held_roles(settings, connection.get("endpoint_id"))))
        return cli._refuse("JOB_FLEET_QUALIFIES", f"{args.connection!r} is a local model, so it is qualified through the Fleet like every other role: {fix}. Nothing was run.")
    unsupported = agent_tools.unsupported_reason(connection["kind"])
    if unsupported is not None:
        return cli._refuse("JOB_KIND_NOT_SUPPORTED", f"{args.connection!r} cannot be qualified. {unsupported} Nothing was asked of it.")
    if record.state != "on":
        why = {"locked": "the air-gapped lock is on", "unreadable": "the cloud settings could not be read", "off": "cloud connections are off"}[record.state]
        return cli._refuse("JOB_CLOUD_OFF", f"{args.connection!r} is {'a hosted API' if connection['kind'] == HOSTED_KIND else 'an agent command-line tool'}, which is a cloud route, and {why}, so it was not asked anything. "
                           "Turn cloud connections on first (forgecommand settings set cloud.connections on; the air-gapped lock can be removed only at the workstation: "
                           "forgecommand settings set cloud.air_gapped_lock false).")
    if all_needed:
        requested = _jobs_needing(routes, record, args.connection, known)
        if not requested:
            cli.emit({"status": "NOTHING_NEEDED", "connection_id": args.connection, "outcomes": [],
                      "message": f"No job that lists {args.connection!r} needs it qualified now, so nothing was asked of the tool."})
            return 0
    single = len(requested) == 1               # one job, named or picked by --all-needed, is asked and answered as the one-job form always was
    hosted = connection["kind"] == HOSTED_KIND
    using = f"using the stored key `{connection.get('key')}`" if hosted else "using the account the tool is signed in with"
    lasts = f"A pass lasts 30 days and applies only to this exact model, effort and {'API address' if hosted else 'tool version'}"
    if single:
        lines = [f"This asks {connections_module.describe(connection)} a few synthetic questions for the {JOB_WORDS[requested[0]].lower()} job, {using}. "
                 f"No repository data is sent. {lasts}; a new version of the key does not disturb it."]
    else:
        lines = [f"This asks {connections_module.describe(connection)} a few synthetic questions for each of these {len(requested)} jobs, {using}. It calls the cloud route, "
                 "and the jobs run one after another, never at the same time:",
                 *[f"  {number}. {JOB_WORDS[name]} ({name})" for number, name in enumerate(requested, 1)],
                 f"No repository data is sent. {lasts}; a new version of the key does not disturb it. One failure does not stop the others."]
    if not cli._confirm_account_change(args, lines, "Qualify it now?", subject="Qualifying a cloud connection"):
        cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was asked of the tool."})
        return 0
    if single:
        try:
            shown = _run_cases(routes, connection, requested[0], actor)
        except StructuredAgentError as exc:
            return cli._refuse("JOB_QUALIFICATION_UNAVAILABLE", f"{exc} Nothing was recorded, so the connection's qualification is unchanged.")
        cli.emit(shown)
        return 0 if shown["status"] == "QUALIFIED" else 1
    return _qualify_many(cli, routes, connection, requested, actor)


# Note: this command runs in its own process and cannot see which runs the controller (the Status page) has under way (its in-memory ``_running`` set), so it does not refuse a job the
# page is already running; do not qualify the same connection from here while the page is doing it.
def _jobs_needing(routes: JobRoutes, record: Any, connection_id: str, known: dict[str, Any]) -> list[str]:
    """Every job whose list holds the connection and where it is not usable now or is about to expire (the same test the Status page uses)."""
    connection = known[connection_id]
    needing = []
    for name in JOBS:
        if connection_id in connections_module.entries_of(record.assignments, name):
            status = routes.status(connection, name)
            if jq.needs_qualifying(status.state, status.expiring):      # the rule the Status page uses for its rows and its ticked boxes
                needing.append(name)
    return needing


def _run_cases(routes: JobRoutes, connection: dict[str, Any], job: str, actor: str) -> dict[str, Any]:
    """Put one job's cases to the connection and record the outcome.  Raises ``StructuredAgentError`` when the tool could not be asked (nothing is recorded)."""
    identity = routes.tool_identity(connection)
    adapter = routes._adapter(job, connection, None)[0]
    results = jq.run_job_cases(job, adapter, created_at=datetime.now(UTC).replace(microsecond=0).isoformat(), before_case=lambda: _require_cloud(routes))
    done = routes.qualifications().record(connection["id"], job, identity, results, actor=actor or "workstation")
    return {"status": "QUALIFIED" if done["result"] == "PASS" else "NOT_QUALIFIED", **done, "identity": identity}


def _qualify_many(cli: Any, routes: JobRoutes, connection: dict[str, Any], jobs: list[str], actor: str) -> int:
    """Several jobs, one after another; each outcome is printed as it finishes; one failure does not stop the others; success only when every job passed."""
    outcomes = []
    for number, job in enumerate(jobs, 1):
        step = f"{number} of {len(jobs)}"
        try:
            shown = {"step": step, **_run_cases(routes, connection, job, actor)}
        except StructuredAgentError as exc:
            shown = {"status": "NOT_RUN", "step": step, "job": job, "message": f"{str(exc)[:300]} Nothing was recorded, so the connection's qualification for this job is unchanged."}
        outcomes.append({"job": job, "status": shown["status"]})
        cli.emit(shown)
    passed = all(item["status"] == "QUALIFIED" for item in outcomes)
    cli.emit({"status": "ALL_QUALIFIED" if passed else "SOME_NOT_QUALIFIED", "connection_id": connection["id"], "outcomes": outcomes})
    return 0 if passed else 1
