"""``setup endpoint add-roles SERVER --role R [--role R ...]`` (R22-ADD-ROLES): add roles to a model server after setup, in one guided command.

* ``--role`` names only the roles to add.  The server keeps the roles it has.
* The plan is read-only.  It checks everything that can be checked before a write: the server exists, the active Fleet names it, the roles are not already in the
  active Fleet, the server's capability tier is high enough for each new role (``orchestration.minimum_tier_for``), every server of the Fleet has a recorded telemetry
  source, no Fleet requalification that has not finished names the server, and the new Fleet version drafts.  It names the next free Fleet id and the deployment
  profile the new version keeps.
* ``--confirm DIGEST`` then (1) writes the roles into the configuration when they are not there yet (``setup endpoint roles``' own backup, record and load check),
  (2) drafts and imports the new Fleet version under the planned id, and (3) qualifies it.  From a terminal, a one-server Fleet is qualified at once with
  ``qualification run --activate``, which asks before activating; otherwise the exact commands are printed.  A step that fails says what was already changed.
* The new version is qualified as a whole.  A qualification record binds the exact Fleet version it was earned for, and a carried record is accepted only for a
  version that differs from the active one in its id and case time limits (``fleet_requalify.check_candidate``).  A version with more roles is a different Fleet,
  so the passes of the active version are not carried to it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from . import model_change as mc
from . import operator_commands as oc
from . import qualification_suite as qs
from . import setup_endpoint as se
from . import setup_endpoint_roles as ser
from .capabilities import TIER_ORDER, is_known_tier, normalize_tier
from .config import Settings
from .errors import ConfigurationError, ConductorError
from .fleet_ids import fleet_directory, suggest_fleet_id
from .orchestration import minimum_tier_for

# What is said beside a command that cannot name the controller root, because a page is sent no path of the controller's machine.
ROOT_NOTE = "if the controller does not use the default root, add --root and its folder after forgecommand"

WHOLE_VERSION = ("The new Fleet version is qualified as a whole, every role of every server in it, not only the new roles: a qualification belongs to the exact Fleet "
                 "version it was earned for, and a version with more roles is a different Fleet, so the passes of the active version are not carried to it.")


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{se.CODE}_{code}", what + " Nothing was changed.", why, nxt)


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def role_tier(role: str) -> str | None:
    """The lowest capability tier a server needs to take ``role``'s work, or None for a role with no worker task (planner, reviewer, answer, vision...)."""
    case = qs.ROLE_CASES.get(role)
    return None if case is None else minimum_tier_for(case.task_type, case.model_role)


def tier_command(endpoint_id: str, tier: str, root: str | None = None) -> str:
    """The command that raises a server's tier (it shows a plan first).  With ``root`` it names that controller, so it runs as printed from any folder."""
    at = f"--root {shlex.quote(root)} " if root else ""
    return f"forgecommand {at}setup setting capability_tier --endpoint {shlex.quote(endpoint_id)} --set {shlex.quote(tier)}"


def command_start(root: str | None) -> str:
    """The start of a printed terminal command: ``forgecommand``, with ``--root`` and the quoted root when the root is known."""
    return f"forgecommand --root {shlex.quote(root)} " if root else "forgecommand "


def tier_shortfalls(endpoint_tier: Any, roles: list[str]) -> list[tuple[str, str]]:
    """(role, tier it needs) for each role whose work needs a higher tier than ``endpoint_tier``; an unknown tier counts as the lowest."""
    have = TIER_ORDER[normalize_tier(endpoint_tier)] if is_known_tier(endpoint_tier) else -1
    return [(role, need) for role in roles if (need := role_tier(role)) is not None and TIER_ORDER[need] > have]


def highest_tier(short: list[tuple[str, str]]) -> str:
    """The tier that is high enough for every role in ``short`` (as :func:`tier_shortfalls` returns it)."""
    return max((need for _role, need in short), key=lambda value: TIER_ORDER[value])


def short_words(short: list[tuple[str, str]]) -> str:
    return ", ".join(f"{role} (needs {need})" for role, need in short)


def tier_words(endpoint_id: str, endpoint_tier: Any, short: list[tuple[str, str]], root: str | None = None) -> str:
    """Plain words for roles above the server's tier, with the exact command that raises it.  Without ``root`` (a page is sent no path of the controller's machine) the words say how to add it."""
    note = "" if root else f"; {ROOT_NOTE}"
    return (f"{endpoint_id} has capability tier {endpoint_tier}, which is too low for: {short_words(short)}. The controller never gives that work to a server below the tier, "
            f"so the role cannot be qualified or used. If the server can do that work, raise its tier with `{tier_command(endpoint_id, highest_tier(short), root)}` (it shows the change first{note}).")


def repair_wait_words(endpoint_id: str, root: str | None = None) -> str:
    """The one sentence about repair tasks, said only when no server's tier is high enough for them."""
    need = role_tier("bounded_repair") or "advanced"
    return (f"Repair tasks wait, READY, until some model server's capability tier is high enough; if {endpoint_id} can do that work, run "
            f"`{tier_command(endpoint_id, need, root)}`.")


def active_fleet(database: Path) -> tuple[dict[str, Any] | None, dict[str, int], str | None]:
    """(payload of the active Fleet version or None, {Fleet id: versions}, active Fleet id) from a read-only connection; no database means no Fleet."""
    if not database.is_file():
        return None, {}, None
    try:
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=5)) as connection:
            connection.execute("PRAGMA query_only=ON")
            versions, active = fleet_directory(connection)
            if active is None:
                return None, versions, None
            row = connection.execute("SELECT manifest_digest FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
            found = connection.execute("SELECT payload_json FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (active, str(row[0]))).fetchone()
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise _no("UNKNOWN", f"The controller database {database} could not be read ({type(exc).__name__}).", "The active Fleet is read from it.",
                  "stop whatever is writing it or repair it (forgecommand doctor), then run this again.") from None
    if found is None:
        raise _no("UNKNOWN", f"The active Fleet {active!r} has no stored version that matches its activation.", "The new version is drafted from it.", "run forgecommand doctor.")
    return json.loads(str(found[0])), versions, active


def next_version(settings: Settings) -> dict[str, Any] | None:
    """The next free Fleet id and the deployment profile of the active Fleet, or None when no Fleet is active (read-only)."""
    payload, versions, active = active_fleet(Path(settings.database))
    if payload is None or active is None:
        return None
    return {"active_fleet_id": active, "fleet_id": suggest_fleet_id(active, versions, active), "deployment_profile_id": str(payload["deployment_profile_id"]),
            "endpoint_ids": [str(item["endpoint_id"]) for item in payload["endpoints"]], "payload": payload, "versions": versions}


def _draft(settings: Settings, fleet: dict[str, Any]) -> dict[str, Any]:
    """The new Fleet version drafted from ``settings`` with the active version's health limits and case time limits."""
    from .qualification_run import QualificationRefusal, draft_fleet_manifest
    health = fleet["payload"]["activation_policy"]["health_policy"]
    try:
        envelope, _notes = draft_fleet_manifest(settings, fleet_id=fleet["fleet_id"], deployment_profile_id=fleet["deployment_profile_id"], endpoint_ids=fleet["endpoint_ids"],
                                                max_latency_ms=health["max_latency_ms"], max_restarts=health["max_restarts"], max_swap_delta_bytes=health["max_swap_delta_bytes"],
                                                time_limits=health.get("time_limits"))
    except QualificationRefusal as exc:
        raise _no("DRAFT", "The new Fleet version could not be drafted.", oc.bounded_words(exc, 500), "fix what it names, then run this again.") from None
    return envelope


def build(settings: Settings, *, endpoint_id: str, roles: list[str] | None, reason: str | None, root: str | None = None) -> dict[str, Any]:
    """The plan: pure reads, no write.  Refuses, with what/why/next, before anything is written or a Fleet id is used.  ``root`` is the controller root a refusal's tier command names
    (the command line passes it; the Admin page passes none, because a page is sent no path)."""
    if not se.ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id shown by: forgecommand setup endpoint list.")
    given = ser.new_roles(roles)
    if any(item.endpoint_id == endpoint_id for item in settings.retired_endpoints):
        raise _no("RETIRED", f"The model server {endpoint_id!r} is retired.", "Nothing chooses a retired server, so it gets no new roles.", "use a server that is not retired (see: forgecommand setup endpoint list).")
    try:
        endpoint = settings.endpoint(endpoint_id)
    except ConfigurationError:
        raise _no("NOT_FOUND", f"No model server called {endpoint_id!r} is configured.", "Only a configured server can get new roles.", "check the id with: forgecommand setup endpoint list.") from None
    fleet = next_version(settings)
    if fleet is None:
        raise _no("NO_FLEET", "No Fleet is active.", "New roles are added to a new version of the active Fleet.", "finish guided setup first: forgecommand setup wizard.")
    in_fleet = next((item for item in fleet["payload"]["endpoints"] if item["endpoint_id"] == endpoint_id), None)
    if in_fleet is None:
        raise _no("NOT_IN_FLEET", f"The active Fleet {fleet['active_fleet_id']!r} does not include {endpoint_id!r}.", "This command adds roles to a server the Fleet already uses.",
                  "add the server to a Fleet with forgecommand setup wizard.")
    fleet_roles = [str(role) for role in in_fleet["roles"]]
    adding = [role for role in given if role not in fleet_roles]
    if not adding:
        raise _no("UNCHANGED", f"The active Fleet already gives {endpoint_id!r} these roles: {', '.join(given)}.", "Nothing needs to change.", "nothing to do; name a role it does not have yet.")
    short = tier_shortfalls(endpoint.capability_tier, adding)
    if short:
        raise _no("TIER", tier_words(endpoint_id, endpoint.capability_tier, short, root), "Adding the role would use a Fleet id and a qualification run that cannot pass.",
                  "raise the tier with the command above, or leave those roles out.")
    missing = [item for item in fleet["endpoint_ids"] if settings.telemetry_source(item) is None]
    if missing:
        raise _no("TELEMETRY", f"No telemetry source is recorded for {', '.join(missing)}.", "Qualification watches the service that runs each model server; without it a qualification is never valid.",
                  f"record it first: for a server on this machine run forgecommand setup endpoint telemetry {missing[0]} --local --plan (it finds the service from the server's address); "
                  "for a server on another machine use --machine and --service instead of --local, or run forgecommand setup wizard and choose the qualification step.")
    unfinished = ser.unfinished_jobs(Path(settings.database), endpoint_id)
    if unfinished:
        raise _no("DB_REF", f"A Fleet requalification that has not finished names {endpoint_id!r}.", "A new Fleet version made now would be qualified while the server is in use.",
                  "wait for the requalification to finish (or stop it), then run this again.")
    configured = list(endpoint.model_roles)
    roles_after = [role for role in ser.KNOWN_ROLES if role in configured or role in adding]
    config_plan = None
    draft_settings = settings
    if set(roles_after) != set(configured):
        config_plan = ser.build(settings, endpoint_id=endpoint_id, roles=roles_after, reason=reason)
        draft_settings = Settings.from_body(Path(settings.root), json.loads(config_plan["_after"].decode("utf-8")))
    envelope = _draft(draft_settings, fleet)
    new_roles = next(item["roles"] for item in envelope["payload"]["endpoints"] if item["endpoint_id"] == endpoint_id)
    checked = ["the server exists and is not retired", f"the active Fleet {fleet['active_fleet_id']} includes it", f"its capability tier ({endpoint.capability_tier}) is high enough for the new roles",
               "every server in the Fleet has a recorded telemetry source", "no unfinished Fleet requalification names it", f"the new Fleet version {fleet['fleet_id']} drafts from the configuration"]
    inputs = {"endpoint_id": endpoint_id, "roles": adding, "reason": reason, "fleet_id": fleet["fleet_id"], "active_fleet_id": fleet["active_fleet_id"],
              "active_payload_sha256": _digest(fleet["payload"]), "versions": fleet["versions"], "draft_sha256": envelope["payload_sha256"],
              "config_digest": config_plan["digest"] if config_plan else None}
    digest = _digest({"action": "add-roles", "inputs": inputs})
    return {"endpoint_id": endpoint_id, "roles_added": adding, "roles_in_new_version": list(new_roles), "config_change": config_plan is not None, "config_plan": config_plan,
            "fleet_id": fleet["fleet_id"], "active_fleet_id": fleet["active_fleet_id"], "deployment_profile_id": fleet["deployment_profile_id"], "endpoint_ids": fleet["endpoint_ids"],
            "checked": checked, "digest": digest, "_envelope": envelope}


def roles_only_difference(active: dict[str, Any], payload: dict[str, Any]) -> dict[str, list[str]] | None:
    """{endpoint id: roles added} when ``payload`` is ``active`` with roles added and nothing else changed, or None.

    Besides the Fleet id, only the endpoints' roles and the required suites (which follow from the roles) may differ.  The deployment profile, the endpoint set, the health
    policy and every other endpoint field must be equal, no role may be removed, and at least one role must be added."""
    before, after = json.loads(json.dumps(active)), json.loads(json.dumps(payload))
    for body in (before, after):
        body.pop("fleet_id", None)
        if isinstance(body.get("activation_policy"), dict):
            body["activation_policy"].pop("required_suites", None)
    try:
        old = {str(item["endpoint_id"]): item for item in before.pop("endpoints")}
        new = {str(item["endpoint_id"]): item for item in after.pop("endpoints")}
    except (KeyError, TypeError, AttributeError):
        return None
    if before != after or set(old) != set(new):
        return None
    added: dict[str, list[str]] = {}
    for endpoint_id, was in old.items():
        now = new[endpoint_id]
        if {key: value for key, value in was.items() if key != "roles"} != {key: value for key, value in now.items() if key != "roles"}:
            return None
        if not set(was.get("roles", [])) <= set(now.get("roles", [])):
            return None
        extra = [str(role) for role in now.get("roles", []) if role not in was.get("roles", [])]
        if extra:
            added[endpoint_id] = extra
    return added or None


def redraft_sha256(settings: Settings, active: dict[str, Any], fleet_id: str) -> str | None:
    """The digest of the Fleet version the configuration drafts now under ``fleet_id``, with the active version's profile, servers and limits; None when it does not draft."""
    fleet = {"fleet_id": fleet_id, "deployment_profile_id": str(active["deployment_profile_id"]), "endpoint_ids": [str(item["endpoint_id"]) for item in active["endpoints"]], "payload": active}
    try:
        return str(_draft(settings, fleet)["payload_sha256"])
    except ConductorError:
        return None


def imported_roles_versions(database: Path) -> list[str]:
    """Fleet ids that were imported, never activated, and add roles to the active version (read-only).  The Admin plan refuses to draft another copy while one exists."""
    payload, _versions, active = active_fleet(database)
    if payload is None or active is None:
        return []
    with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=5)) as connection:
        connection.execute("PRAGMA query_only=ON")
        used = {str(row[0]) for row in connection.execute("SELECT DISTINCT fleet_id FROM fleet_activation_events")}
        rows = connection.execute("SELECT fleet_id,payload_json FROM fleet_manifests ORDER BY sequence_id").fetchall()
    newest = {str(fleet_id): json.loads(str(body)) for fleet_id, body in rows}
    return sorted(fleet_id for fleet_id, body in newest.items() if fleet_id not in used and fleet_id != active and roles_only_difference(payload, body))


def _without_id(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if key != "fleet_id"}


# Refusals of Qualify version that no later fix clears for that version: it is the wrong kind of version, or the configuration no longer drafts it.  Any other refusal
# (a job still running, a missing telemetry source, a tier) can clear, so the version still counts as one that Qualify version will start.
_NEVER_STARTS = frozenset({"ROLES_VERSION_NOT_ROLES", "ROLES_VERSION_IS_ACTIVE", "ROLES_VERSION_NOT_IMPORTED", "ROLES_VERSION_ASSISTANT_FLEET"})


def qualify_appears(fleet_id: str) -> str:
    """The step after a fix: the Admin page lists Qualify version only for a version that can start now."""
    return f"Qualify version {fleet_id} appears on the Admin page once that is fixed"


def same_pending_version(settings: Settings, payload: dict[str, Any]) -> tuple[str, str | None] | None:
    """(id, why it cannot start now, or None) of an imported, never-activated version with the same content as ``payload`` (everything but the Fleet id) that Qualify
    version can still start; None otherwise (read-only).  A version imported for other roles, or one the configuration no longer drafts, is not returned, so it never
    blocks a new plan."""
    from . import fleet_requalify as fr
    database = Path(settings.database)
    wanted = _without_id(payload)
    for fleet_id in imported_roles_versions(database):
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=5)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA query_only=ON")
            row = connection.execute("SELECT payload_json FROM fleet_manifests WHERE fleet_id=? ORDER BY sequence_id DESC LIMIT 1", (fleet_id,)).fetchone()
            if row is None or _without_id(json.loads(str(row["payload_json"]))) != wanted:
                continue
            problem = None
            try:
                fr.check_roles_version(connection, settings, fleet_id)
            except fr.RequalifyRefused as exc:
                if exc.code in _NEVER_STARTS:
                    continue
                problem = str(exc).split(" Next: ")[0]
            except ConfigurationError as exc:
                problem = oc.bounded_words(exc, 300)
        return fleet_id, problem
    return None


def admin_plan(settings: Settings, *, endpoint_id: str, roles: list[str] | None, reason: str | None) -> dict[str, Any]:
    """The Admin page's plan: ``build``, plus two refusals the command line does not make.  When an imported version that was never activated holds exactly what this plan
    would import, it is named, so a repeat does not import a second copy.  A draft that changes more than roles is refused, because the Admin job qualifies only a version
    that adds roles.  A stale imported version (other roles, or a configuration changed since) never blocks a new plan."""
    from . import fleet_requalify as fr
    plan = build(settings, endpoint_id=endpoint_id, roles=roles, reason=reason)
    at_workstation = ("run the same change at the workstation: forgecommand setup endpoint add-roles " + endpoint_id + " " + " ".join(f"--role {role}" for role in plan["roles_added"])
                      + " --plan")
    active, _versions, _active_id = active_fleet(Path(settings.database))
    if (active is not None and fr.is_assistant_payload(active)) or fr.is_assistant_payload(plan["_envelope"]["payload"]):
        raise _no("ASSISTANT_FLEET", "This Fleet has an assistant endpoint.",
                  "The Admin page's qualification job does not qualify assistant endpoints, so the new version would be imported but never qualified here.", at_workstation)
    pending = same_pending_version(settings, plan["_envelope"]["payload"])
    if pending is not None:
        fleet_id, problem = pending
        why = "Adding them again would import a second copy instead of qualifying that one."
        if problem is None:
            raise _no("PENDING", f"Fleet {fleet_id} is already imported and not active, and it adds these same roles to the active Fleet.", why,
                      f"start its qualification with Qualify version {fleet_id} on the Admin page.")
        raise _no("PENDING", f"Fleet {fleet_id} is already imported and not active, and it adds these same roles to the active Fleet.",
                  f"{why} Its qualification cannot start right now: {problem}", f"fix that. {qualify_appears(fleet_id)}.")
    if active is None or roles_only_difference(active, plan["_envelope"]["payload"]) is None:
        raise _no("NOT_ROLES_ONLY", f"The new Fleet version {plan['fleet_id']} would change more than roles (for example a server's capability tier or address).",
                  "The Admin page qualifies only a version that adds roles to the active Fleet.", at_workstation)
    return plan


CLI_AGAIN = "run the same add-roles command again with --plan"
PAGE_AGAIN = "make a new preview of the same roles on the Admin page and confirm it"


def confirm(settings: Settings, plan: dict[str, Any], digest: str, *, actor: str, reason: str, controller: Any = None, before_write: Any = None,
            again: str = CLI_AGAIN) -> dict[str, Any]:
    """Take the steps a plan showed: check the digest, write the roles into the configuration when needed, draft again, check it is the planned version, and import it.

    ``before_write`` runs after the digest check and before the first write, so a caller can refuse everything it can refuse first.  ``controller`` imports the version
    (the running controller on the Admin page; a new one from the root on the command line).  A failure after the configuration write says what was already written, and
    ``again`` is the step that retries it (the command on the command line, a new preview on the Admin page)."""
    if digest != plan["digest"]:
        raise _no("CHANGED", "That digest is not this command's digest.", "The configuration, the active Fleet, the roles or something that was checked is not what the plan described.",
                  "make a new plan with --plan and read it again.")
    if before_write is not None:
        before_write()
    done: dict[str, Any] = {}
    if plan["config_plan"] is not None:
        done = ser.apply(settings, plan["config_plan"], actor=actor)
    changed = (f"the configuration now lists {', '.join(plan['roles_added'])} for {plan['endpoint_id']} (backup: {done['backup']})" if done
               else "the configuration was not changed")
    root = Path(settings.root)
    try:
        from .controller import Controller
        from .environment_contracts import FleetManifest
        envelope = _draft(Settings.from_root(root), next_version(Settings.from_root(root)) or {})
        if envelope["payload_sha256"] != plan["_envelope"]["payload_sha256"] or envelope["object_id"] != plan["fleet_id"]:
            raise ConfigurationError("the Fleet version drafted now differs from the one the plan showed")
        (controller if controller is not None else Controller.from_root(root)).import_fleet_manifest(FleetManifest.from_object(envelope), actor=actor, reason=reason)
    except (ConductorError, OSError, ValueError, KeyError, TypeError) as exc:
        raise mc.refuse(f"{se.CODE}_IMPORT", f"The new Fleet version {plan['fleet_id']} was not imported ({oc.bounded_words(exc, 300)}).",
                        f"What was already done: {changed}. The active Fleet is unchanged and no Fleet id was used.",
                        f"fix the cause above, then {again}; it keeps what is already written.") from None
    return {"done": done, "changed": changed}


def _steps(plan: dict[str, Any]) -> list[str]:
    roles = ", ".join(plan["roles_added"])
    return [(f"add {roles} to the roles of {plan['endpoint_id']} in the configuration (a backup is kept)" if plan["config_change"]
             else f"the configuration already lists {roles} for {plan['endpoint_id']}, so it is not changed"),
            f"draft and import Fleet {plan['fleet_id']} (a new version of {plan['active_fleet_id']}, deployment profile {plan['deployment_profile_id']})",
            f"qualify Fleet {plan['fleet_id']}, then ask before activating it; {plan['active_fleet_id']} stays active until then"]


def add_parser(endpoint_sub: Any) -> None:
    parser = endpoint_sub.add_parser("add-roles", help="add roles to one model server after setup: new Fleet version, qualification, then a question before activating (plan, then confirm)",
                                     description="Adds the given roles to one model server. The server keeps its other roles. The confirmed command adds the roles to the configuration, "
                                                 "imports a new version of the active Fleet under the next free id, qualifies it and asks before activating it.")
    parser.add_argument("endpoint_id", metavar="ENDPOINT_ID", help="the configured model server (see: forgecommand setup endpoint list)")
    parser.add_argument("--role", action="append", default=None, metavar="ROLE", help="a role to add, repeatable; roles the server has are kept (one of: " + ", ".join(ser.KNOWN_ROLES) + ")")
    parser.add_argument("--reason", help="why, recorded beside the backup and the Fleet import")
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the steps, what was checked and the digest that confirms them, then stop; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="take the steps the plan showed; refused if anything checked differs from the plan")


def _qualify_steps(plan: dict[str, Any], root: str, actor: str, reason: str, now: bool) -> list[str]:
    """What happens next: the qualification starts at once (``now``), or the exact commands that qualify the new version."""
    settings = Settings.from_root(Path(root))
    commands = [oc.qualification_run_command(settings, item, plan["fleet_id"], actor=actor, reason=reason) for item in plan["endpoint_ids"]]
    if now:
        return [f"The qualification of Fleet {plan['fleet_id']} starts now; it asks before activating. If it stops, run it again with: {commands[0]}"]
    if len(commands) == 1:
        return [f"Qualify it from a terminal; it asks before activating: {commands[0]}"]
    return [f"Qualify every server of Fleet {plan['fleet_id']}, one after another; the run that completes the Fleet asks before activating: " + " ; ".join(commands)]


def _qualify_now(plan: dict[str, Any], root: str, actor: str, reason: str) -> int:
    """``qualification run --activate`` for the one server of the new version, in this process; it prints its own result and asks before activating."""
    from . import cli
    args = argparse.Namespace(root=root, endpoint=plan["endpoint_id"], fleet_id=plan["fleet_id"], actor=actor, reason=reason, kind=qs.KIND, ttl_days=30, service_unit=None,
                              system_service=False, roles=None, actor_label=None, telemetry_machine=None, machine_service=None, container=None, activate=True, all_roles=False,
                              progress_lines=False)
    return cli.run_qualification(args)


def run(args: argparse.Namespace, settings: Settings, confirm_digest: str | None) -> int:
    from . import cli
    root = str(settings.root)
    plan = build(settings, endpoint_id=args.endpoint_id, roles=args.role, reason=args.reason, root=root)
    base = {"endpoint_id": plan["endpoint_id"], "roles_added": plan["roles_added"], "roles_in_new_version": plan["roles_in_new_version"], "new_fleet_id": plan["fleet_id"],
            "active_fleet_id": plan["active_fleet_id"], "deployment_profile_id": plan["deployment_profile_id"], "checked": plan["checked"], "steps": _steps(plan), "qualification": WHOLE_VERSION}
    if confirm_digest is None:
        command = (f"forgecommand --root {root} setup endpoint add-roles {args.endpoint_id} " + " ".join(f"--role {role}" for role in plan["roles_added"])
                   + (f" --reason {shlex.quote(args.reason)}" if args.reason else ""))
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To take these steps run: {command} --confirm {plan['digest']}"]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    from .intents import recorded_local_actor
    actor = recorded_local_actor(Path(settings.database).parent)
    reason = args.reason or f"Added {', '.join(plan['roles_added'])} to {plan['endpoint_id']}"
    written = confirm(settings, plan, confirm_digest, actor=actor, reason=reason)
    done, changed = written["done"], written["changed"]
    from .qualification_run import interactive_terminal
    now = len(plan["endpoint_ids"]) == 1 and interactive_terminal()
    cli.emit({"status": "IMPORTED", **base, **done, "changed": [changed, f"Fleet {plan['fleet_id']} is imported and not active; {plan['active_fleet_id']} stays active until you confirm the activation"],
              "next": _qualify_steps(plan, root, actor, reason, now)})
    return _qualify_now(plan, root, actor, reason) if now else cli.EXIT_OK
