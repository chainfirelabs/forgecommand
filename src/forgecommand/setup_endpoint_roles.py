"""``setup endpoint roles SERVER --role R [--role R ...]`` (FC-ENDPOINT-ROLES): replace the roles of an existing model server without editing ``controller.json``.

* The ``--role`` values are the COMPLETE new set (``model_roles``), each one a role the qualification suite can test, stored once each in a fixed order.  Nothing else in the entry changes.
* Refused (what / why / next): a bad id; a server that is not found, declared twice or retired; an unchanged set; a role taken away that no other server holds (unless the entry is
  ``optional``); ``accepts_images`` without ``vision``; and a Fleet requalification job that has not finished and names the endpoint (read-only, same rule as ``remove``).
* The ACTIVE FLEET IS NOT CHANGED.  The Fleet manifest carries its own copy of each endpoint's roles; dispatch and requalification read that copy, so work keeps using the active
  Fleet's roles until a new Fleet version is drafted, imported, qualified and activated.  A role that is added is not used until it is qualified.
* The write is ``setup_endpoint.apply``'s own backup, record, atomic replace and load check, with a check that the loaded entry has exactly the new roles.
"""
from __future__ import annotations

import argparse
import json
import shlex
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any

from . import model_change as mc
from . import setup_endpoint as se
from . import setup_endpoint_remove as sr
from .config import Settings
from .errors import ConfigurationError
from . import qualification_suite as qs

RECORD_ROLES = "endpoint-roles"
# Every role the qualification suite can test on an endpoint (``qualification_suite.version_has_role``): the worker case roles, the job roles, ``answer`` and ``vision``.
# The order keeps ``setup endpoint add``'s ROLE_ORDER as a subsequence, so a set that command wrote is stored the same way here.
KNOWN_ROLES = (*qs.KNOWN_ROLES, *qs.JOB_ROLES, qs.ANSWER_ROLE, qs.VISION_ROLE)
_JOB = ("fleet_requalify_jobs", "endpoints_json")


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return se._no(code, what, why, nxt)


def new_roles(given: list[str] | None) -> list[str]:
    """The de-duplicated set in ``KNOWN_ROLES`` order; no role, or an unknown one, is refused in plain words."""
    wanted = [str(role).strip() for role in (given or [])]
    if not wanted:
        raise _no("ROLE", "No role was given.", "--role is the complete new set of roles for the server, so at least one is needed.", "add --role ROLE (repeat it), choosing from: " + ", ".join(KNOWN_ROLES) + ".")
    unknown = [role for role in wanted if role not in KNOWN_ROLES]
    if unknown:
        raise _no("ROLE", f"{unknown[0][:60]!r} is not a role this command can declare.", "A role is what the server is qualified for; only the qualification suite's roles can be tested.", "use one of: " + ", ".join(KNOWN_ROLES) + ".")
    return [role for role in KNOWN_ROLES if role in wanted]


def _unfinished_jobs(database: Path, endpoint_id: str) -> int | None:
    """Count of Fleet requalification jobs that have not finished and name the endpoint (read-only); ``None`` when no database exists yet."""
    try:
        status = database.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _no("UNKNOWN", f"The controller database {database} could not be examined ({type(exc).__name__}).", "Whether a Fleet requalification is using this server cannot be told.", "fix the permissions on the state folder, then run this again.") from None
    if not stat.S_ISREG(status.st_mode):
        raise _no("UNKNOWN", f"The controller database {database} is not an ordinary file.", "Whether a Fleet requalification is using this server cannot be told.", "check the state folder, then run this again.")
    table, column = _JOB
    try:
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=5)) as connection:
            connection.execute("PRAGMA query_only=ON")
            if not connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                return 0
            return int(connection.execute(f"SELECT count(*) FROM {sr._quote(table)} WHERE instr({sr._quote(column)}, ?)>0 AND ({sr.LIVE_WHERE[_JOB]})", (json.dumps(endpoint_id),)).fetchone()[0])
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise _no("UNKNOWN", f"The controller database {database} could not be read ({type(exc).__name__}).", "Whether a Fleet requalification is using this server cannot be told.",
                  "stop whatever is writing it or repair it (forgecommand doctor), then run this again.") from None


unfinished_jobs = _unfinished_jobs      # (R22-ADD-ROLES: add-roles makes the same check)


def build(settings: Settings, *, endpoint_id: str, roles: list[str] | None, reason: str | None) -> dict[str, Any]:
    """The plan: pure reads, no write.  Refuses, with what/why/next, when the change is not safe or not a change."""
    if not se.ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id shown by: forgecommand setup endpoint list.")
    wanted = new_roles(roles)
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    pool = body.get("inference_endpoints")
    items = pool.get("endpoints") if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list) else []
    entries = [item for item in items if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id]
    if len(entries) != 1:
        raise _no("NOT_FOUND", f"No model server called {endpoint_id!r} is configured." if not entries else f"{endpoint_id!r} is declared more than once.",
                  "Only a single, configured endpoint can have its roles changed.", "check the id with: forgecommand setup endpoint list.")
    entry = entries[0]
    if entry.get("retired") is True:
        raise _no("RETIRED", f"The model server {endpoint_id!r} is retired.", "A retired server is kept only so stored records resolve; nothing chooses it, so its roles are not changed.", "use a server that is not retired (see: forgecommand setup endpoint list).")
    current = [str(role) for role in entry.get("model_roles")] if isinstance(entry.get("model_roles"), list) else []
    if set(current) == set(wanted):
        raise _no("UNCHANGED", f"{endpoint_id!r} already has exactly these roles: {', '.join(wanted)}.", "Nothing needs to change.", "nothing to do; to change the roles give a different --role set.")
    added = [role for role in wanted if role not in current]
    removed = [role for role in current if role not in wanted]
    others = [item for item in items if item is not entry and isinstance(item, dict) and item.get("retired") is not True]
    sole = [role for role in removed if not any(role in (o.get("model_roles") or []) for o in others)]
    if sole and entry.get("optional") is not True:
        raise _no("ROLE", f"{endpoint_id!r} is the only model server for the role {', '.join(sole)}.", "Other work depends on that role, and taking it away would leave it unserved.",
                  "add another server for that role first (forgecommand setup endpoint add), or keep the role in --role.")
    if entry.get("accepts_images") is True and "vision" not in wanted:
        raise _no("VISION", f"{endpoint_id!r} accepts pictures (accepts_images), so its roles must include vision.", "The picture check is qualified like any other role before the server is sent a picture.",
                  "add --role vision to the set, or switch picture input off first.")
    unfinished = _unfinished_jobs(Path(settings.database), endpoint_id)
    if unfinished:
        raise _no("DB_REF", f"A Fleet requalification that has not finished names {endpoint_id!r} ({unfinished} job{'s' if unfinished != 1 else ''}).", "Changing the roles while the Fleet is being requalified would make the qualification test a different set than the configuration.",
                  "wait for the requalification to finish (or stop it), then run this again.")
    new_body = json.loads(before.decode("utf-8"))
    for item in new_body["inference_endpoints"]["endpoints"]:
        if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id:
            item["model_roles"] = list(wanted)
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "keep the roles as they are, or report this message.") from None
    checked = ["the server exists once and is not retired",
               "every role taken away is also held by another server" if removed and not sole else ("a role taken away has no other server, but the entry is marked optional" if sole else "no role is taken away"),
               "pictures are not switched on, or vision is in the new set",
               "no unfinished Fleet requalification names it" if unfinished is not None else "no controller database exists yet (it was never initialized), so no Fleet requalification can name it"]
    changed = {f"inference_endpoints.endpoints[{endpoint_id}].model_roles": {"before": current, "after": wanted}}
    inputs = {"endpoint_id": endpoint_id, "roles": wanted, "reason": reason, "checked": checked}
    digest = se._sha(se._canonical({"action": "roles", "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs}))
    return {"endpoint_id": endpoint_id, "roles_before": current, "roles_after": wanted, "roles_added": added, "roles_removed": removed, "checked": checked, "changed_keys": changed,
            "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs, "digest": digest, "_after": after, "_before": before}


def _has_roles(settings: Settings, endpoint_id: str, roles: list[str]) -> None:
    found = [item for item in settings.inference_endpoints if item.endpoint_id == endpoint_id]
    if len(found) != 1 or list(found[0].model_roles) != roles:
        raise ConfigurationError(f"the endpoint {endpoint_id} does not have exactly the roles {', '.join(roles)} in the configuration")


def apply(settings: Settings, plan: dict[str, Any], *, actor: str) -> dict[str, Any]:
    return se.apply(settings, plan, actor=actor, action="setup endpoint roles", record_directory=RECORD_ROLES, check=lambda loaded: _has_roles(loaded, plan["endpoint_id"], plan["roles_after"]))


def _fleet_next(settings: Settings, endpoint_id: str, root: str, roles_after: list[str]) -> list[str]:
    """R22-ADD-ROLES: the next steps with real values: the next free Fleet id, the deployment profile and the add-roles command for the roles the active Fleet lacks."""
    from . import setup_endpoint_add_roles as sar
    first = ("The active Fleet is not changed. The Fleet manifest holds its own copy of each server's roles, and work is still dispatched by the active Fleet's roles; "
             "an added role is not used until it is qualified.")
    try:
        fleet = sar.next_version(settings)
    except mc.ModelChangeRefusal:
        fleet = None
    if fleet is None:
        return [first, "No Fleet is active yet, so there is no Fleet version to add the roles to. Finish guided setup with forgecommand setup wizard; it qualifies every role the server has."]
    in_fleet = next((item for item in fleet["payload"]["endpoints"] if item["endpoint_id"] == endpoint_id), None)
    missing = [role for role in roles_after if in_fleet is None or role not in in_fleet["roles"]]
    if not missing:
        return [first]
    command = f"forgecommand --root {root} setup endpoint add-roles {endpoint_id} " + " ".join(f"--role {role}" for role in missing) + " --plan"
    return [first, f"To use {', '.join(missing)}: run {command}. It imports Fleet {fleet['fleet_id']} (a new version of {fleet['active_fleet_id']}, deployment profile "
                   f"{fleet['deployment_profile_id']}), qualifies it and asks before activating it."]


def _tier_notes(settings: Settings, endpoint_id: str, root: str, roles_after: list[str]) -> tuple[list[str], list[str]]:
    """``(warnings, next steps)`` for the roles in the new set, added or already there, whose work needs a higher tier than the server has (the change is still
    allowed).  The next step ends with the tier command for this controller, so it can be copied and run as it is."""
    from . import setup_endpoint_add_roles as sar
    try:
        tier = settings.endpoint(endpoint_id).capability_tier
    except ConfigurationError:
        return [], []
    short = sar.tier_shortfalls(tier, roles_after)
    if not short:
        return [], []
    command = sar.tier_command(endpoint_id, sar.highest_tier(short), root)
    step = (f"{endpoint_id} has capability tier {tier}, too low for {sar.short_words(short)}. If it can do that work, raise the tier after the role change "
            f"and before any add-roles step. This command shows the tier change and how to confirm it: {command}")
    return [sar.tier_words(endpoint_id, tier, short, root)], [step]


def _repair_wait(settings: Settings, endpoint_id: str, root: str) -> str:
    """The repair-task sentence when no configured model server's tier is high enough for repair tasks, else an empty string."""
    from . import setup_endpoint_add_roles as sar
    if all(sar.tier_shortfalls(item.capability_tier, ["bounded_repair"]) for item in settings.inference_endpoints):
        return sar.repair_wait_words(endpoint_id, root)
    return ""


def add_parser(endpoint_sub: Any) -> None:
    roles = endpoint_sub.add_parser("roles", help="replace the job roles of one existing model server (plan, then confirm; the active Fleet is not changed)",
                                    description="Replaces model_roles of one configured endpoint in controller.json with exactly the roles given. Nothing else in the entry changes. The active Fleet keeps its own copy of the roles "
                                                "until a new Fleet version is drafted, imported and qualified; a role that is added is not used until it is qualified.")
    roles.add_argument("endpoint_id", metavar="ENDPOINT_ID", help="the configured model server (see: forgecommand setup endpoint list)")
    roles.add_argument("--role", action="append", default=None, metavar="ROLE", help="a role the server should have, repeatable; the complete new set, not additions (one of: " + ", ".join(KNOWN_ROLES) + ")")
    roles.add_argument("--reason", help="why, recorded beside the backup")
    choice = roles.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the exact change, what was checked and the digest that confirms it, then stop; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file or anything checked differs from the plan")


def run(args: argparse.Namespace, settings: Settings, confirm: str | None) -> int:
    from . import cli
    plan = build(settings, endpoint_id=args.endpoint_id, roles=args.role, reason=args.reason)
    root = str(cli._root(args.root))
    base = {"endpoint_id": plan["endpoint_id"], "roles_before": plan["roles_before"], "roles_after": plan["roles_after"], "roles_added": plan["roles_added"], "roles_removed": plan["roles_removed"],
            "checked": plan["checked"], "before_sha256": plan["before_sha256"], "after_sha256": plan["after_sha256"]}      # (the roles are shown once: roles_before and roles_after)
    warnings, tier_step = _tier_notes(settings, args.endpoint_id, root, plan["roles_after"])
    if warnings:
        base["warnings"] = warnings
    repair = _repair_wait(settings, args.endpoint_id, root)
    if repair:
        base["repair_tasks"] = repair
    fleet_steps = _fleet_next(settings, args.endpoint_id, root, plan["roles_after"])
    fleet_steps[1:1] = tier_step                      # before the add-roles command, which refuses a role above the tier
    if confirm is None:
        command = f"forgecommand --root {root} setup endpoint roles {args.endpoint_id} " + " ".join(f"--role {role}" for role in plan["roles_after"]) + (f" --reason {shlex.quote(args.reason)}" if args.reason else "")
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To change the roles run: {command} --confirm {plan['digest']}",
                                                                              *fleet_steps]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("CHANGED", "That digest is not this role change's digest.", "The file, the endpoint, the roles or something that was checked is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
    from .intents import recorded_local_actor
    done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
    cli.emit({"status": "ROLES_CHANGED", **base, **done, "next": ["The running controller reads config/controller.json again before it starts new work, once no worker is running.",
                                                                 *fleet_steps]})
    return cli.EXIT_OK
