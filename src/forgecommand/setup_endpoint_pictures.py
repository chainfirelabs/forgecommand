"""``setup endpoint pictures SERVER --on|--off [--max-pictures N]``: mark a model server on this machine as reading pictures (``accepts_images``), or turn that off, without editing ``controller.json``.

* ``--on`` needs the ``vision`` role in the entry's ``model_roles`` (the picture check is qualified like any other role) and a server on this machine; a server elsewhere is refused
  here, before the configuration's own check.  ``--max-pictures N`` (1 to ``MAX_ENDPOINT_PICTURES``) goes with ``--on``; without it the entry keeps its value.
* ``--off`` removes ``accepts_images`` and keeps the ``vision`` role and ``max_pictures``.
* The Fleet manifest does not carry ``accepts_images``, and it is not part of the qualified identity, so no new qualification is needed for the change itself.  One thing does change
  when it is on: a verdict counts only at the address the Fleet recorded (``qualification_gate.endpoint_identity_matches``), so turning it on is refused while the active Fleet
  recorded the server at another address.  The plan says, with the next command, when the active Fleet has no ``vision`` role for the server yet.
* The write is ``setup_endpoint.apply``'s own backup, record, atomic replace and load check (the same path as ``setup endpoint roles``).
"""
from __future__ import annotations

import argparse
import json
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import model_change as mc
from . import setup_endpoint as se
from .setup_endpoint import _canonical, _sha
from .setup_endpoint import _no as _endpoint_no
from .config import MAX_ENDPOINT_PICTURES, Settings
from .errors import ConfigurationError
from .inference_policy import LOOPBACK_HOSTS

RECORD_PICTURES = "endpoint-pictures"
ACTION = "setup endpoint pictures"
RELOAD_NOTE = "The running controller reads config/controller.json again before it starts new work, once no worker is running."


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return _endpoint_no(code, what, why, nxt)


def _fc(root: str | None) -> str:
    return f"forgecommand --root {root}" if root else "forgecommand"


def _host(url: Any) -> str:
    from .setup_endpoint_network import _canon
    try:
        host = urlsplit(str(url)).hostname
    except ValueError:
        return ""
    return _canon(host) if host else ""


def _fleet_entry(settings: Settings, endpoint_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """(the active Fleet as ``next_version`` gives it, or None; this server's entry in it, or None).  Reads only."""
    from . import setup_endpoint_add_roles as sar
    try:
        fleet = sar.next_version(settings)
    except mc.ModelChangeRefusal:
        return None, None
    if fleet is None:
        return None, None
    return fleet, next((item for item in fleet["payload"]["endpoints"] if item.get("endpoint_id") == endpoint_id), None)


def _fleet_words(fleet: dict[str, Any] | None, in_fleet: dict[str, Any] | None, endpoint_id: str, on: bool, root: str | None) -> list[str]:
    if not on:
        return [f"Pictures are no longer sent to {endpoint_id}. The vision role stays, and the active Fleet is not changed, so no new qualification is needed."]
    if fleet is None:
        return ["No Fleet is active yet, so no picture is sent until the vision role passes its check. Finish guided setup with forgecommand setup wizard; it checks every role the server has."]
    if in_fleet is not None and "vision" in (in_fleet.get("roles") or []):
        return [f"No new qualification is needed. The active Fleet {fleet['active_fleet_id']} already has the vision role for {endpoint_id} at this address, and this setting is not part of what "
                f"the Fleet records. Pictures go to {endpoint_id} once its picture check has passed; forgecommand fleet status shows whether it has."]
    return [f"The active Fleet {fleet['active_fleet_id']} does not have the vision role for {endpoint_id}, so no picture is sent to it yet. "
            f"Next: {_fc(root)} setup endpoint add-roles {endpoint_id} --role vision --plan. It qualifies a new Fleet version and asks before activating it."]


def build(settings: Settings, *, endpoint_id: str, on: bool, max_pictures: int | None, reason: str | None, root: str | None = None) -> dict[str, Any]:
    """The plan: pure reads, no write.  Refuses, with what/why/next, when the change is not safe or not a change.  ``root`` is the controller root the next commands name (the Admin page passes none)."""
    if not se.ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id shown by: forgecommand setup endpoint list.")
    if max_pictures is not None and not on:
        raise _no("MAX_PICTURES", "--max-pictures goes with --on.", "It is how many pictures one request may carry to the server, and a server with pictures off is sent none.", "leave out --max-pictures, or use --on.")
    if max_pictures is not None and (isinstance(max_pictures, bool) or not isinstance(max_pictures, int) or not 1 <= max_pictures <= MAX_ENDPOINT_PICTURES):
        raise _no("MAX_PICTURES", f"--max-pictures must be a whole number from 1 to {MAX_ENDPOINT_PICTURES}.", "It is how many pictures one request may carry to the server.",
                  f"give a number from 1 to {MAX_ENDPOINT_PICTURES}, or leave it out to keep the current one.")
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    pool = body.get("inference_endpoints")
    items = pool.get("endpoints") if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list) else []
    entries = [item for item in items if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id]
    if len(entries) != 1:
        raise _no("NOT_FOUND", f"No model server called {endpoint_id!r} is configured." if not entries else f"{endpoint_id!r} is declared more than once.",
                  "Only a single, configured server can have pictures turned on or off.", "check the id with: forgecommand setup endpoint list.")
    entry = entries[0]
    if entry.get("retired") is True:
        raise _no("RETIRED", f"The model server {endpoint_id!r} is retired.", "Nothing chooses a retired server, so its picture setting is not changed.", "use a server that is not retired (see: forgecommand setup endpoint list).")
    was_on = entry.get("accepts_images") is True
    count_before = entry.get("max_pictures", 1)
    count_after = (max_pictures if max_pictures is not None else count_before) if on else count_before
    if was_on == on and count_after == count_before:
        raise _no("UNCHANGED", f"{endpoint_id!r} already reads pictures, up to {count_before} per request." if on else f"{endpoint_id!r} does not read pictures.",
                  "Nothing needs to change.", "nothing to do." if not on else "nothing to do; give a different --max-pictures to change the count.")
    roles = [str(role) for role in entry.get("model_roles")] if isinstance(entry.get("model_roles"), list) else []
    fleet, in_fleet = (None, None)
    if on:
        host = _host(entry.get("url"))
        if host not in LOOPBACK_HOSTS:
            raise _no("REMOTE", f"The model server {endpoint_id!r} is at {host or 'an address that cannot be read'}, which is not this machine.",
                      "Pictures are only sent to a model server on this machine, so this command does not turn them on for a server anywhere else.",
                      "use a model server on this machine (see: forgecommand setup endpoint list).")
        if "vision" not in roles:
            raise _no("VISION", f"{endpoint_id!r} does not have the vision role.", "A server is sent pictures only after its picture check (the vision role) has passed, so the role comes first.",
                      f"add the role with {_fc(root)} setup endpoint add-roles {endpoint_id} --role vision --plan, then run this again.")
        fleet, in_fleet = _fleet_entry(settings, endpoint_id)
        recorded = None if in_fleet is None else str(in_fleet.get("url", "")).rstrip("/")
        if recorded is not None and recorded != str(entry.get("url", "")).rstrip("/"):
            raise _no("FLEET_ADDRESS", f"The active Fleet checked {endpoint_id!r} at {recorded}, and it is now at {entry.get('url')}.",
                      "With pictures on, a server's checks count only at the address where they were run, so all work on this server would stop until a new Fleet version is qualified.",
                      "put the server back at that address, or qualify a new Fleet version at the new address (forgecommand setup wizard), then run this again.")
    new_body = json.loads(before.decode("utf-8"))
    for item in new_body["inference_endpoints"]["endpoints"]:
        if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id:
            if on:
                item["accepts_images"] = True
                if max_pictures is not None:
                    item["max_pictures"] = max_pictures
            else:
                item.pop("accepts_images", None)
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "keep the setting as it is, or report this message.") from None
    checked = ["the server exists once and is not retired"]
    if on:
        checked += ["the server is on this machine", "the server has the vision role",
                    "no active Fleet yet" if fleet is None else ("the active Fleet recorded the server at this address" if in_fleet is not None else "the server is not in the active Fleet")]
    checked.append("the configuration that would be written loads")
    changed = {f"inference_endpoints.endpoints[{endpoint_id}].accepts_images": {"before": was_on, "after": on}}
    if count_after != count_before:
        changed[f"inference_endpoints.endpoints[{endpoint_id}].max_pictures"] = {"before": count_before, "after": count_after}
    inputs = {"endpoint_id": endpoint_id, "accepts_images": on, "max_pictures": count_after, "reason": reason, "checked": checked}
    digest = _sha(_canonical({"action": "pictures", "before_sha256": _sha(before), "after_sha256": _sha(after), "inputs": inputs}))
    return {"endpoint_id": endpoint_id, "accepts_images_before": was_on, "accepts_images_after": on, "max_pictures_before": count_before, "max_pictures_after": count_after,
            "checked": checked, "changed_keys": changed, "fleet": _fleet_words(fleet, in_fleet, endpoint_id, on, root), "before_sha256": _sha(before), "after_sha256": _sha(after),
            "inputs": inputs, "digest": digest, "_after": after, "_before": before}


def _holds(settings: Settings, endpoint_id: str, on: bool, count: int) -> None:
    found = [item for item in settings.inference_endpoints if item.endpoint_id == endpoint_id]
    if len(found) != 1 or found[0].accepts_images is not on or found[0].max_pictures != count:
        raise ConfigurationError(f"the endpoint {endpoint_id} does not have the picture setting the plan described")


def apply(settings: Settings, plan: dict[str, Any], *, actor: str) -> dict[str, Any]:
    return se.apply(settings, plan, actor=actor, action=ACTION, record_directory=RECORD_PICTURES,
                    check=lambda loaded: _holds(loaded, plan["endpoint_id"], plan["accepts_images_after"], plan["max_pictures_after"]))


def add_parser(endpoint_sub: Any) -> None:
    pictures = endpoint_sub.add_parser("pictures", help="turn picture input on or off for one model server on this machine (plan, then confirm)",
                                       description="Sets accepts_images for one configured model server in controller.json. Turning it on needs the vision role and a server on this machine; "
                                                   "turning it off keeps the vision role. A server is sent pictures only once its picture check has passed in the active Fleet.")
    pictures.add_argument("endpoint_id", metavar="ENDPOINT_ID", help="the configured model server (see: forgecommand setup endpoint list)")
    switch = pictures.add_mutually_exclusive_group(required=True)
    switch.add_argument("--on", action="store_true", help="send pictures to this server once its picture check has passed")
    switch.add_argument("--off", action="store_true", help="stop sending pictures to this server; the vision role stays")
    pictures.add_argument("--max-pictures", type=int, default=None, metavar="N", help=f"with --on: the most pictures one request may carry, 1 to {MAX_ENDPOINT_PICTURES} (the current value is kept when left out)")
    pictures.add_argument("--reason", help="why, recorded beside the backup")
    choice = pictures.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the exact change, what was checked and the digest that confirms it, then stop; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file or anything checked differs from the plan")


def run(args: argparse.Namespace, settings: Settings, confirm: str | None) -> int:
    from . import cli
    from .cli import _root
    root = str(_root(args.root))
    plan = build(settings, endpoint_id=args.endpoint_id, on=bool(args.on), max_pictures=args.max_pictures, reason=args.reason, root=root)
    base = {key: plan[key] for key in ("endpoint_id", "accepts_images_before", "accepts_images_after", "max_pictures_before", "max_pictures_after", "checked", "before_sha256", "after_sha256")}
    if confirm is None:
        flags = ("--on" + (f" --max-pictures {args.max_pictures}" if args.max_pictures is not None else "")) if args.on else "--off"
        command = f"forgecommand --root {root} setup endpoint pictures {args.endpoint_id} {flags}" + (f" --reason {shlex.quote(args.reason)}" if args.reason else "")
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make this change run: {command} --confirm {plan['digest']}", *plan["fleet"]]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("CHANGED", "That digest is not this change's digest.", "The file, the server or something that was checked is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
    from .intents import recorded_local_actor
    done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
    cli.emit({"status": "PICTURES_CHANGED", **base, **done, "next": [RELOAD_NOTE, *plan["fleet"]]})
    return cli.EXIT_OK
