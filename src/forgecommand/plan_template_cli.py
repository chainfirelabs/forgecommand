"""``forgecommand plan-template ...`` (FC-21.1, D-059): the pre-approved plan templates of automation principals at the workstation command line.

* ``plan-template list|show``: what the templates are and where each stands now (usable, revoked, expired, its confirmer lost approve, its group changed).  Reading changes nothing and starts nothing.
* ``plan-template set|revoke``: every change is **one intent** (``plan_template.set``, ``plan_template.revoke``) through the controller's one write door (preview, precondition digest, audit rows).
  The command line never writes the ledger itself.
* **Confirmation is a person's, or a digest's.**  In a terminal a change shows what it will do and asks y/N.  ``--plan`` shows the same and the precondition digest, then stops.
  ``--confirm DIGEST`` applies a plan non-interactively, only while the template, the principal and the target's members are exactly what the plan described.  Without a terminal and without
  ``--confirm`` a change is refused and nothing changes.  There is no ``--yes``: a digest protects against a change between the plan and the apply.
* No argument holds a secret: the paths, checks and description are plain text that is checked for secrets before anything is sent, and a template never holds an access token.
* A template only bounds what an automation principal may submit; it starts nothing and issues no token.  ``forgecommand token issue --kind automation --scope job:submit`` gives the principal its
  token, and the principal can use it only inside a confirmed, unexpired, unrevoked template.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

from . import plan_templates as pt
from .errors import ConductorError
from .render import terminal_safe

DIGEST = re.compile(r"^[0-9a-f]{64}$")
CODE = "PLAN_TEMPLATE"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _once(parser: argparse.ArgumentParser) -> None:
    """``--plan`` and ``--confirm``: how a change is confirmed without a person at a terminal."""
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--plan", action="store_true", help="show what the change would do and the digest that confirms it, then stop; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="apply a plan without asking: the digest `--plan` printed; refused if the template, the principal or the target's members are not what the plan described")


def add_parser(sub: Any) -> None:
    template = sub.add_parser("plan-template", help="pre-approved plan templates: the bounds within which an automation principal holding job:submit may submit work without a person confirming each plan (list, show, set, revoke)")
    template_sub = template.add_subparsers(dest="plan_template_command", required=True)
    template_sub.add_parser("list", help="list the plan templates (the newest version of each) and where each stands")
    show = template_sub.add_parser("show", help="show one template: its bounds, who confirmed it, its versions and where it stands now")
    show.add_argument("template_id", metavar="id", help="the template id (pt- and 16 characters; see `forgecommand plan-template list`)")
    setter = template_sub.add_parser("set", help="confirm a template (new, or the next version of --template): a person with the approve level decides once what the automation principal may submit")
    setter.add_argument("--template", metavar="ID", default=pt.NEW, help="the template to change (a new version); the default, new, makes a new template")
    setter.add_argument("--principal", required=True, help="the automation principal the template is for (forgecommand token issue --kind automation makes one)")
    target = setter.add_mutually_exclusive_group(required=True)
    target.add_argument("--repository", metavar="REPOSITORY", help="the one registered repository the template covers (forgecommand repo list)")
    target.add_argument("--group", metavar="GROUP", help="the one repository group the template covers (forgecommand groups list)")
    setter.add_argument("--risk-ceiling", required=True, choices=list(pt.RISKS), help="the highest risk a job may ask for")
    setter.add_argument("--write-scope", action="append", required=True, metavar="PATH", help="a path or pattern the work may change, relative to the repository root, for example docs/** (repeat; at most 50)")
    setter.add_argument("--check", action="append", default=[], metavar="COMMAND", help="a check every plan must run, as the sandbox runs it, for example 'python3 -m unittest discover -s tests' (repeat; none is allowed)")
    setter.add_argument("--max-tier", required=True, help="the highest capability tier a step may need: basic, standard or advanced")
    setter.add_argument("--max-tasks", required=True, type=int, help="the most tasks a plan may have (1 to 32)")
    setter.add_argument("--expires-at", required=True, metavar="WHEN", help="when the template ends: a date (2026-12-31, meaning 00:00 UTC) or a timestamp with a time zone (2026-12-31T00:00:00Z); at most 366 days away")
    setter.add_argument("--description", required=True, help="what the template is for, in plain words (at most 500 characters; no secrets)")
    _once(setter)
    revoke = template_sub.add_parser("revoke", help="revoke the newest version of a template, effective at once")
    revoke.add_argument("template_id", metavar="id", help="the template id to revoke (pt- and 16 characters; see `forgecommand plan-template list`)")
    revoke.add_argument("--reason", required=True, help="why (at most 500 characters)")
    _once(revoke)


# ================================================================================================================ running
def run(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.plan_template_command
    try:
        if verb in {"list", "show"}:
            return _read(args, cli, verb)
        return _change(args, cli, verb)
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _open(args: argparse.Namespace, verb: str, *, reading: bool) -> tuple[Any, Any]:
    from . import jobs_cli
    settings, database, _actor = jobs_cli._open(args, "plan-template", verb, reading=reading)
    return settings, database


# ================================================================================================================ reading
def _read(args: argparse.Namespace, cli: Any, verb: str) -> int:
    _settings, database = _open(args, verb, reading=True)
    store = pt.PlanTemplates(database)
    if verb == "list":
        cli.emit({"templates": store.list()})
        return 0
    if not pt.TEMPLATE_ID.fullmatch(args.template_id):
        return cli._refuse(f"{CODE}_REFUSED", f"{pt._shown(args.template_id)} is not a template id (a template id looks like pt- and 16 characters). See the templates with: forgecommand plan-template list")
    try:
        cli.emit({"template": store.show(args.template_id)})
    except pt.PlanTemplateError as exc:
        return cli._refuse(f"{CODE}_UNKNOWN", str(exc))
    return 0


# ================================================================================================================ changing
def _expires(value: str) -> str:
    """A date means 00:00 UTC of that day; anything else is checked by the specification's own validation."""
    return f"{value}T00:00:00Z" if _DATE.fullmatch(value.strip()) else value.strip()


def _spec(args: argparse.Namespace) -> dict[str, Any]:
    return {"principal_id": args.principal, "target": {"repository_id": args.repository} if args.repository else {"group_id": args.group}, "risk_ceiling": args.risk_ceiling,
            "write_scope": list(args.write_scope), "required_checks": list(args.check), "max_tier": args.max_tier, "max_tasks": args.max_tasks, "expires_at": _expires(args.expires_at),
            "description": args.description}


def _needs_terminal(verb: str) -> Exception:
    from . import cli
    return cli._CliRefusal(f"{CODE}_NEEDS_TERMINAL",
                           "Confirming or revoking a plan template is a decision for a person at a terminal, so it needs one, or a plan digest. Nothing was changed. "
                           f"Run `forgecommand plan-template {verb} ... --plan` to see the change and its digest, then run the same command with --confirm and that digest, or run it from a terminal.")


def _change(args: argparse.Namespace, cli: Any, verb: str) -> int:
    from .intents import IntentError, IntentPreconditionFailed, IntentService, local_principal
    from .qualification_run import _default_ask, _yes, interactive_terminal
    plan_only, confirm = bool(args.plan), args.confirm
    if confirm is not None and not DIGEST.fullmatch(confirm.strip().lower()):
        raise cli._CliRefusal(f"{CODE}_BAD_DIGEST", f"--confirm takes the digest that `forgecommand plan-template {verb} ... --plan` printed (64 letters and digits). Nothing was changed.")
    if not plan_only and confirm is None and not interactive_terminal():
        raise _needs_terminal(verb)
    if verb == "set":
        target = args.template
        if target != pt.NEW and not pt.TEMPLATE_ID.fullmatch(target):
            raise cli._CliRefusal(f"{CODE}_REFUSED", f"{pt._shown(target)} is not a template id. Use new for a new template, or an id from: forgecommand plan-template list. Nothing was changed.")
        intent_type, params = "plan_template.set", {"spec": _spec(args)}
    else:
        target = args.template_id
        if not pt.TEMPLATE_ID.fullmatch(target):
            raise cli._CliRefusal(f"{CODE}_REFUSED", f"{pt._shown(target)} is not a template id. See the templates with: forgecommand plan-template list. Nothing was changed.")
        intent_type, params = "plan_template.revoke", {"reason": args.reason}
    settings, database = _open(args, verb, reading=plan_only)
    state_dir = Path(settings.database).parent
    principal = local_principal(state_dir)
    service = IntentService(database, root=settings.root, holds_plans=False)
    try:
        shown = service.preview(principal, intent_type, target, params)
    except IntentError as exc:
        return cli._refuse(f"{CODE}_REFUSED", str(exc))
    except pt.PlanTemplateError as exc:
        return cli._refuse(f"{CODE}_REFUSED", str(exc))
    preview, digest = shown["preview"], shown["precondition_digest"]
    base = {"action": verb, "template": target, "title": preview["title"], "lines": list(preview["changes"]), "notes": list(preview["warnings"])}
    if preview["blocked"] == "Nothing would change.":
        cli.emit({"status": "UNCHANGED", "action": verb, "template": target, "notes": [f"Template {target} is already revoked."], "lines": []})
        return 0
    if preview["blocked"]:
        return cli._refuse(f"{CODE}_REFUSED", preview["blocked"])
    if plan_only:
        cli.emit({"status": "PLAN", **base, "precondition_digest": digest})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm is None:
        for line in [preview["title"], *preview["changes"], *preview["warnings"]]:
            print(terminal_safe(line), file=sys.stderr)
        if not _yes(_default_ask("Make this change? [y/N]")):
            cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."})
            return 0
    else:
        digest = confirm.strip().lower()
    try:
        result = cli._submit_local(service, state_dir, intent_type, target, params, precondition=digest)
    except IntentPreconditionFailed:
        return cli._refuse(f"{CODE}_PLAN_STALE", "The template, the principal or the target's members are not what that plan described (something changed since, or this is a different command), "
                           "so nothing was changed. Make a new plan with `forgecommand plan-template " + verb + " ... --plan`.")
    except ConductorError as exc:      # (an intent the controller refused or could not complete: its own plain words)
        return cli._refuse(f"{CODE}_REFUSED", str(exc))
    if verb == "revoke":
        cli.emit({"status": "UNCHANGED" if result.get("already_revoked") else "REVOKED", **base, **{key: result[key] for key in ("template_id", "version", "message") if key in result}})
        return 0
    cli.emit({"status": "CONFIRMED", **base, **{key: result[key] for key in ("template_id", "version", "spec_sha256", "expires_at", "message") if key in result}})
    return 0
