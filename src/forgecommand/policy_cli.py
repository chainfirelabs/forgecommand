"""``forgecommand policy set|import|export|history``, ``forgecommand limits ...`` and ``forgecommand groups ...`` (Stage 17b.3a, D-028, D-041).

The workstation side of the Admin page's Groups, Policies and Limits.  They run the **same service layer** as the page (``policy_admin``, ``groups``), so a command and a page
button cannot disagree about what a change does or what it weakens.  What only the workstation may do is done here and nowhere else: granting push, merge, self-deployment or public
sync, changing the commands the controller runs as checks (``policy set check`` or ``policy import``), turning off human approval for high-risk work, and creating or assigning a profile that
does any of those.

Every change is shown, with every rule it weakens, and asked y/N (``--yes`` in a script).  Nothing here goes through the network or starts a worker.  ``policy export`` writes a
document in the file format that ``policy import`` and ``config/`` use; ``policy import`` shows the differences first and refuses an invalid file.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from . import policy_rules
from .errors import ConductorError
from .groups import GroupActions, Groups, GroupError
from .policy_admin import GROUP_PREFIX, POLICY_OPS, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError
from .profiles import QUALIFICATION_KINDS, VERIFICATION_DEPTHS
from .review_policy import MODE_STRICTNESS
from .policy_store import CAPACITY, DOCUMENT_KEYS, POLICIES, RETRY, PolicyOutdated, PolicyStore, PolicyStoreError

DEFAULT_REASON = "changed at the workstation command line"


def _open(args: argparse.Namespace, group: str, verb: str, *, reading: bool) -> tuple[Any, Any, str]:
    from . import jobs_cli
    settings, database, actor = jobs_cli._open(args, group, verb, reading=reading)
    if not reading:
        PolicyStore(database).import_first_start(settings)         # (an upgraded install that was never started has nothing imported yet)
    return settings, database, actor or "workstation"


def _admin(settings: Any, database: Any) -> PolicyAdmin:
    return PolicyAdmin(database, groups=Groups(database), protected_profiles=lambda: {str(settings.workspace_policy_profile)})


def _declined() -> dict[str, Any]:
    return {"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."}


def _read_file(path: str) -> Any:
    from . import cli
    try:
        text = Path(path).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        raise cli._CliRefusal("POLICY_REFUSED", f"{path[:120]!r} could not be read ({exc.strerror or type(exc).__name__}). Nothing was changed.") from exc
    try:
        return json.loads(text)
    except ValueError as exc:
        raise cli._CliRefusal("POLICY_REFUSED", f"{path[:120]!r} is not valid JSON ({exc}). Nothing was changed.") from exc


def _head_for(admin: PolicyAdmin, op: str, params: dict[str, Any]) -> int:
    key = POLICIES if op in POLICY_OPS or (op == "set_retry" and params.get("operating")) else RETRY if op == "set_retry" else CAPACITY
    return admin.heads()[key]


def _change(args: argparse.Namespace, op: str, target: str, params: dict[str, Any]) -> int:
    """Plan, show every line and every weakened rule, ask, then carry out under the workstation's own authority."""
    from . import cli
    settings, database, actor = _open(args, "policy set" if op not in {"set_pool", "remove_pool"} else "limits", op, reading=False)
    admin = _admin(settings, database)
    try:
        params = {**params, "based_on": _head_for(admin, op, params)}
        plan = admin.plan(op, target, params, via=VIA_WORKSTATION)
        if plan.blocked is not None:
            return cli._refuse("POLICY_UNCHANGED" if plan.unchanged else "POLICY_REFUSED", plan.blocked)
        shown = [plan.title + ":", *[f"  {line}" for line in plan.lines], *[f"  {line}" for line in policy_rules.weakened_lines(plan.weakened)], *[f"  {line}" for line in plan.notes]]
        if plan.reasons:
            shown.append("  This is a change only the workstation may make (" + "; ".join(plan.reasons[:3]) + "), and you are at the workstation.")
        if not cli._confirm_account_change(args, shown, "Make this change?", subject="Changing the policies"):
            cli.emit(_declined())
            return 0
        done = admin.apply(op, target, params, via=VIA_WORKSTATION, actor=actor, reason=getattr(args, "reason", None) or DEFAULT_REASON)
        cli.emit({"status": "CHANGED", **done, "workstation_only": bool(plan.reasons), "notes": plan.notes})
        return 0
    except (PolicyChangeError, PolicyStoreError, GroupError) as exc:
        return cli._refuse("POLICY_REFUSED", str(exc))


def _set(args: argparse.Namespace) -> int:
    verb = args.policy_set_command
    layer = {"layer": args.layer} if getattr(args, "layer", None) else {}
    if verb == "flag":
        return _change(args, "set_flag", args.profile, {"flag": args.flag, "value": args.value, **layer})
    if verb == "gate":
        if args.enabled is None and args.severity is None:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "Say what to change in the gate: --enabled true or false, --severity LEVEL, or both. Nothing was changed.")
        return _change(args, "set_gate", args.profile, {**({"enabled": args.enabled == "true"} if args.enabled is not None else {}), **({"block_at_severity": args.severity} if args.severity is not None else {})})
    if verb == "allowlist":
        chosen = [bool(args.values), args.remove, args.add is not None, args.without is not None]
        if sum(chosen) != 1:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "Say what to do with the allowlist: name the allowed values, or use exactly one of --add NAME, --without NAME or --remove (the whole allowlist, so anything is admitted). Nothing was changed.")
        extra = {"add": args.add} if args.add is not None else {"without": args.without} if args.without is not None else {"values": None if args.remove else list(args.values)}
        return _change(args, "set_allowlist", args.profile, {"dimension": args.dimension, **extra})
    if verb == "limit":
        if args.remove == (args.value is not None):
            from . import cli
            return cli._refuse("POLICY_REFUSED", "Give the new value, or use --remove to remove the limit. Nothing was changed.")
        return _change(args, "set_limit", args.profile, {"limit": args.name, "value": None if args.remove else args.value})
    if verb == "retry":
        params: dict[str, Any] = {}
        if args.operating:
            params["operating"] = args.operating
        if args.remove:
            if not args.operating or args.max_retries is not None or args.delays is not None or args.action is not None:
                from . import cli
                return cli._refuse("POLICY_REFUSED", "--remove takes the operating profile and nothing else: forgecommand policy set retry TIMEOUT --operating example-profile-v1 --remove. "  # noqa: SLF001 - P8-04a1: policy set refuses through the CLI's shared refusal output
                                   "It removes that operating profile's rule; the shared retry rules are never removed. Nothing was changed.")
            params["remove"] = True
        elif args.operating and args.delays is not None:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "An operating profile's retry rule holds a retry count and an action, not delays: use --max-retries and --action. Nothing was changed.")  # noqa: SLF001 - P8-04a1: policy set refuses through the CLI's shared refusal output
        if args.max_retries is not None:
            params["max_retries"] = args.max_retries
        if args.delays is not None:
            params["delays"] = [int(item) for item in args.delays.split(",") if item.strip()]
        if args.action is not None:
            params["action"] = args.action
        return _change(args, "set_retry", args.failure_class, params)
    if verb == "check":
        from . import cli
        program = list(args.program)[1:] if list(args.program)[:1] == ["--"] else list(args.program)
        if args.remove == bool(program):
            return cli._refuse("POLICY_REFUSED", "Give the program and its arguments after `--`, for example `forgecommand policy set check example/repo/lint -- /usr/bin/example-tool --strict`, or use --remove (and nothing else). Nothing was changed.")  # noqa: SLF001 - P8-04b1a0: policy set refuses through the CLI's shared refusal output
        if program:
            cli.emit({"status": "PLANNING", "check": args.check_id, "argv": program, "message": "The program and arguments you gave (shown here only; the plan, the history and the record carry a digest, never the command)."})
        return _change(args, "set_check", args.check_id, {"remove": True} if args.remove else {"argv": program})
    if verb == "review-policy":
        if args.action == "create":
            return _change(args, "create_review_policy", args.policy_id, {"copy": args.copy} if args.copy else {})
        if args.copy:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "--copy belongs to create: forgecommand policy set review-policy create example-review-policy --copy SOURCE. Nothing was changed.")  # noqa: SLF001 - P8-04c1c: policy set refuses through the CLI's shared refusal output
        return _change(args, "delete_review_policy", args.policy_id, {})
    if verb == "review-rule":
        if args.remove:
            others = [name for name in ("mode", "risk", "task_kinds", "repositories", "max_changed_files", "max_changed_bytes", "reviewer_role", "min_tier", "position") if getattr(args, name) is not None]
            if others:
                from . import cli
                return cli._refuse("POLICY_REFUSED", "--remove takes the policy and the rule and nothing else: forgecommand policy set review-rule example-review-policy example-rule --remove. Nothing was changed.")  # noqa: SLF001 - P8-04c1c: policy set refuses through the CLI's shared refusal output
            return _change(args, "set_review_rule", args.policy_id, {"rule_id": args.rule_id, "remove": True})
        params = {"rule_id": args.rule_id}
        for name in ("mode", "max_changed_files", "max_changed_bytes", "reviewer_role", "min_tier", "position"):
            if getattr(args, name) is not None:
                params[name] = getattr(args, name)
        for name in ("risk", "task_kinds", "repositories"):
            if getattr(args, name) is not None:
                params[name] = [item.strip() for item in getattr(args, name).split(",") if item.strip()]
        return _change(args, "set_review_rule", args.policy_id, params)
    if verb == "profile-option":
        given = [(name, value) for name, value in (("min_qualification_kind", args.min_qualification_kind), ("operating", args.operating), ("review_policy", args.review_policy)) if value is not None] \
            + ([("operating", None)] if args.no_operating else []) + ([("review_policy", None)] if args.no_review_policy else [])
        if len(given) != 1:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "Say exactly one option to change: --min-qualification-kind QUICK, STANDARD or EXTENDED, --operating ID, --no-operating, --review-policy ID, or --no-review-policy. "  # noqa: SLF001 - P8-04a1: policy set refuses through the CLI's shared refusal output
                               "Example: forgecommand policy set profile-option example-profile --min-qualification-kind QUICK. Nothing was changed.")
        return _change(args, "set_profile_option", args.profile, {given[0][0]: given[0][1]})
    if verb == "operating-option":
        params = {}
        for name, value, clear in (("minimum_review", args.minimum_review, args.clear_minimum_review), ("verification_depth", args.verification_depth, args.clear_verification_depth),
                                   ("min_qualification_kind", args.min_qualification_kind, args.clear_min_qualification_kind)):
            if value is not None and clear:
                from . import cli
                return cli._refuse("POLICY_REFUSED", f"Choose either --{name.replace('_', '-')} or --clear-{name.replace('_', '-')}, not both. Nothing was changed.")  # noqa: SLF001 - P8-04a1: policy set refuses through the CLI's shared refusal output
            if value is not None:
                params[name] = value
            elif clear:
                params[name] = None
        if not params:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "Say what to change: --minimum-review, --verification-depth or --min-qualification-kind (or the matching --clear-... option). Nothing was changed.")  # noqa: SLF001 - P8-04a1: policy set refuses through the CLI's shared refusal output
        return _change(args, "set_operating_option", args.profile, params)
    if verb == "create-profile":
        names = list(args.names)
        if args.empty:
            if len(names) != 1:
                from . import cli
                return cli._refuse("POLICY_REFUSED", "With --empty, name only the new operating profile: forgecommand policy set create-profile --empty example-strict-v1 --layer operating. Nothing was changed.")
            return _change(args, "create_profile", names[0], {**layer})
        if len(names) != 2:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "Name the profile to copy and the new versioned id: forgecommand policy set create-profile example-profile example-profile-v2. Nothing was changed.")
        return _change(args, "create_profile", names[1], {"source": names[0], **layer, **({"operating": args.operating} if args.operating else {})})
    if verb == "delete-profile":
        return _change(args, "delete_profile", args.profile, layer)
    names = list(args.names)                       # repo-profile
    if args.group:
        if len(names) != 1:
            from . import cli
            return cli._refuse("POLICY_REFUSED", "Name the policy profile: forgecommand policy set repo-profile --group example-group example-profile. Nothing was changed.")
        return _change(args, "set_profile", GROUP_PREFIX + args.group, {"profile": names[0]})
    if len(names) != 2:
        from . import cli
        return cli._refuse("POLICY_REFUSED", "Name the repository and the policy profile: forgecommand policy set repo-profile example/repo example-profile. Nothing was changed.")
    return _change(args, "set_profile", names[0], {"profile": names[1]})


def _import(args: argparse.Namespace) -> int:
    from . import cli
    settings, database, actor = _open(args, "policy", "import", reading=False)
    admin = _admin(settings, database)
    document = _read_file(args.file)
    try:
        plan = admin.plan_import(document, via=VIA_WORKSTATION)
        if plan.blocked is not None:
            return cli._refuse("POLICY_UNCHANGED" if plan.unchanged else "POLICY_REFUSED", plan.blocked)
        shown = [f"The file {args.file} differs from the current {plan.target} (version {plan.heads[plan.target]}):", *[f"  {line}" for line in plan.lines],
                 *[f"  {line}" for line in policy_rules.weakened_lines(plan.weakened)], *[f"  {line}" for line in plan.notes]]
        if plan.reasons:
            shown.append("  This import is workstation-only (" + "; ".join(plan.reasons[:3]) + "), and you are at the workstation.")
        if not cli._confirm_account_change(args, shown, "Import this file?", subject="Importing policies"):
            cli.emit(_declined())
            return 0
        done = admin.apply_import(document, based_on=plan.heads[plan.target], via=VIA_WORKSTATION, actor=actor, reason=getattr(args, "reason", None) or f"imported from {Path(args.file).name}"[:300])
        cli.emit({"status": "CHANGED", **done, "lines": plan.lines, "weakened": [item["words"] for item in plan.weakened], "notes": plan.notes})
        return 0
    except PolicyOutdated:
        return cli._refuse("POLICY_REFUSED", "The policies changed while you were looking at the differences, so the file was not imported: what you approved was compared with an older version. "
                           f"Run the import again to see the differences against the newest version: forgecommand policy import {Path(args.file).name}. Nothing was changed.")
    except (PolicyChangeError, PolicyStoreError, GroupError) as exc:
        return cli._refuse("POLICY_REFUSED", str(exc))


def _export(args: argparse.Namespace) -> int:
    from . import cli
    settings, database, _actor = _open(args, "policy", "export", reading=True)
    try:
        exported = _admin(settings, database).export(args.document)
    except (PolicyChangeError, PolicyStoreError) as exc:
        return cli._refuse("POLICY_REFUSED", str(exc))
    text = json.dumps(exported["content"], indent=2, sort_keys=True) + "\n"
    if args.file:
        cli._write_new_private_file(args.file, text)
        cli.emit({"status": "EXPORTED", "document": exported["document"], "version": exported["version"], "digest": exported["digest"], "file": args.file})
    else:
        cli._OUTPUT.records.append({"result": exported})
        print(text, end="")
    return 0


def _history(args: argparse.Namespace) -> int:
    from . import cli
    settings, database, _actor = _open(args, "policy", "history", reading=True)
    store = PolicyStore(database)
    try:
        cli.emit({"document": args.document, "versions": store.history(args.document, args.limit), "current": None if store.current(args.document) is None else store.current(args.document).public()})
    except PolicyStoreError as exc:
        return cli._refuse("POLICY_REFUSED", str(exc))
    return 0


def run_policy_write(args: argparse.Namespace) -> int:
    """``policy set|import|export|history`` (``show`` and ``explain`` stay in cli.py)."""
    from . import cli
    try:
        verb = args.policy_command
        if verb == "set":
            return _set(args)
        if verb == "import":
            return _import(args)
        if verb == "export":
            return _export(args)
        return _history(args)
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


# ----------------------------------------------------------------------------------------------------------------- limits
def run_limits(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.limits_command
    try:
        if verb == "show":
            settings, database, _actor = _open(args, "limits", "show", reading=True)
            overview = _admin(settings, database).overview()
            if not overview.get("readable"):
                return cli._refuse("POLICY_REFUSED", overview.get("problem"))
            from .capacity import usage_report
            from .database import CURRENT_SCHEMA_VERSION, read_only_connection
            with read_only_connection(settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
                usage = usage_report(connection)
            cli.emit({"version": overview["capacity"]["version"], "changed_at": overview["capacity"]["changed_at"], "changed_by": overview["capacity"]["changed_by"],
                      "pools": overview["capacity"]["pools"], "usage": usage, "worker_limit": settings.worker_limit, "inference_slots": settings.inference_slots,
                      "how_to_change": {"worker_limit": "Run: forgecommand setup setting worker_limit --set VALUE (it shows the change first, then confirm it with the digest it prints). The running controller picks the new value up before it starts the next work, once no worker is running; no restart is needed.",
                                        "inference_slots": "Run: forgecommand setup setting inference_slots --set VALUE (it shows the change first, then confirm it with the digest it prints). A model server that has its own slot count keeps that count.",
                                        "machine_concurrency": "Change the machine's manifest and import it again: forgecommand machine import --manifest machine.json --actor operator --reason 'new concurrency'."},
                      "read_only": True})
            return 0
        if verb == "set-pool":
            scope = "all" if args.all else "repository" if args.repository else "group" if args.group else None
            params: dict[str, Any] = {"limit": args.limit, **({"scope": scope, "value": args.repository or args.group} if scope and scope != "all" else {"scope": "all"} if scope else {}),
                                     **({"on_unknown": args.on_unknown} if args.on_unknown else {})}
            return _change(args, "set_pool", args.pool, params)
        return _change(args, "remove_pool", args.pool, {})
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


# ----------------------------------------------------------------------------------------------------------------- groups
def _confirm_and(args: argparse.Namespace, lines: list[str], question: str, action: Any) -> int:
    from . import cli
    if not cli._confirm_account_change(args, lines, question, subject="Changing a repository group"):
        cli.emit(_declined())
        return 0
    cli.emit({"status": "CHANGED", **action()})
    return 0


def run_groups(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.groups_command
    try:
        reading = verb in {"list", "show"}
        settings, database, actor = _open(args, "groups", verb, reading=reading)
        groups = Groups(database)
        if verb == "list":
            capacity = None if PolicyStore(database).current(CAPACITY) is None else PolicyStore(database).current(CAPACITY).document
            cli.emit({"groups": groups.listing(capacity_document=capacity)})
            return 0
        group = args.group
        if verb == "show":
            found = groups.get(group)
            capacity = PolicyStore(database).current(CAPACITY)
            cli.emit({**found, "members": list(found["members"]), **groups.references(group, capacity_document=None if capacity is None else capacity.document),
                      "actions": groups.actions(group, 20)})
            return 0
        if verb == "create":
            plan = groups.plan_create(group, args.label)
            if plan["blocked"]:
                return cli._refuse("GROUP_REFUSED", plan["blocked"])
            return _confirm_and(args, plan["lines"], "Create this group?", lambda: groups.create(group, args.label, actor=actor))
        if verb == "rename":
            plan = groups.plan_rename(group, args.label)
            if plan["blocked"]:
                return cli._refuse("GROUP_REFUSED", plan["blocked"])
            return _confirm_and(args, plan["lines"], "Rename this group?", lambda: groups.rename(group, args.label, actor=actor))
        if verb == "delete":
            plan = groups.plan_delete(group)
            if plan["blocked"]:
                return cli._refuse("GROUP_REFUSED", plan["blocked"])
            return _confirm_and(args, plan["lines"], "Delete this group?", lambda: groups.delete(group, actor=actor))
        if verb in {"add", "remove"}:
            add = verb == "add"
            plan = groups.plan_members(group, args.repositories, add=add)
            if plan["blocked"]:
                return cli._refuse("GROUP_REFUSED", plan["blocked"])
            return _confirm_and(args, [*plan["lines"], *policy_rules.weakened_lines(plan["weakened"]), *plan["notes"]], f"{'Add these repositories to' if add else 'Remove these repositories from'} the group?",
                                lambda: groups.set_members(group, args.repositories, add=add, actor=actor))
        from .accounts import Accounts
        from .cloud_access import CloudAccess
        actions = GroupActions(database, groups, Accounts(database), CloudAccess(database))
        if verb in {"share", "unshare"}:
            level = args.level if verb == "share" else None
            plan = actions.plan_share(group, args.to, level, may_grant=None)
            if plan["blocked"]:
                return cli._refuse("GROUP_REFUSED", plan["blocked"])
            return _confirm_and(args, [plan["title"] + ":", *plan["lines"], *plan["notes"]], "Make this change?", lambda: actions.apply_share(group, args.to, level, may_grant=None, actor=actor))
        grant = args.action == "grant"
        plan = actions.plan_cloud(group, grant)
        if plan["blocked"]:
            return cli._refuse("GROUP_REFUSED", plan["blocked"])
        return _confirm_and(args, [plan["title"] + ":", *plan["lines"], *plan["notes"]], "Make this change?", lambda: actions.apply_cloud(group, grant, actor=actor))
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


# ----------------------------------------------------------------------------------------------------------------- parsers
def add_policy_parsers(policy_sub: Any, yes_flag: Any) -> None:
    """The writing verbs of ``forgecommand policy`` (``show`` and ``explain`` are defined with it)."""
    reason = lambda parser: parser.add_argument("--reason", default=DEFAULT_REASON, help="why, for the history (default: changed at the workstation command line)")   # noqa: E731
    layer = lambda parser: parser.add_argument("--layer", choices=["policy", "operating"], help="policy (a policy profile, the default) or operating (an operating profile)")   # noqa: E731
    setter = policy_sub.add_parser("set", help="change one rule of the policies, the retry rules or a repository's profile (workstation; each change is shown with every rule it weakens and asked y/N)")
    set_sub = setter.add_subparsers(dest="policy_set_command", required=True)
    flag = set_sub.add_parser("flag", help="turn one flag of a policy profile (or, with --layer operating, an operating profile) on or off; granting push, merge, self-deployment or public sync, or turning off human approval of high-risk work, is workstation-only")
    flag.add_argument("profile"); flag.add_argument("flag", help="name of the flag to change (a permission or requirement flag of the profile)"); flag.add_argument("value", choices=["true", "false"])
    layer(flag); reason(flag); yes_flag(flag)
    gate = set_sub.add_parser("gate", help="turn a policy profile's assessment gate on or off, or change the severity it blocks at (turning it off, or blocking at a less severe level, is shown as weakened)")
    gate.add_argument("profile"); gate.add_argument("--enabled", choices=["true", "false"], help="turn the gate on or off")
    gate.add_argument("--severity", help="block integration at this severity and above: critical, high, medium, low, info or other (default for a new gate: high)")
    reason(gate); yes_flag(gate)
    allowlist = set_sub.add_parser("allowlist", help="set an operating profile's allowlist for one dimension (provider, model, runtime or machine), or remove it with --remove")
    allowlist.add_argument("profile"); allowlist.add_argument("dimension", choices=["provider", "model", "runtime", "machine"]); allowlist.add_argument("values", nargs="*", help="the names to admit for that dimension, space separated (they replace the current allowlist)")
    allowlist.add_argument("--remove", action="store_true", help="remove the allowlist, so anything is admitted")
    allowlist.add_argument("--add", metavar="NAME", help="admit one more name (an operating profile without an allowlist for this dimension then admits only this name)")
    allowlist.add_argument("--without", metavar="NAME", help="stop admitting one name")
    reason(allowlist); yes_flag(allowlist)
    limit = set_sub.add_parser("limit", help="set one of an operating profile's limits (attempt_limit, runtime_limit_seconds, turn_limit, context_limit), or remove it with --remove")
    limit.add_argument("profile"); limit.add_argument("name", choices=["runtime_limit_seconds", "turn_limit", "context_limit", "attempt_limit"], help="which limit to set"); limit.add_argument("value", nargs="?", type=int)
    limit.add_argument("--remove", action="store_true", help="remove the limit")
    reason(limit); yes_flag(limit)
    retry = set_sub.add_parser("retry", help="change the retry rule of one failure class: how many retries, the waits between them, and what happens when they are used up")
    retry.add_argument("failure_class", help="for example TIMEOUT")
    retry.add_argument("--max-retries", type=int, help="how many times to retry a failure of this class (a whole number)"); retry.add_argument("--delays", help="seconds to wait before each retry, comma separated, for example 30,120,300")
    retry.add_argument("--action", choices=["RETRY", "DEFER", "FAIL", "APPROVAL_REQUIRED"])
    retry.add_argument("--operating", metavar="ID", help="change this operating profile's own retry rule for the class (a retry count and an action) instead of the shared retry rules")
    retry.add_argument("--remove", action="store_true", help="with --operating: remove that operating profile's retry rule for the class (the shared rule applies again)")
    reason(retry); yes_flag(retry)
    check = set_sub.add_parser("check", help="add, replace or remove a check the controller may run: forgecommand policy set check REPOSITORY_ID/NAME -- PROGRAM [ARG ...] (the repository must be registered; workstation only; put options such as --yes before ID)")
    check.add_argument("check_id", metavar="ID", help="<registered repository id>/<check name>, for example example/repo/lint")
    check.add_argument("program", nargs="*", help="after `--`: the absolute path of the program and its arguments")
    check.add_argument("--remove", action="store_true", help="remove the check (removing the last one leaves the catalog empty)")
    reason(check)
    yes_flag(check)
    option = set_sub.add_parser("profile-option", help="change one option of a policy profile: its minimum qualification, or the operating profile it uses (lowering or detaching is shown as weakened)")
    option.add_argument("profile")
    option.add_argument("--min-qualification-kind", choices=list(QUALIFICATION_KINDS), help="the weakest qualification a model may hold to be used")
    option.add_argument("--operating", metavar="ID", help="use this operating profile (it must exist)")
    option.add_argument("--no-operating", action="store_true", help="stop using an operating profile")
    option.add_argument("--review-policy", metavar="ID", help="use this review policy (it must exist)")
    option.add_argument("--no-review-policy", action="store_true", help="use the built-in default review policy")
    reason(option)
    yes_flag(option)
    review_policy = set_sub.add_parser("review-policy", help="create or delete a review policy (a new one starts as a copy of another, or with the built-in default's rules)")
    review_policy.add_argument("action", choices=["create", "delete"])
    review_policy.add_argument("policy_id", metavar="ID", help="id of the review policy to create or delete")
    review_policy.add_argument("--copy", metavar="SOURCE", help="with create: copy this review policy's rules")
    reason(review_policy)
    yes_flag(review_policy)
    review_rule = set_sub.add_parser("review-rule", help="add, change, move or remove one rule of a review policy (the first rule that fits a change decides its review; lowering one is shown as weakened)")
    review_rule.add_argument("policy_id", metavar="POLICY_ID", help="id of the review policy that holds the rule")
    review_rule.add_argument("rule_id", metavar="RULE_ID", help="id of the rule to add or change within that policy")
    review_rule.add_argument("--mode", choices=list(MODE_STRICTNESS), help="the review mode the rule requires")
    review_rule.add_argument("--risk", help="the risks it covers, comma separated, for example LOW,MEDIUM")
    review_rule.add_argument("--task-kinds", dest="task_kinds", help="only these task kinds, comma separated")
    review_rule.add_argument("--repositories", help="only these repositories, comma separated")
    review_rule.add_argument("--max-changed-files", dest="max_changed_files", type=int, help="only work that changes at most this many files (a whole number)")
    review_rule.add_argument("--max-changed-bytes", dest="max_changed_bytes", type=int, help="only work that changes at most this many bytes (a whole number)")
    review_rule.add_argument("--reviewer-role", dest="reviewer_role", help="the reviewer's role (review)")
    review_rule.add_argument("--min-tier", dest="min_tier", help="the weakest reviewer tier: basic, standard or advanced")
    review_rule.add_argument("--position", type=int, help="where the rule goes, counting from 1 (the first rule that fits decides)")
    review_rule.add_argument("--remove", action="store_true", help="remove the rule")
    reason(review_rule)
    yes_flag(review_rule)
    operating = set_sub.add_parser("operating-option", help="change an operating profile's minimum review, minimum verification or minimum qualification (lowering or clearing one is shown as weakened)")
    operating.add_argument("profile", metavar="OPERATING_PROFILE")
    operating.add_argument("--minimum-review", choices=list(MODE_STRICTNESS))
    operating.add_argument("--clear-minimum-review", action="store_true", help="remove the minimum review of this operating profile (not with --minimum-review)")
    operating.add_argument("--verification-depth", choices=list(VERIFICATION_DEPTHS))
    operating.add_argument("--clear-verification-depth", action="store_true", help="remove the verification depth of this operating profile (not with --verification-depth)")
    operating.add_argument("--min-qualification-kind", choices=list(QUALIFICATION_KINDS))
    operating.add_argument("--clear-min-qualification-kind", action="store_true", help="remove the minimum qualification kind of this operating profile (not with --min-qualification-kind)")
    reason(operating)
    yes_flag(operating)
    create = set_sub.add_parser("create-profile", help="create a profile as a copy of an existing one under a new versioned id (for example example-profile-v1)")
    create.add_argument("names", nargs="+", help="SOURCE NEW_ID (the profile to copy, the new id), or just NEW_ID with --empty")
    create.add_argument("--empty", action="store_true", help="create an operating profile with no rules (it tightens nothing until a rule is added); the shipped policies have none to copy")
    create.add_argument("--operating", help="for a policy profile: the operating profile it uses")
    layer(create); reason(create); yes_flag(create)
    delete = set_sub.add_parser("delete-profile", help="delete a profile that no repository uses")
    delete.add_argument("profile"); layer(delete); reason(delete); yes_flag(delete)
    assign = set_sub.add_parser("repo-profile", help="give a repository (or, with --group, the current members of a group) a policy profile")
    assign.add_argument("names", nargs="+", help="REPOSITORY PROFILE, or with --group just PROFILE")
    assign.add_argument("--group", help="a group id: the profile goes to its current members only")
    reason(assign); yes_flag(assign)
    importer = policy_sub.add_parser("import", help="read a policies, retry or capacity file: shows the differences and every weakened rule, asks y/N; refused if the file is not valid (workstation only)")
    importer.add_argument("file"); reason(importer); yes_flag(importer)
    exporter = policy_sub.add_parser("export", help="write the current policies, retry rules or capacity pools as a file that policy import reads (to FILE, or to the screen)")
    exporter.add_argument("--document", choices=list(DOCUMENT_KEYS), default=POLICIES); exporter.add_argument("file", nargs="?", help="the file to write (it must not exist yet)")
    history = policy_sub.add_parser("history", help="who changed the policies, the retry rules or the capacity pools, when, why and what (newest first; never a check's program)")
    history.add_argument("--document", choices=list(DOCUMENT_KEYS), default=POLICIES); history.add_argument("--limit", type=int, default=10)


def add_parsers(sub: Any, yes_flag: Any) -> None:
    reason = lambda parser: parser.add_argument("--reason", default=DEFAULT_REASON, help="why, for the history (default: changed at the workstation command line)")   # noqa: E731
    limits = sub.add_parser("limits", help="the capacity pools that limit how much work runs at once, for everything, one repository or a group (workstation; each change is shown and asked y/N)")
    limits_sub = limits.add_subparsers(dest="limits_command", required=True)
    limits_sub.add_parser("show", help="show the pools with their use, and the limits that are changed elsewhere (read-only)")
    set_pool = limits_sub.add_parser("set-pool", help="create a pool, or change an existing pool's limit")
    set_pool.add_argument("pool", help="a pool id, for example example-pool")
    set_pool.add_argument("limit", type=int, help="how many slots its work may use together")
    scope = set_pool.add_mutually_exclusive_group()
    scope.add_argument("--all", action="store_true", help="the pool limits all work"); scope.add_argument("--repository", help="the pool limits one repository's work")
    scope.add_argument("--group", help="the pool limits the work of a group's current members together")
    set_pool.add_argument("--on-unknown", choices=["refuse", "match"], help="what a pool does with work whose details are unknown: refuse it (the default for a new pool) or count it against the pool (match; listed as weakened)")
    reason(set_pool); yes_flag(set_pool)
    remove_pool = limits_sub.add_parser("remove-pool", help="remove a pool")
    remove_pool.add_argument("pool", help="the id of the pool to remove"); reason(remove_pool); yes_flag(remove_pool)
    groups = sub.add_parser("groups", help="repository groups: named sets of repositories for changes that are previewed first. A group grants nobody anything (workstation; each change is shown and asked y/N)")
    groups_sub = groups.add_subparsers(dest="groups_command", required=True)
    groups_sub.add_parser("list", help="list the groups, their members and what was applied to them")
    show = groups_sub.add_parser("show", help="show one group"); show.add_argument("group")
    create = groups_sub.add_parser("create", help="create a group with no members, for example forgecommand groups create example-group --label 'Example group'")
    create.add_argument("group"); create.add_argument("--label", required=True); yes_flag(create)
    rename = groups_sub.add_parser("rename", help="change a group's label"); rename.add_argument("group"); rename.add_argument("--label", required=True); yes_flag(rename)
    delete = groups_sub.add_parser("delete", help="delete a group (refused while a capacity pool or a policy assignment names it; nothing else changes)")
    delete.add_argument("group"); yes_flag(delete)
    for name, words in (("add", "add repositories to a group (they gain nothing from it)"), ("remove", "remove repositories from a group (they keep everything applied to them)")):
        member = groups_sub.add_parser(name, help=words)
        member.add_argument("group"); member.add_argument("repositories", nargs="+", help="registered repository ids, for example example/repo"); yes_flag(member)
    share = groups_sub.add_parser("share", help="share the group's current members with an account at a level; each is checked by the same owner rule as sharing one project")
    share.add_argument("group"); share.add_argument("--to", required=True, help="the account's name"); share.add_argument("--level", choices=["read", "edit", "review", "approve"], required=True)
    yes_flag(share)
    unshare = groups_sub.add_parser("unshare", help="stop sharing the group's current members with an account")
    unshare.add_argument("group"); unshare.add_argument("--to", required=True); yes_flag(unshare)
    cloud = groups_sub.add_parser("cloud", help="grant or revoke cloud access for the group's current members")
    cloud.add_argument("group"); cloud.add_argument("action", choices=["grant", "revoke"]); yes_flag(cloud)

