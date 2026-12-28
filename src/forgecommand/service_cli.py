"""``forgecommand machine service ...``: the model services a person may ask to have restarted on a remote machine (Stage 18c, D-037, D-046).

Restarting is off until the workstation turns it on (``forgecommand settings set remote.service_restarts on``), and then only a service that **an administrator declared** for the machine and that
**the machine's own file also lists** can be restarted, **by a person's request**, previewed and confirmed.  Nothing restarts by itself.

* ``machine service declare`` / ``withdraw``: an administrator declares (or stops declaring) a service for a machine.
* ``machine service list``: the declared services, what the machine reports about their units, whether an endpoint is held, and where a restart stands.
* ``machine service restart``: ask for a restart (an administrator or an operator); ``--now`` (administrators only) interrupts the steps running on the service instead of waiting for them.
* ``machine service cancel``: cancel a restart that is only waiting for running steps.
"""
from __future__ import annotations

import argparse
import sys
from typing import Any

from .errors import ConductorError


def add_parser(machine_sub: Any) -> None:
    service = machine_sub.add_parser("service", help="the model services declared restartable on a remote machine: declare one, list them, ask for a restart (off until the workstation turns it on)")
    sub = service.add_subparsers(dest="service_command", required=True)
    for verb, words in (("declare", "declare a model service restartable on a machine (administrator); the machine's own list must allow it too"),
                        ("withdraw", "stop declaring a model service restartable (administrator)")):
        parser = sub.add_parser(verb, help=words)
        parser.add_argument("--machine-id", required=True)
        parser.add_argument("--service", required=True, help="the service's name (lower-case letters, digits and dashes, for example model-a)")
        if verb == "declare":
            parser.add_argument("--endpoint", required=True, help="the model endpoint the service serves, as the machine reports it")
        parser.add_argument("--actor", required=True)
        parser.add_argument("--reason", default="set at the workstation")
    show = sub.add_parser("list", help="list the declared services, the machine's own report of their units, held endpoints and where a restart stands")
    show.add_argument("--machine-id")
    restart = sub.add_parser("restart", help="ask for a declared model service to be restarted (an administrator or an operator); you see the preview first")
    restart.add_argument("--machine-id", required=True)
    restart.add_argument("--service", required=True, help="the declared service's name (for example model-a)")
    restart.add_argument("--now", action="store_true", help="administrators only: interrupt the steps running on the service (they are started again) instead of waiting for them to finish")
    restart.add_argument("--actor", required=True)
    restart.add_argument("--reason", default="asked at the workstation")
    restart.add_argument("--yes", action="store_true", help="do not ask (for scripts); the preview is still printed")
    cancel = sub.add_parser("cancel", help="cancel a restart that is only waiting for running steps (before anything is sent to the machine); the endpoint is released")
    cancel.add_argument("--restart-id", required=True, help="id of the restart request to cancel, as given when it was asked for")
    cancel.add_argument("--actor", required=True)
    cancel.add_argument("--reason", default="canceled at the workstation")


def show_lines(result: Any, root: str | None) -> list[str]:
    """The "Show this task in full" line for each task a restart result names, made by the helper the other terminal views use."""
    from . import task_refusals
    tasks = result.get("tasks") if isinstance(result, dict) else None
    return [line for task_id in (tasks or [])
            if (line := task_refusals.show_line(task_refusals.mark(ConductorError(""), "state_changed", str(task_id)), root))]


def run_service(args: argparse.Namespace) -> int:
    from . import cli
    from .service_restart import RestartRefused, ServiceRestartMixin
    verb = args.service_command
    try:
        if verb == "list":
            from .database import ReadOnlyDatabase

            class _Reader(ServiceRestartMixin):
                def __init__(self, db: Any) -> None:
                    self.db = db
            settings, _path = cli._readable_database(args, "machine service list")
            cli.emit(_Reader(ReadOnlyDatabase(settings.database)).services_overview(args.machine_id))
            return 0
        controller, state_dir, principal = cli._workstation_controller(args)
        actor = principal.principal_id  # type: ignore[attr-defined]
        if verb == "declare":
            cli.emit(controller.declare_service(args.machine_id, args.service, args.endpoint, actor=actor, reason=args.reason))  # type: ignore[attr-defined]
        elif verb == "withdraw":
            cli.emit(controller.withdraw_service(args.machine_id, args.service, actor=actor, reason=args.reason))  # type: ignore[attr-defined]
        elif verb == "cancel":
            cli.emit(controller.cancel_restart(args.restart_id, actor=actor, reason=args.reason))  # type: ignore[attr-defined]
        else:
            preview = controller.restart_preview(args.machine_id, args.service, admin=True, now=args.now)  # type: ignore[attr-defined]
            if preview["blocked"]:
                return cli._refuse("SERVICE_RESTART_REFUSED", preview["blocked"])
            if not cli._confirm_account_change(args, [preview["title"], *preview["changes"], *preview["warnings"]], f"{preview['confirm_label']}?", subject="Restarting a model service"):
                cli.emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."})
                return 0
            service, state_dir = cli._controller_intents(controller)
            result = cli._submit_local(service, state_dir, "machine.service.restart", args.machine_id,
                                       {"service": args.service, "now": bool(args.now), "reason": args.reason, "actor": args.actor})
            cli.emit(result)
            if cli.json_output():     # plain text carries the line itself (render); JSON keeps it on standard error so standard output stays one value
                for line in show_lines(result, getattr(args, "root", None)):
                    print(line, file=sys.stderr)
        return 0
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except RestartRefused as exc:
        return cli._refuse("SERVICE_RESTART_REFUSED", str(exc))
    except ConductorError as exc:
        cli._emit_error("SERVICE_FAILURE", str(exc))
        return cli.EXIT_REFUSED
