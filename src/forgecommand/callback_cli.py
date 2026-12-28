"""``forgecommand principal callback ...`` (FC-28, D-084): the deployment opt-in for job-completion callbacks, at the controller's own command line only.

* ``enable --principal ID --host HOST [--host ...] [--allow-http]``: callbacks exist for an automation principal only after this.  It names the one to five hosts the controller may send to, makes the
  first signing secret (32 random bytes as lower-case hex) and prints it **once**; the secret is stored sealed under the controller key and is never in a log or an audit row.  ``--allow-http`` lets
  this principal use plain http, and has an effect only while the deployment setting ``jobs.callback_plain_http`` is on too.
* ``rotate --principal ID [--overlap 24h]``: makes a new secret (printed once); the earlier one stays in force for the overlap (default 24 hours, at most 7 days).
* ``disable --principal ID``: retires every secret; deliveries still waiting end refused.
* ``show --principal ID``: the hosts, the http permission and the ids, creation times and expiry times of the secrets in force.  Never a secret.

Every command is audited with the actor.  The commands open the database as the controller's own local user (the same rule as ``forgecommand token``), never through the network, and never upgrade it.
"""
from __future__ import annotations

import argparse
from typing import Any

from .errors import ConductorError

CODE = "JOB_CALLBACK"


def add_parser(sub: Any) -> None:
    principal = sub.add_parser("principal", help="automation principals: the optional job-completion callback (enable, rotate, disable, show)")
    principal_sub = principal.add_subparsers(dest="principal_command", required=True)
    callback = principal_sub.add_parser("callback", help="the job-completion callback of an automation principal: a signed notice that a job finished or needs a person, sent to a host you allow (polling always works without it)")
    callback_sub = callback.add_subparsers(dest="callback_command", required=True)
    enable = callback_sub.add_parser("enable", help="enable callbacks for one automation principal and print its signing secret once")
    enable.add_argument("--principal", required=True, help="the automation principal (forgecommand token issue --kind automation makes one)")
    enable.add_argument("--host", action="append", required=True, metavar="HOST", help="a host the controller may send callbacks to, for example receiver.example.test (repeat; one to five; no port or path)")
    enable.add_argument("--allow-http", action="store_true", help="also let this principal use plain http; it works only while the setting jobs.callback_plain_http is on too (both are off unless you turn them on)")
    rotate = callback_sub.add_parser("rotate", help="make a new signing secret (printed once); the previous one stays in force for the overlap")
    rotate.add_argument("--principal", required=True)
    rotate.add_argument("--overlap", default="24h", help="how long the previous secret stays in force, for example 12h or 2d (default 24h, at most 7d)")
    disable = callback_sub.add_parser("disable", help="retire every secret of the principal and stop its callbacks; deliveries still waiting end refused")
    disable.add_argument("--principal", required=True)
    show = callback_sub.add_parser("show", help="show the hosts, the http permission and the secrets in force (their ids and times, never the secrets)")
    show.add_argument("--principal", required=True)


def run(args: argparse.Namespace) -> int:
    from . import cli
    try:
        return _run(args, cli)
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(f"{CODE}_REFUSED" if isinstance(exc, ConductorError) else cli._error_code(exc), str(exc))


def _run(args: argparse.Namespace, cli: Any) -> int:
    from . import jobs_cli
    from .job_callbacks import JobCallbacks
    from .settings_store import SettingsStore
    verb = args.callback_command
    _settings, database, actor = jobs_cli._open(args, "principal callback", verb, reading=False)
    callbacks = JobCallbacks(database, plain_http=lambda: SettingsStore(database).current().callback_plain_http)
    if verb == "enable":
        result = callbacks.enable(args.principal, args.host, allow_http=bool(args.allow_http), actor=actor)
    elif verb == "rotate":
        result = callbacks.rotate(args.principal, overlap=args.overlap, actor=actor)
    elif verb == "disable":
        result = callbacks.disable(args.principal, actor=actor)
    else:
        result = callbacks.show(args.principal, actor=actor)
    cli.emit(result)
    return 0
