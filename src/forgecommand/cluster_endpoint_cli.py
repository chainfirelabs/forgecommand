"""``forgecommand cluster endpoint list|add|remove``: the model servers a cluster's pods may reach, changed without editing the configuration file.

``list`` only reads.  ``add`` and ``remove`` build the new configuration from the cluster's CURRENT stored version, change only ``model_endpoints`` and ``insecure_network`` and store
the result through the same path as ``cluster change`` (a new version; the cluster takes no new steps until it is checked and passes its test job again).  Without ``--confirm`` they
print what would change and a digest and write nothing (exit 4); ``--confirm DIGEST`` applies it, and refuses when the cluster's configuration changed after the plan was made.
``insecure_network`` follows the endpoints: true exactly when at least one endpoint is plain HTTP.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import ssl
from typing import Any

from .errors import ConductorError

DIGEST_TEXT = 64
_ASKED = (("name", "--name", "a short name for this model server, for example model-server-1"),
          ("address", "--address", "its private address, for example 10.0.0.20"),
          ("port", "--port", "its port (1024 or higher), for example 8000"),
          ("model_identity", "--model-identity", "the name the controller knows the model by (`forgecommand capabilities` shows it)"),
          ("served_model_id", "--served-model-id", "the model id the server itself lists, for example example-model"))


def _refusal(what: str, why: str, nxt: str) -> ConductorError:
    return ConductorError(f"{what} It matters because {why} Nothing was changed. {nxt}")


def add_parser(cluster_sub: Any) -> None:
    endpoint = cluster_sub.add_parser("endpoint", help="list, add or remove the model servers a cluster's pods may reach; add and remove show a plan and a digest first and change nothing until --confirm")
    verbs = endpoint.add_subparsers(dest="endpoint_command", required=True)
    for verb, words in (("list", "show the cluster's model servers and whether each is plain HTTP or pinned TLS"),
                        ("add", "add a model server (a new configuration version that has to be checked again)"),
                        ("remove", "remove a model server (a new configuration version that has to be checked again)")):
        parser = verbs.add_parser(verb, help=words)
        parser.add_argument("--cluster-id", required=True, help="the cluster's ID")
        if verb == "list":
            continue
        if verb == "add":
            parser.add_argument("--name", help="a short name for the model server")
            parser.add_argument("--address", help="its private address")
            parser.add_argument("--port", type=int, help="its port (1024 or higher)")
            parser.add_argument("--model-identity", help="the name the controller knows the model by")
            parser.add_argument("--served-model-id", help="the model id the server itself lists")
            parser.add_argument("--certificate", metavar="FILE", help="the server's certificate (one PEM certificate); it is pinned, and the pods reach the server over https only")
            parser.add_argument("--plain-http-statement", metavar="TEXT",
                                help="instead of --certificate: your written statement that prompts and code may cross the network unencrypted and that the server is not authenticated "
                                     "(only its sha256 is kept; it sets insecure_network)")
        else:
            parser.add_argument("--name", required=True, help="the model server to remove")
        parser.add_argument("--reason", default="model endpoint change at the workstation", help="why, in a few words (kept with the version)")
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument("--plan", action="store_true", help="print the change and its digest and write nothing (exit 4); this is also what happens without --confirm")
        mode.add_argument("--confirm", metavar="DIGEST", help="carry the planned change out (the digest printed by --plan)")


def _at_a_terminal() -> bool:
    from .setup_endpoint import _at_a_terminal as at_a_terminal
    return at_a_terminal()


def _ask(question: str) -> str:
    from .terminal_input import terminal_ask
    return terminal_ask(question).strip()


def _complete(args: argparse.Namespace) -> None:
    """Missing values are asked for at a terminal; with no terminal the command refuses once, naming every missing option."""
    missing = [item for item in _ASKED if getattr(args, item[0], None) in (None, "")]
    needs_trust = not args.certificate and not args.plain_http_statement
    if not missing and not needs_trust:
        return
    if not _at_a_terminal():
        flags = [flag for _attr, flag, _what in missing] + (["--certificate FILE (or --plain-http-statement TEXT)"] if needs_trust else [])
        raise _refusal(f"These options were not given: {', '.join(flags)}.", "the controller does not guess a model server's address, identity or how it is trusted.",
                       "Add them to the command, or run it at a terminal and it will ask.")
    try:
        for attr, flag, what in missing:
            answer = _ask(f"{flag}: {what}: ")
            if attr == "port":
                try:
                    answer = int(answer)  # type: ignore[assignment]
                except ValueError:
                    raise _refusal(f"--port {answer[:40]!r} is not a whole number.", "the pods connect to that port.", "Run the command again and give the port as a number.") from None
            setattr(args, attr, answer)
        if needs_trust:
            path = _ask("--certificate: the path of the server's certificate (PEM), or leave empty for plain, unencrypted HTTP: ")
            if path:
                args.certificate = path
            else:
                args.plain_http_statement = _ask("--plain-http-statement: a sentence saying you accept unencrypted, unauthenticated traffic to this server on your own network: ")
    except (EOFError, KeyboardInterrupt):
        raise _refusal("No answer was given.", "the controller does not guess these values.", "Run the command again and answer, or give the options on the command line.") from None


def _entry(args: argparse.Namespace) -> tuple[dict[str, Any], str | None]:
    """The new endpoint's configuration entry, and the sha256 of the plain-HTTP statement when it is plain."""
    from .setup_endpoint import _read_certificate_file, _sha, _statement_digest
    entry: dict[str, Any] = {"name": args.name, "address": args.address, "port": args.port, "model_identity": args.model_identity, "served_model_id": args.served_model_id}
    if args.certificate:
        if args.plain_http_statement:
            raise _refusal("Both --certificate and --plain-http-statement were given.", "a server is either pinned (https) or plain, never both.", "Give one of them.")
        der = _read_certificate_file(args.certificate, "--certificate")
        entry["tls"] = {"pin_sha256": _sha(der), "certificate_pem": ssl.DER_cert_to_PEM_cert(der).strip()}
        return entry, None
    if not (args.plain_http_statement or "").strip():
        raise _refusal("Plain HTTP to a model server needs your written statement.",
                       "prompts and code cross the network unencrypted, and the server is not authenticated, so a person has to say they accept that.",
                       "Add --certificate FILE to pin the server over https, or --plain-http-statement \"<a sentence saying you accept it, for example: I accept unencrypted traffic to this server on my own network>\".")
    return entry, _statement_digest(args.plain_http_statement)


def make_plan(stored: Any, args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(plan, new_body)`` from the stored current version; refuses in plain words and writes nothing."""
    from .kube_config import MAX_ENDPOINTS, parse_config
    body = copy.deepcopy(stored.config.body)
    existing = list(body["model_endpoints"])
    names = [item["name"] for item in existing]
    statement_sha: str | None = None
    if args.endpoint_command == "add":
        entry, statement_sha = _entry(args)
        if entry["name"] in names:
            raise _refusal(f"This cluster already has a model endpoint called {entry['name']}.", "each model server needs its own name.",
                           f"To replace it, remove it first (forgecommand cluster endpoint remove --cluster-id {args.cluster_id} --name {entry['name']}), then add it again.")
        if len(existing) >= MAX_ENDPOINTS:
            raise _refusal(f"This cluster already lists {MAX_ENDPOINTS} model endpoints, the most a cluster records.", "the pods' network policy names each one.", "Remove one you no longer use first.")
        after = [*existing, entry]
        shown: Any = {key: value for key, value in entry.items() if key != "tls"} | {"transport": "pinned https" if "tls" in entry else "plain http"}
    else:
        if args.name not in names:
            raise _refusal(f"This cluster has no model endpoint called {args.name}.", "there is nothing to remove.", f"It has: {', '.join(names) or 'none'} (forgecommand cluster endpoint list shows them).")
        if len(existing) == 1:
            raise _refusal(f"{args.name} is the cluster's last model endpoint.", "a cluster with no model server cannot run agents.",
                           "Add the replacement first, then remove this one.")
        after = [item for item in existing if item["name"] != args.name]
        shown = args.name
    new_body = {**body, "model_endpoints": after, "insecure_network": any("tls" not in item for item in after)}
    parse_config(json.loads(json.dumps(new_body)), submitted=True)  # the result must pass the cluster's own checks
    plan: dict[str, Any] = {"action": args.endpoint_command, "cluster_id": args.cluster_id, "based_on_version": stored.version, "based_on_digest": stored.digest,
                            "endpoint": shown, "before_endpoints": names, "after_endpoints": [item["name"] for item in after], "insecure_network": new_body["insecure_network"],
                            "plain_http_statement_sha256": statement_sha, "new_endpoints": after}
    plan["digest"] = hashlib.sha256(json.dumps({key: value for key, value in plan.items() if key != "digest"}, sort_keys=True).encode()).hexdigest()
    return plan, new_body


def _transport(item: dict[str, Any]) -> str:
    return "pinned https" if item.get("tls") else "plain http"


def _listing(stored: Any) -> dict[str, Any]:
    body = stored.config.body
    return {"cluster_id": stored.cluster_id, "version": stored.version, "insecure_network": bool(body.get("insecure_network", True)),
            "endpoints": [{"name": item["name"], "address": item["address"], "port": item["port"], "model_identity": item["model_identity"],
                           "served_model_id": item["served_model_id"], "transport": _transport(item)} for item in body["model_endpoints"]]}


def run_endpoint(args: argparse.Namespace) -> int:
    from . import cli
    from .database import ReadOnlyDatabase
    from .kube_cluster import ClusterStore
    verb = args.endpoint_command
    try:
        if verb == "list":
            settings, _path = cli._readable_database(args, "cluster endpoint list")
            cli.emit(_listing(ClusterStore(ReadOnlyDatabase(settings.database)).current(args.cluster_id)))
            return cli.EXIT_OK
        confirm = (args.confirm or "").strip().lower() or None
        if confirm is not None and len(confirm) != DIGEST_TEXT:
            raise _refusal("--confirm needs the 64-character digest that --plan printed.", "it binds the change to what you read.", "Run the same command with --plan and copy the digest.")
        if verb == "add":
            _complete(args)
        if confirm is None:
            settings, _path = cli._readable_database(args, f"cluster endpoint {verb}")
            plan, _new = make_plan(ClusterStore(ReadOnlyDatabase(settings.database)).current(args.cluster_id), args)
            command = f"forgecommand cluster endpoint {verb} --cluster-id {args.cluster_id} --name {args.name}"
            if verb == "add":
                command += (f" --address {args.address} --port {args.port} --model-identity {args.model_identity} --served-model-id {args.served_model_id}"
                            + (f" --certificate {args.certificate}" if args.certificate else " --plain-http-statement \"<the same statement>\""))
            cli.emit({"status": "PLAN", "cluster_id": args.cluster_id, "action": verb, "endpoint": plan["endpoint"], "before_endpoints": plan["before_endpoints"],
                      "after_endpoints": plan["after_endpoints"], "insecure_network": plan["insecure_network"], "based_on_version": plan["based_on_version"], "digest": plan["digest"],
                      "next": [f"Nothing was changed. To make this change run: {command} --confirm {plan['digest']}",
                               "It stores a new configuration version; the cluster then takes no new steps until `cluster check` and its test job pass again."]})
            return cli.EXIT_CONFIRMATION_REQUIRED
        controller, _state_dir, principal = cli._workstation_controller(args)
        plan, new_body = make_plan(controller.clusters.current(args.cluster_id), args)  # type: ignore[attr-defined]
        if confirm != plan["digest"]:
            raise _refusal("That digest is not for the present plan.", "the cluster's configuration (or the request) changed since the plan was shown, so what you read is not what would be stored.",
                           "Run the command again with --plan to see the new plan and its digest.")
        reason = args.reason + (f" (plain-HTTP statement sha256 {plan['plain_http_statement_sha256']})" if plan["plain_http_statement_sha256"] else "")
        result = controller.cluster_change(args.cluster_id, json.dumps(new_body), actor=principal.principal_id, reason=reason)  # type: ignore[attr-defined]
        cli.emit({**result, "action": verb, "endpoint": plan["endpoint"], "after_endpoints": plan["after_endpoints"], "insecure_network": plan["insecure_network"]})
        return cli.EXIT_OK
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except ConductorError as exc:
        cli._emit_error("CLUSTER_ENDPOINT", str(exc))
        return cli.EXIT_REFUSED
