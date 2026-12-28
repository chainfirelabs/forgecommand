"""``forgecommand cluster add|change --cluster-id example-cluster`` with the settings as options: the guided form, so nobody has to write the configuration JSON.

``add`` takes one option per setting of ``forgecommand cluster example`` plus ONE first model server (the same options and meaning as ``cluster endpoint add``, with an ``--endpoint-``
prefix); missing required values are asked one by one at a terminal and, with no terminal, refused once naming every missing option.  ``change`` takes any subset of the setting options
(the model servers stay ``cluster endpoint add|remove``) and builds the new configuration from the CURRENT stored version, changing only what was named.

Both print a plan and a digest and write nothing (exit 4) until ``--confirm DIGEST``.  The digest is bound to the cluster, the action, every input and, for ``change``, the stored version
it was based on; ``--confirm`` recomputes it and refuses a stale one.  The result is stored through ``cluster_add`` / ``cluster_change`` as JSON text, so ``parse_config(submitted=True)``
validates it exactly as ``--config`` does (and it is validated at plan time too).  ``--config FILE`` stays the automation option, with no plan step.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from typing import Any

from .errors import ConductorError

DIGEST_TEXT = 64
# (attribute, flag, what it is); the order is the order a person is asked in.
_SETTINGS: tuple[tuple[str, str, str], ...] = (
    ("access", "--access", "how the controller reaches the cluster's API: in-cluster (it runs inside the cluster) or outside"),
    ("server", "--server", "the API's address by host name, for example https://cluster.example.test:6443"),
    ("ca_certificate", "--ca-certificate", "the path of the cluster's authority certificate (one PEM certificate)"),
    ("key", "--key", "the name of the stored key holding the API token, for example example-cluster-token"),
    ("namespace", "--namespace", "the namespace the pods run in, for example example-namespace"),
    ("image", "--image", "the worker image pinned by digest, for example registry.example.test/forgecommand-worker@sha256:<64 hex digits>"),
    ("architecture", "--architecture", "the processor the image is built for: x86_64 or aarch64"),
    ("agent_executable", "--agent-executable", "the absolute path of the agent program inside the image"),
    ("cpu_limit", "--cpu-limit", "the most processor a pod may use, for example 2"),
    ("memory_limit", "--memory-limit", "the most memory a pod may use, for example 4Gi"),
    ("controller_address", "--controller-address", "the controller's address as the pods reach it, for example 10.0.0.10"),
    ("controller_port", "--controller-port", "the controller's worker listener port, for example 9443"),
    ("controller_server_name", "--controller-server-name", "the name in the worker listener's certificate, for example worker.example.test"),
    ("isolation", "--isolation", "sandbox (the pod gives a user namespace) or pod-only (a lower trust level an administrator approves)"),
)
_OPTIONAL: tuple[tuple[str, str], ...] = (("cpu_request", "--cpu-request"), ("memory_request", "--memory-request"), ("active_deadline_seconds", "--active-deadline-seconds"),
                                          ("start_window_seconds", "--start-window-seconds"), ("work_volume_size", "--work-volume-size"), ("tmp_size", "--tmp-size"),
                                          ("canary", "--canary"), ("pods_reach_listener_unchanged", "--pods-reach-listener-unchanged"))
SETTING_ATTRS = tuple(item[0] for item in _SETTINGS) + tuple(item[0] for item in _OPTIONAL)
_ENDPOINT_FLAGS = (("endpoint_name", "--endpoint-name", "a short name for the first model server, for example model-server-1"),
                   ("endpoint_address", "--endpoint-address", "its private address, for example 10.0.0.20"),
                   ("endpoint_port", "--endpoint-port", "its port (1024 or higher), for example 8000"),
                   ("endpoint_model_identity", "--endpoint-model-identity", "the name the controller knows the model by (`forgecommand capabilities` shows it)"),
                   ("endpoint_served_model_id", "--endpoint-served-model-id", "the model id the server itself lists, for example example-model"))
_INTS = {"controller_port", "endpoint_port", "active_deadline_seconds", "start_window_seconds"}


def _refusal(what: str, why: str, nxt: str) -> ConductorError:
    return ConductorError(f"{what} It matters because {why} Nothing was changed. {nxt}")


def add_arguments(parser: argparse.ArgumentParser, verb: str) -> None:
    """The guided options, on ``cluster add`` and ``cluster change`` (the endpoint options on ``add`` only)."""
    group = parser.add_argument_group("guided form (instead of --config)", "Give the settings as options; what is missing is asked for at a terminal. A plan and a digest are shown first; nothing is stored until --confirm.")
    for attr, flag, what in _SETTINGS:
        kwargs: dict[str, Any] = {"type": int} if attr in _INTS else {}
        if attr == "access":
            kwargs["choices"] = ["in-cluster", "outside"]
        group.add_argument(flag, dest=attr, default=None, help=what, **kwargs)
    for attr, flag in _OPTIONAL:
        if attr == "canary":
            group.add_argument(flag, dest=attr, action="append", metavar="ADDR:PORT", help="an address and port a pod must not be able to reach (repeatable; on change, the list replaces the old one)")
        elif attr == "pods_reach_listener_unchanged":
            group.add_argument(flag, dest=attr, action=argparse.BooleanOptionalAction, default=None,
                               help="say that the cluster's network does not change the address a pod's traffic to the controller comes from; on change, --no-pods-reach-listener-unchanged takes that back")
        else:
            group.add_argument(flag, dest=attr, default=None, type=int if attr in _INTS else str, help=f"optional: {flag[2:].replace('-', ' ')}")
    if verb == "add":
        for attr, flag, what in _ENDPOINT_FLAGS:
            group.add_argument(flag, dest=attr, default=None, help=what, **({"type": int} if attr in _INTS else {}))
        group.add_argument("--certificate", metavar="FILE", help="the model server's certificate (one PEM certificate); it is pinned, and the pods reach the server over https only")
        group.add_argument("--plain-http-statement", metavar="TEXT", help="instead of --certificate: your written statement that prompts and code may cross the network unencrypted and that the server is not authenticated")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="guided form: print the plan and its digest and write nothing (exit 4); this is also what happens without --confirm")
    mode.add_argument("--confirm", metavar="DIGEST", help="guided form: carry out the planned change (the digest printed by the plan)")


def is_guided(args: argparse.Namespace) -> bool:
    """True when any guided option was given; refuses a mix with ``--config``."""
    named = [flag for attr, flag, _w in (*_SETTINGS, *((a, f, "") for a, f in _OPTIONAL), *_ENDPOINT_FLAGS)
             if getattr(args, attr, None) is not None]
    named += [flag for attr, flag in (("certificate", "--certificate"), ("plain_http_statement", "--plain-http-statement"), ("plan", "--plan"), ("confirm", "--confirm"))
              if getattr(args, attr, None)]
    if args.config is not None and named:
        raise _refusal(f"--config cannot be combined with the guided options ({', '.join(named[:3])}).", "it is unclear which one should win.",
                       "Use --config FILE alone, or drop it and give the settings as options.")
    return args.config is None


def _ask(question: str) -> str:
    from .cluster_endpoint_cli import _ask as ask
    return ask(question)


def _at_a_terminal() -> bool:
    from .cluster_endpoint_cli import _at_a_terminal as at_a_terminal
    return at_a_terminal()


def _missing(args: argparse.Namespace) -> list[tuple[str, str, str]]:
    """Required values not given, in asking order (add only); the API settings are not needed for in-cluster access."""
    skip = {"server", "ca_certificate", "key"} if args.access == "in-cluster" else set()
    return [item for item in (*_SETTINGS, *_ENDPOINT_FLAGS) if item[0] not in skip and getattr(args, item[0], None) in (None, "")]


def _complete(args: argparse.Namespace) -> None:
    """Missing values are asked for at a terminal; with no terminal the command refuses once, naming every missing option."""
    missing = _missing(args)
    needs_trust = not args.certificate and not args.plain_http_statement
    if not missing and not needs_trust:
        return
    if not _at_a_terminal():
        flags = [flag for _a, flag, _w in missing] + (["--certificate FILE (or --plain-http-statement TEXT)"] if needs_trust else [])
        raise _refusal(f"These options were not given: {', '.join(flags)}.", "the controller does not guess a cluster's address, image, network or model server.",
                       "Add them to the command, or run it at a terminal and it will ask. To give the whole configuration as a file, use --config FILE.")
    try:
        while True:
            pending = _missing(args)
            if not pending:
                break
            attr, flag, what = pending[0]
            answer: Any = _ask(f"{flag}: {what}: ")
            if attr in _INTS:
                try:
                    answer = int(answer)
                except ValueError:
                    raise _refusal(f"{flag} {answer[:40]!r} is not a whole number.", "it is stored as a number.", "Run the command again and give a number.") from None
            if attr == "access" and answer not in ("in-cluster", "outside"):
                raise _refusal(f"--access {answer[:40]!r} is not in-cluster or outside.", "the controller reaches the cluster's API one of those two ways.", "Run the command again and answer with one of them.")
            if answer in ("", None):
                raise _refusal(f"No value was given for {flag}.", "the controller does not guess these values.", "Run the command again and answer, or give the options on the command line.")
            setattr(args, attr, answer)
        if needs_trust:
            path = _ask("--certificate: the path of the model server's certificate (PEM), or leave empty for plain, unencrypted HTTP: ")
            if path:
                args.certificate = path
            else:
                args.plain_http_statement = _ask("--plain-http-statement: a sentence saying you accept unencrypted, unauthenticated traffic to this server on your own network: ")
    except (EOFError, KeyboardInterrupt):
        raise _refusal("No answer was given.", "the controller does not guess these values.", "Run the command again and answer, or give the options on the command line.") from None


def _canaries(items: list[str]) -> list[dict[str, Any]]:
    out = []
    for item in items:
        address, _sep, port = item.rpartition(":")
        if not address or not port.isdigit():
            raise _refusal(f"--canary {item[:60]!r} is not ADDRESS:PORT.", "a canary is an address and port a pod must not be able to reach.", "Write it like 10.0.0.99:443.")
        out.append({"address": address, "port": int(port)})
    return out


def _ca_pem(path: str) -> str:
    from .setup_endpoint import _read_certificate_file
    import ssl
    return ssl.DER_cert_to_PEM_cert(_read_certificate_file(path, "--ca-certificate")).strip() + "\n"


def _set_optional(body: dict[str, Any], args: argparse.Namespace) -> None:
    resources = body.setdefault("resources", {"requests": {}, "limits": {}})
    for section, name, attr in (("requests", "cpu", "cpu_request"), ("requests", "memory", "memory_request"), ("limits", "cpu", "cpu_limit"), ("limits", "memory", "memory_limit")):
        if getattr(args, attr, None) is not None:
            resources.setdefault(section, {})[name] = getattr(args, attr)
    for key in ("active_deadline_seconds", "start_window_seconds", "work_volume_size", "tmp_size", "namespace", "image", "architecture", "agent_executable", "isolation"):
        if getattr(args, key, None) is not None:
            body[key] = getattr(args, key)
    if args.canary is not None:
        body["canaries"] = _canaries(args.canary)
    if args.pods_reach_listener_unchanged is True:
        body["pods_reach_listener_unchanged"] = True
    elif args.pods_reach_listener_unchanged is False:        # --no-...: the default (false) is stored by leaving the key out
        body.pop("pods_reach_listener_unchanged", None)
    controller = dict(body.get("controller") or {})
    for attr, key in (("controller_address", "address"), ("controller_port", "port"), ("controller_server_name", "server_name")):
        if getattr(args, attr, None) is not None:
            controller[key] = getattr(args, attr)
    if controller:
        body["controller"] = controller


def _access(args: argparse.Namespace, stored: dict[str, Any] | None) -> dict[str, Any] | None:
    """The new ``access`` block (None: leave the stored one).  Settings that do not belong to the mode are passed on, so ``parse_config`` refuses them in its own words."""
    named = {key: value for key, value in (("server", args.server), ("key", args.key)) if value is not None}
    if args.ca_certificate is not None:
        named["ca_certificate_pem"] = _ca_pem(args.ca_certificate)
    if stored is None:
        return {"mode": args.access, **named}
    if args.access is None and not named:
        return None
    mode = args.access or stored.get("mode")
    return {**(stored if stored.get("mode") == mode else {}), "mode": mode, **named}


def _entry(args: argparse.Namespace) -> tuple[dict[str, Any], str | None]:
    from . import cluster_endpoint_cli
    shim = argparse.Namespace(name=args.endpoint_name, address=args.endpoint_address, port=args.endpoint_port, model_identity=args.endpoint_model_identity,
                              served_model_id=args.endpoint_served_model_id, certificate=args.certificate, plain_http_statement=args.plain_http_statement)
    return cluster_endpoint_cli._entry(shim)


def _pem_facts(pem: str) -> dict[str, Any]:
    from .machine_ca import pem_to_der
    try:
        der = pem_to_der(pem)
    except Exception:  # noqa: BLE001 - display only; parse_config refuses a bad certificate in its own words
        return {"sha256_of_pem_text": hashlib.sha256(pem.strip().encode()).hexdigest(), "subject": "not shown"}
    facts: dict[str, Any] = {"sha256": hashlib.sha256(der).hexdigest()}      # the DER digest, as the model-server pins use
    try:
        from .setup_endpoint import describe_certificate
        facts["subject"] = describe_certificate(der).get("subject", "")
    except Exception:  # noqa: BLE001 - a display nicety only; the digest does not depend on it
        facts["subject"] = "not shown"
    return facts


def _shown(body: dict[str, Any]) -> dict[str, Any]:
    """The body for display: certificates as their sha256 and subject, never the PEM."""
    shown = copy.deepcopy(body)
    access = shown.get("access", {})
    if "ca_certificate_pem" in access:
        access["ca_certificate"] = _pem_facts(access.pop("ca_certificate_pem"))
    for item in shown.get("model_endpoints", []):
        if "tls" in item:
            item["tls"] = {"pin_sha256": item["tls"].get("pin_sha256") or item["tls"].get("ca_pem_sha256")}
    return shown


def make_plan(args: argparse.Namespace, stored: Any | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(plan, new_body)``; validates with ``parse_config`` and refuses in plain words, writing nothing."""
    from .kube_config import parse_config
    statement_sha: str | None = None
    if stored is None:
        body: dict[str, Any] = {"schema_version": "1.0"}
        access = _access(args, None)
        if access is not None:
            body["access"] = access
        _set_optional(body, args)
        entry, statement_sha = _entry(args)
        body["model_endpoints"] = [entry]
        body["insecure_network"] = "tls" not in entry
    else:
        body = copy.deepcopy(stored.config.body)
        access = _access(args, body.get("access") or {})
        if access is not None:
            body["access"] = access
        _set_optional(body, args)
    parsed = parse_config(json.loads(json.dumps(body)), submitted=True)
    plan: dict[str, Any] = {"action": args.cluster_command, "cluster_id": args.cluster_id}
    if stored is None:
        plan["configuration"] = _shown(body)
    else:
        old, new = stored.config.body, parsed.body
        changed = sorted(key for key in set(old) | set(new) if old.get(key) != new.get(key))
        if not changed:
            raise _refusal("The settings you gave are the ones the cluster already has.", "a new version would be identical, and a new version has to be checked again.", "Name a setting that differs, or leave the cluster as it is.")
        plan.update(based_on_version=stored.version, based_on_digest=stored.digest, changed={key: {"before": _shown({key: old.get(key)} if key != "access" else {"access": old.get(key) or {}}).get(key), "after": _shown({key: new.get(key)}).get(key)}
                                                                                      for key in changed})
    plan["plain_http_statement_sha256"] = statement_sha
    plan["digest"] = hashlib.sha256(json.dumps({"plan": {key: value for key, value in plan.items() if key != "digest"}, "body": body}, sort_keys=True).encode()).hexdigest()
    return plan, body


def _refuse_a_taken_id(database: Any, cluster_id: str) -> None:
    """At plan time, the same refusal ``ClusterStore.add`` gives at --confirm when any machine (a cluster or not) already has this ID."""
    if database.query("SELECT 1 FROM machine_identities WHERE machine_id=?", (cluster_id,)):
        raise _refusal(f"A machine called {cluster_id} already exists.", "each cluster needs an ID no other machine uses.",
                       f"Choose another ID for the cluster (for example {cluster_id}-2), or change this one with `forgecommand cluster change --cluster-id {cluster_id}`.")


def run_guided(args: argparse.Namespace) -> int:
    from . import cli
    from .database import ReadOnlyDatabase
    from .kube_cluster import ClusterStore
    verb = args.cluster_command
    try:
        confirm = (args.confirm or "").strip().lower() or None
        if confirm is not None and len(confirm) != DIGEST_TEXT:
            raise _refusal("--confirm needs the 64-character digest that the plan printed.", "it binds the change to what you read.", "Run the same command without --confirm and copy the digest.")
        if verb == "add":
            _complete(args)
        elif not any(getattr(args, attr, None) is not None for attr in SETTING_ATTRS):
            raise _refusal("No setting to change was named.", "the new version is built from the current one, changing only what you name.",
                           "Name at least one setting, for example --image, or give the whole configuration with --config FILE.")
        if confirm is None:
            stored = None
            settings, _path = cli._readable_database(args, f"cluster {verb}")
            database = ReadOnlyDatabase(settings.database)
            if verb == "change":
                stored = ClusterStore(database).current(args.cluster_id)
            else:
                _refuse_a_taken_id(database, args.cluster_id)
            plan, _body = make_plan(args, stored)
            more = ["Nothing was changed. To make this change run the same command again with --confirm " + plan["digest"]]
            if verb == "add":
                more.append("The cluster starts quarantined. Add more model servers afterward with `forgecommand cluster endpoint add`.")
            else:
                more.append("It stores a new configuration version; the cluster then takes no new steps until `cluster check` and its test job pass again.")
            cli.emit({"status": "PLAN", **plan, "next": more})
            return cli.EXIT_CONFIRMATION_REQUIRED
        controller, _state_dir, principal = cli._workstation_controller(args)
        stored = controller.clusters.current(args.cluster_id) if verb == "change" else None  # type: ignore[attr-defined]
        plan, body = make_plan(args, stored)
        if confirm != plan["digest"]:
            raise _refusal("That digest is not for the present plan.", "the request (or the cluster's stored configuration) changed since the plan was shown, so what you read is not what would be stored.",
                           "Run the command again without --confirm to see the new plan and its digest.")
        reason = args.reason + (f" (plain-HTTP statement sha256 {plan['plain_http_statement_sha256']})" if plan["plain_http_statement_sha256"] else "")
        method = controller.cluster_add if verb == "add" else controller.cluster_change  # type: ignore[attr-defined]
        result = method(args.cluster_id, json.dumps(body), actor=principal.principal_id, reason=reason)
        if verb == "add":
            result["next"] = [*result.get("next", []), "To add more model servers: forgecommand cluster endpoint add --cluster-id " + args.cluster_id]
        cli.emit(result)
        return cli.EXIT_OK
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except ConductorError as exc:
        cli._emit_error("CLUSTER_FAILURE", str(exc))
        return cli.EXIT_REFUSED
