"""``forgecommand cluster ...``: Kubernetes clusters that run agents as pods (Stage 18b, D-037, D-045).

* ``cluster example``: an example configuration to start from (nothing in it is a default for any cluster, registry, address or model).
* ``cluster add`` / ``cluster change``: store a cluster's configuration (an administrator, at the workstation).  A cluster starts quarantined; a change is a new version that has to be
  checked and has to pass its test job again before the cluster gets work.
* ``cluster check``: permissions, network policy and a probe pod, with the fix for anything that fails.
* ``cluster show``: where each cluster stands.
* ``cluster rbac --print`` and ``cluster policy --print``: the Role and the network policy the cluster's operator applies.  ForgeCommand prints them and never applies them: it has no right
  to make policies, Secrets, namespaces or roles.

A cluster is approved with the machine commands (``machine approve``), exactly like a worker.  Kubernetes stays off until an administrator adds a cluster.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .errors import ConductorError


_CLUSTER_ID_HELP = "ID of a cluster added with `cluster add` (see `forgecommand cluster show`)"


def add_parser(sub: Any) -> None:
    cluster = sub.add_parser("cluster", help="Kubernetes clusters that run agents as pods: add one, check it, see where it stands (approve it with `machine approve`)")
    cluster_sub = cluster.add_subparsers(dest="cluster_command", required=True)
    cluster_sub.add_parser("example", help="print an example cluster configuration (JSON) to start from; nothing in it is a default")
    for verb, words in (("add", "add a cluster (administrator); it is quarantined until it has been checked and approved"),
                        ("change", "give a cluster a new configuration version (administrator); it gets no new steps until that version is checked and passes its test job again")):
        parser = cluster_sub.add_parser(verb, help=words)
        parser.add_argument("--cluster-id", required=True, help="the cluster's ID (lower-case letters, digits and dashes, for example example-cluster)")
        parser.add_argument("--config", metavar="FILE", help="automation: the whole configuration as JSON (see `forgecommand cluster example`); - reads it from standard input. Without it, give the settings as options (guided form)")
        parser.add_argument("--reason", default="set at the workstation", help="why, in a few words (kept with the version)")
        from . import cluster_guided_cli
        cluster_guided_cli.add_arguments(parser, verb)
    check = cluster_sub.add_parser("check", help="check a cluster: its permissions, its network policy and a probe pod that shows what a pod can and cannot reach")
    check.add_argument("--cluster-id", required=True, help=_CLUSTER_ID_HELP)
    show = cluster_sub.add_parser("show", help="show the clusters, or one cluster in detail: its configuration version, its last check, its isolation and its pods")
    show.add_argument("--cluster-id", help=_CLUSTER_ID_HELP + " (default: list all clusters)")
    rbac = cluster_sub.add_parser("rbac", help="print the Role and RoleBinding the cluster's operator applies for the controller's account (ForgeCommand never applies them)")
    rbac.add_argument("--print", dest="print_manifest", action="store_true", required=True, help="print the manifests (this command never changes a cluster)")
    rbac.add_argument("--cluster-id", required=True, help=_CLUSTER_ID_HELP)
    rbac.add_argument("--subject", default="forgecommand-controller", help="the service account (or user) the controller acts as (default forgecommand-controller)")
    rbac.add_argument("--subject-kind", choices=["ServiceAccount", "User"], default="ServiceAccount")
    rbac.add_argument("--subject-namespace", help="the service account's namespace, when it is not the pods' namespace")
    policy = cluster_sub.add_parser("policy", help="print the network policy the cluster's operator applies: pods may reach only the declared model servers and the controller's listener")
    policy.add_argument("--print", dest="print_manifest", action="store_true", required=True, help="print the manifest (this command never changes a cluster)")
    policy.add_argument("--cluster-id", required=True, help=_CLUSTER_ID_HELP)
    from . import cluster_endpoint_cli
    cluster_endpoint_cli.add_parser(cluster_sub)


def _raw(value: Any) -> None:
    """Print a manifest or an example exactly as JSON, so it can be piped to the cluster's tools or saved; plain English adds nothing around it (and, holding no secret and being
    reproducible from the stored configuration, it is not copied into the command log, so no "logged to" note follows it either)."""
    print(json.dumps(value, indent=2, sort_keys=True))


_CONFIG_LIMIT = 40_000  # characters; the same bound for a named file and for standard input


def _read_config(path: str) -> str:
    too_large = (f"The configuration given with --config {path[:100]!r} is larger than {_CONFIG_LIMIT:,} characters, which is far more than a "
                 "cluster configuration needs. Check you named the right file. Nothing was changed.")
    try:
        if path == "-":
            text = sys.stdin.read(_CONFIG_LIMIT + 1)
            if len(text) > _CONFIG_LIMIT:
                raise ConductorError(too_large)
            return text
        source = Path(path).expanduser()
        if source.exists() and not source.is_file():
            raise ConductorError(f"The configuration file {path[:100]!r} is not a regular file. Name the cluster configuration JSON file, or use - to read it from standard input. Nothing was changed.")
        with source.open("rb") as handle:  # never read more than the bound, whatever the file claims its size is
            raw = handle.read(_CONFIG_LIMIT * 4 + 1)
        if len(raw) > _CONFIG_LIMIT * 4:
            raise ConductorError(too_large)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConductorError(f"The configuration file {path[:100]!r} could not be read ({type(exc).__name__}). Nothing was changed.") from None
    if len(text) > _CONFIG_LIMIT:
        raise ConductorError(too_large)
    return text


def run_cluster(args: argparse.Namespace) -> int:
    from . import cli
    from .kube_cluster import ClusterStore, describe_cluster
    verb = args.cluster_command
    try:
        if verb == "example":
            from .kube_config import EXAMPLE
            _raw(EXAMPLE)
            return 0
        if verb == "endpoint":
            from . import cluster_endpoint_cli
            return cluster_endpoint_cli.run_endpoint(args)
        if verb in ("show", "rbac", "policy"):
            from .database import ReadOnlyDatabase
            settings, _path = cli._readable_database(args, f"cluster {verb}")
            database = ReadOnlyDatabase(settings.database)
            store = ClusterStore(database)
            if verb == "show":
                if args.cluster_id:
                    cli.emit(describe_cluster(database, store, args.cluster_id, detail=True))
                else:
                    cli.emit({"clusters": [describe_cluster(database, store, item) for item in store.ids()]})
                return 0
            from .kube_pod_spec import build_network_policy, build_rbac
            stored = store.current(args.cluster_id)
            if verb == "policy":
                _raw(build_network_policy(stored.config, args.cluster_id))
                print("Apply this in the cluster yourself, for example with `kubectl apply -f -`; ForgeCommand never applies it. The controller checks it before each step.", file=sys.stderr)
            else:
                _raw({"apiVersion": "v1", "kind": "List", "items": build_rbac(stored.config.namespace, args.subject, subject_kind=args.subject_kind, subject_namespace=args.subject_namespace)})
                print("Apply this in the cluster yourself, for example with `kubectl apply -f -`; ForgeCommand never applies it.", file=sys.stderr)
            return 0
        if verb in ("add", "change"):
            from . import cluster_guided_cli
            if cluster_guided_cli.is_guided(args):
                return cluster_guided_cli.run_guided(args)
        controller, _state_dir, principal = cli._workstation_controller(args)
        actor = principal.principal_id  # type: ignore[attr-defined]
        if verb == "add":
            cli.emit(controller.cluster_add(args.cluster_id, _read_config(args.config), actor=actor, reason=args.reason))  # type: ignore[attr-defined]
        elif verb == "change":
            cli.emit(controller.cluster_change(args.cluster_id, _read_config(args.config), actor=actor, reason=args.reason))  # type: ignore[attr-defined]
        else:
            result = controller.cluster_check(args.cluster_id, actor=actor)  # type: ignore[attr-defined]
            cli.emit(result)
            return 0 if result["passed"] else cli.EXIT_REFUSED
        return 0
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except ConductorError as exc:
        cli._emit_error("CLUSTER_FAILURE", str(exc))
        return cli.EXIT_REFUSED
