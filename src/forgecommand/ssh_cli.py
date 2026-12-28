"""``forgecommand ssh-machine ...``: machines the controller reaches over SSH (Stage 18c, D-037, D-046).

SSH is the fallback for a machine that cannot connect out to the controller.  It is off until an administrator adds a machine, and the controller never connects to a host key it has not been
given: the machine's public host key (or its fingerprint) is pinned **before the first connection**.

* ``ssh-machine add``: add a machine (administrator, at the workstation).  It is quarantined until it is checked and approved.  The private key is a stored key (``secrets add NAME --purpose ssh``).
* ``ssh-machine change``: give the machine a new configuration version (for example after its host key changed); it gets no new steps until that version is checked and its test job passes again.
* ``ssh-machine check``: connect, take the worker's hello and report, and run the same self-test any worker must pass.
* ``ssh-machine show``: where each machine stands (pinned key, session, last contact).
* ``ssh-machine authorized-key --print``: the ``authorized_keys`` line for the worker's account on the machine.  ForgeCommand prints it and never installs it.

A machine is approved with the machine commands (``machine approve``), exactly like a worker.
"""
from __future__ import annotations

import argparse
from typing import Any

from .errors import ConductorError


def add_parser(sub: Any) -> None:
    ssh = sub.add_parser("ssh-machine", help="machines reached over SSH when they cannot connect out: add one, pin its host key, check it, see where it stands (approve it with `machine approve`)")
    ssh_sub = ssh.add_subparsers(dest="ssh_command", required=True)
    for verb, words in (("add", "add an SSH machine (administrator); it is quarantined until it is checked and approved"),
                        ("change", "give an SSH machine a new configuration version (administrator); it gets no new steps until that version is checked and passes its test job again")):
        parser = ssh_sub.add_parser(verb, help=words)
        parser.add_argument("--machine-id", required=True, help="the machine's ID (lower-case letters, digits and dashes, for example example-machine)")
        parser.add_argument("--host", required=verb == "add", help="the name or address the controller reaches the machine at (for example ssh.example.test)")
        parser.add_argument("--port", type=int, default=22 if verb == "add" else None, help="the SSH port (default 22)" if verb == "add" else "the SSH port")
        parser.add_argument("--user", required=verb == "add", help="the worker's own account on the machine (an account with a locked password and no other use)")
        parser.add_argument("--key", required=verb == "add", dest="key_name", metavar="NAME", help="the stored key the controller signs in with (forgecommand secrets add NAME --purpose ssh ...)")
        pin = parser.add_mutually_exclusive_group(required=verb == "add")
        pin.add_argument("--host-key", metavar="LINE", help="the machine's whole public host key line, for example the contents of /etc/ssh/ssh_host_ed25519_key.pub (pinned before the first connection)")
        pin.add_argument("--host-key-fingerprint", metavar="SHA256:...", help="the host key's fingerprint (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub); the key is looked up and pinned only if it matches")
        parser.add_argument("--reason", default="set at the workstation", help="why, in a few words (kept with the version)")
    check = ssh_sub.add_parser("check", help="check an SSH machine: connect with the pinned host key, take the worker's report and run the self-test every worker must pass")
    check.add_argument("--machine-id", required=True)
    show = ssh_sub.add_parser("show", help="show the SSH machines, or one in detail: its pinned host key, its session, its last contact and its last check")
    show.add_argument("--machine-id")
    key = ssh_sub.add_parser("authorized-key", help="print the authorized_keys line for the worker's account on the machine (ForgeCommand never installs it)")
    key.add_argument("--print", dest="print_line", action="store_true", required=True, help="print the line (this command never changes a machine)")
    key.add_argument("--machine-id", required=True)
    key.add_argument("--worker-program", metavar="PATH", help="the full path of the worker program on the machine, ending in /forgecommand-worker (the worker's install and setup print it)")
    key.add_argument("--worker-root", metavar="PATH", help="the worker's state folder on the machine, an absolute path (the line forces `PROGRAM --root PATH stdio`)")
    key.add_argument("--from", dest="controller_address", metavar="ADDRESS", help="the controller's address as the machine sees it (an address, name or pattern for from=; only that address may use the key)")


def run_ssh_machine(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.ssh_command
    try:
        if verb == "show":
            from .database import ReadOnlyDatabase
            from .ssh_machines import SshStore, describe_ssh_machine
            settings, _path = cli._readable_database(args, "ssh-machine show")
            database = ReadOnlyDatabase(settings.database)
            store = SshStore(database)
            if args.machine_id:
                cli.emit(describe_ssh_machine(database, store, args.machine_id, detail=True))
            else:
                cli.emit({"machines": [describe_ssh_machine(database, store, item) for item in store.ids()]})
            return 0
        controller, _state_dir, principal = cli._workstation_controller(args)
        actor = principal.principal_id  # type: ignore[attr-defined]
        if verb == "add":
            cli.emit(controller.ssh_add(args.machine_id, host=args.host, port=args.port, user=args.user, key_name=args.key_name, host_key=args.host_key,  # type: ignore[attr-defined]
                                        host_key_fingerprint=args.host_key_fingerprint, actor=actor, reason=args.reason))
        elif verb == "change":
            cli.emit(controller.ssh_change(args.machine_id, host=args.host, port=args.port, user=args.user, key_name=args.key_name, host_key=args.host_key,  # type: ignore[attr-defined]
                                           host_key_fingerprint=args.host_key_fingerprint, actor=actor, reason=args.reason))
        elif verb == "authorized-key":
            result = controller.ssh_authorized_key(args.machine_id, worker_root=args.worker_root, controller=args.controller_address,
                                                worker_program=args.worker_program)  # type: ignore[attr-defined]
            cli.emit(result)
        else:
            result = controller.ssh_check(args.machine_id, actor=actor)  # type: ignore[attr-defined]
            cli.emit(result)
            return 0 if result["passed"] else cli.EXIT_REFUSED
        return 0
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except ConductorError as exc:
        cli._emit_error("SSH_MACHINE_FAILURE", str(exc))
        return cli.EXIT_REFUSED
