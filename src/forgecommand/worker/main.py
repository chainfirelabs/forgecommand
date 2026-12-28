"""``forgecommand-worker``: enroll this machine with a controller, run as its worker, test itself, or say how it stands (Stage 18a).

Plain English by default (what happened, why it matters, what to do next, with the exact command); ``--json`` prints the structured result.  The worker runs as its own unprivileged
user with its own state folder (``--root``), and holds no git credentials.
"""
from __future__ import annotations

import argparse
import fcntl
import functools
import getpass
import json
import logging
import os
import re
import signal
import sys
import threading
from pathlib import Path
from typing import Any, Callable

from .. import __version__
from ..enrollment import parse_code
from ..errors import ConductorError
from ..machine_ca import MachineAuthorityError
from ..worker_protocol import ENROLL_PATH, NEXT_PATH
from .client import ControllerClient, ControllerUnreachable, fetch_authority
from .config import WorkerConfig, load_config
from .identity import WorkerIdentity
from .runner import WorkerRunner
from .selftest import build_report, run_self_test, summary_lines
from .services import MACHINE_ID_PATTERN, SERVICES_PATH, ServicesError, ServiceRunner, load_services, polkit_rule

DEFAULT_ROOT_NAME = ".local/state/forgecommand-worker"


def _default_root() -> str:
    return os.environ.get("FORGECOMMAND_WORKER_ROOT") or str(Path.home() / DEFAULT_ROOT_NAME)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="forgecommand-worker", description="The ForgeCommand worker: runs agents for a controller on this machine, inside the same sandbox the controller uses.")
    parser.add_argument("--version", action="version", version=f"forgecommand-worker {__version__}")
    parser.add_argument("--root", default=_default_root(), help="this worker's own state folder (default: $FORGECOMMAND_WORKER_ROOT or ~/.local/state/forgecommand-worker)")
    parser.add_argument("--json", action="store_true", help="print structured JSON instead of plain English")
    sub = parser.add_subparsers(dest="command", required=True)
    enroll = sub.add_parser("enroll", help="enroll this machine with a controller using a one-time code; it then waits, quarantined, for an administrator or operator to approve it")
    enroll.add_argument("--controller", required=True, metavar="HOST:PORT", help="the controller's worker address, for example worker.example.test:9443")
    enroll.add_argument("--code", required=True, help="the one-time enrollment code an administrator made (forgecommand machine code create); give - to read it from standard input, which keeps it out of the process list")
    enroll.add_argument("--server-name", help="the name in the controller's certificate, when it differs from the host in --controller")
    enroll.add_argument("--machine-id", help="(checked against the code; the code decides the ID)")
    setup = sub.add_parser("setup", help="set this machine up step by step: asks what it is for, the controller's worker address and the one-time code, tests itself for that, and enrolls; a model host then waits for its telemetry grant")
    setup.add_argument("--resume", action="store_true", help="continue a setup that stopped (it skips the steps already done and checks the enrollment first)")
    reset = sub.add_parser("reset", help="undo what `setup` wrote for a model host: stop and remove its user unit (only if unchanged) and its progress record; prints, never runs, the commands for the rest")
    which = reset.add_mutually_exclusive_group(required=True)
    which.add_argument("--plan", action="store_true", help="show what would be kept and removed, and the plan's digest (this changes nothing)")
    which.add_argument("--confirm", metavar="DIGEST", help="carry out the plan with exactly this digest (it is built again first, and refused if it differs); it never asks a question")
    upgrade = sub.add_parser("upgrade", help="move this worker's user unit to the release you run this from (a worker that `setup` started as a user unit): without --confirm it shows the plan and asks once")
    upgrade.add_argument("--confirm", metavar="DIGEST", help="carry out the plan with exactly this digest (it is built again first, and refused if it differs); it asks no question")
    front = sub.add_parser("front", help="set or clear the TLS front address in this worker's configuration: without --confirm it shows the plan and its digest and changes nothing")
    change = front.add_mutually_exclusive_group(required=True)
    change.add_argument("--set", dest="set_address", metavar="IP", help="the private address of this machine on which the controller reaches the model, for example 192.168.1.20")
    change.add_argument("--clear", action="store_true", help="run no TLS front")
    front.add_argument("--confirm", metavar="DIGEST", help="carry out the plan with exactly this digest (it is built again first, and refused if it differs)")
    from .endpoints_cmd import add_parser as add_endpoint_parser
    add_endpoint_parser(sub)
    from .space_guard_reset import add_parser as add_space_guard_reset_parser
    add_space_guard_reset_parser(sub)
    from .space_guard_reset import add_release_parser as add_space_guard_release_parser
    add_space_guard_release_parser(sub)
    sub.add_parser("run", help="connect to the controller and take its jobs until stopped (run this as a service)")
    sub.add_parser("stdio", help="(the command an SSH machine's authorized_keys line forces) serve one session to the controller over standard input and output, until it ends")
    rules = sub.add_parser("service-rules", help="the polkit rule that lets this account restart exactly the model services listed in " + SERVICES_PATH + " (printed, never installed)")
    rules.add_argument("--print", dest="print_rules", action="store_true", required=True, help="print the rule (this command changes nothing)")
    rules.add_argument("--services-file", default=None, help="the list of restartable services (default: the services_file in this worker's worker.json, else " + SERVICES_PATH + ")")
    rules.add_argument("--user", help="the worker's account name (default: the account running this command)")
    sub.add_parser("self-test", help="check that this machine can run an agent safely: the sandbox, its network restriction, read-only system folders, git and the agent program")
    sub.add_parser("status", help="show this machine's enrollment, its certificate, what the controller says about it, and the jobs it holds")
    pod = sub.add_parser("pod", help="(a Kubernetes pod's command, set by the Job ForgeCommand makes) redeem the pod's one-use credential, prove the pod is cut off and isolated, run its one step, end")
    pod.add_argument("--probe", action="store_true", help="the pod of `forgecommand cluster check`: show what this pod can and cannot reach, and run nothing")
    return parser


def _say(args: argparse.Namespace, value: dict[str, Any], lines: list[str]) -> None:
    print(json.dumps(value, indent=2, sort_keys=True) if args.json else "\n".join(lines))


def cmd_enroll(args: argparse.Namespace) -> int:
    return enroll_machine(args)


def enroll_machine(args: argparse.Namespace, *, self_test: dict[str, Any] | None = None, closing: Callable[[str, Path], list[str]] | None = None, role: str | None = None) -> int:
    """Enroll with the controller (``enroll`` and ``setup`` both end here).  ``self_test`` is a result already shown to the person; ``closing`` words the lines after success; ``role`` (setup's model-host path only) is sent in the request, and absent it the body is the work-machine body."""
    root = Path(args.root).expanduser()
    config = load_config(root)
    if (root / "transport").is_file() and (root / "transport").read_text(encoding="utf-8").strip() == "ssh":
        raise ConductorError(f"{root} belongs to an SSH machine's worker, and a root is either that or a worker that connects out, never both. Use another folder with `--root`.")
    if args.code == "-":
        args.code = sys.stdin.readline(4096).strip()    # one line; a code on the command line is visible to other accounts while the command runs
    token, _secret, fingerprint = parse_code(args.code)
    candidate = config.with_changes(controller=args.controller, server_name=args.server_name or config.server_name)
    host, port = candidate.host_and_port()
    try:
        offered = fetch_authority(host, port, server_name=candidate.server_name)
    except ControllerUnreachable as exc:
        _say(args, {"error": str(exc)}, [f"Enrollment did not start: {exc}", "Check the controller address and that its worker listener is running, then run this again."])
        return 1
    identity = WorkerIdentity(candidate.identity_dir)
    try:
        identity.store_authority(str(offered.get("authority_pem") or ""), fingerprint, pending=True)
    except MachineAuthorityError as exc:
        _say(args, {"error": str(exc)}, [f"Enrollment stopped: {exc}"])
        return 1
    request = identity.make_request()
    report = build_report(candidate, self_test=self_test)
    client = ControllerClient(host, port, authority_path=identity.pending_authority_path, server_name=candidate.server_name)
    try:
        body: dict[str, Any] = {"code": args.code, "certificate_request": request, "report": report}
        if role is not None:
            body["role"] = role
        answer = client.post_json(ENROLL_PATH, body)
    except ControllerUnreachable as exc:
        _say(args, {"error": str(exc)}, [f"Enrollment did not finish: {exc}", "Run the same command again; the code is still unused unless the controller said otherwise."])
        return 1
    if answer.status != 200:
        code, message = answer.error()
        _say(args, {"error": {"code": code, "message": message}}, [f"The controller did not enroll this machine: {message or code}"])
        return 1
    data = answer.json()
    if args.machine_id and args.machine_id != data.get("machine_id"):
        _say(args, {"error": "machine id mismatch"}, [f"The enrollment code is for {data.get('machine_id')}, not {args.machine_id}, so nothing was kept on this machine. "
                                                     "Make a code for the machine ID you meant (forgecommand machine code create --machine-id ID) and enroll again."])
        identity.pending_authority_path.unlink(missing_ok=True)
        return 1
    try:
        identity.store_certificate(str(data["certificate_pem"]))
    except MachineAuthorityError as exc:
        _say(args, {"error": str(exc)}, [f"Enrollment stopped: {exc}"])
        return 1
    identity.promote_authority()
    final = candidate.with_changes(machine_id=str(data["machine_id"]))
    final.save()
    if closing is not None:
        _say(args, {"enrolled": True, "machine_id": data["machine_id"], "state": data["state"], "token": token}, closing(str(data["machine_id"]), root))
        return 0
    _say(args, {"enrolled": True, "machine_id": data["machine_id"], "state": data["state"], "token": token},
         [f"Enrolled as {data['machine_id']}. This machine is quarantined: the controller can see it but gives it no work.",
          "What to do next: an administrator or an operator approves it with:",
          f"    forgecommand machine approve --machine-id {data['machine_id']} --trust-zone restricted --repository REPOSITORY --concurrency 1 --actor operator --reason 'new machine'",
          f"Then start the worker service on this machine: forgecommand-worker --root {root} run"])
    return 0


_ROOT_LOCKS: list[int] = []


def hold_root(root: Path, mode: str) -> None:
    """Take the exclusive lock on the worker's root and note what the root is for.  A root is **either** a worker that connects out **or** an SSH machine's worker (never both), and only one
    process of it runs at a time; the lock lasts as long as the process (it is close-on-exec, so no child keeps it)."""
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    marker = root / "transport"
    kind = marker.read_text(encoding="utf-8").strip() if marker.is_file() else None
    enrolled = WorkerIdentity(root / "identity").has_certificate()
    if mode == "ssh" and (kind == "listener" or enrolled):
        raise ConductorError(f"{root} belongs to a worker that connects out to a controller (it is enrolled), and a root is either that or an SSH machine's worker, never both. "
                             "Give the SSH machine its own folder: use `--root` with another path in its authorized_keys line.")
    if mode == "listener" and kind == "ssh":
        raise ConductorError(f"{root} belongs to an SSH machine's worker, and a root is either that or a worker that connects out, never both. Use another folder with `--root`.")
    descriptor = os.open(root / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        raise ConductorError(f"This worker's folder {root} already has a session open (a worker holds it), so this one was not started. If the controller's session dropped a moment ago, "
                             "the old one is still ending; the controller connects again in a few seconds.") from None
    _ROOT_LOCKS.append(descriptor)
    marker.write_text("ssh\n" if mode == "ssh" else "listener\n", encoding="utf-8")
    os.chmod(marker, 0o600)


def this_process_only(act: Callable[[], None]) -> Callable[[int, Any], None]:
    """A signal handler that acts only in the process that installed it.  A child forked from this process (a bounded probe of a model server, say, run in a forked process that its parent ends with
    SIGTERM) inherits the handler and the descriptors it writes to; run there, the handler would tell the *parent* to stop.  In such a child the signal does what it would have done without a
    handler: the default action is restored and the signal sent again."""
    owner = os.getpid()

    def handler(number: int, _frame: Any) -> None:
        if os.getpid() != owner:
            signal.signal(number, signal.SIG_DFL)
            os.kill(os.getpid(), number)
            return
        act()
    return handler


def install_stop_signals(end: Callable[[str], None], signals: tuple[signal.Signals, ...] = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)) -> None:
    """End the session when the worker is told to stop (SIGTERM, SIGINT, SIGHUP).  A signal handler runs in the middle of whatever the main thread was doing - possibly holding a lock the
    ending needs - so the handler only writes one byte to a pipe, and a thread of its own reads it and does the ending."""
    read_fd, write_fd = os.pipe()
    os.set_blocking(write_fd, False)

    def ask_for_ending() -> None:
        try:
            os.write(write_fd, b"x")
        except OSError:
            pass            # (the pipe is full: the ending has been asked for already)

    def waiter() -> None:
        try:
            os.read(read_fd, 1)
        except OSError:
            return
        end("the worker was told to stop")
    threading.Thread(target=waiter, name="worker-stop", daemon=True).start()
    handler = this_process_only(ask_for_ending)
    for name in signals:
        signal.signal(name, handler)


_MACHINE_ID = MACHINE_ID_PATTERN


def pin_machine(root: Path, machine_id: Any) -> None:
    """A worker folder serves one SSH machine: the first controller hello names it and the folder remembers it.  A later hello for another machine is refused, so two machine records that point
    at one folder cannot share its jobs."""
    if not isinstance(machine_id, str) or not _MACHINE_ID.fullmatch(machine_id):
        return          # (a controller that does not name the machine: nothing to pin)
    marker = root / "machine"
    try:
        pinned = marker.read_text(encoding="utf-8").strip() if marker.is_file() else None
    except OSError:
        pinned = None
    if pinned is not None and pinned != machine_id:
        raise ConductorError(f"This worker folder ({root}) already serves the machine {pinned}, and the controller is asking it to serve {machine_id}. Two machines must not share one worker folder: "
                             "give each its own folder (a separate --root in its authorized_keys line).")
    if pinned is None:
        marker.write_text(machine_id + "\n", encoding="utf-8")
        os.chmod(marker, 0o600)


def worker_services(config: Any) -> ServiceRunner | None:
    """The restartable model services of this machine, if its own file lists any and is safe to use.  A file that is not safe is reported in the log and nothing is restartable."""
    path = config.services_file or SERVICES_PATH
    try:
        entries = load_services(path)
    except ServicesError as exc:
        logging.getLogger("forgecommand.worker").error("%s", exc)
        entries = ()                  # (nothing is restartable now; the file is read again at every report and before every restart)
    from ..network import endpoint_healthy

    def probe(endpoint_name: str) -> bool:
        try:
            item = config.endpoint(endpoint_name)
            return bool(endpoint_healthy(item.url, expected_model_id=item.served_model_id))
        except Exception:  # noqa: BLE001
            return False
    return ServiceRunner(entries, config.root / "service-restarts.json", probe=probe, loader=functools.partial(load_services, path))


def cmd_stdio(args: argparse.Namespace) -> int:
    """Serve one session over standard input and output (the SSH fallback).  Logs go to standard error; descriptors 0 and 1 are pointed at /dev/null so nothing a child writes can corrupt the
    stream."""
    from .stdio import Channel, StdioClient, open_standard_streams
    from .client import ControllerUnreachable
    root = Path(args.root).expanduser()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    try:
        config = load_config(root)
        hold_root(config.root, "ssh")
    except ConductorError as exc:
        print(f"Not started: {exc}", file=sys.stderr)       # (standard output belongs to the frames; the controller's SSH client collects this and shows it in plain words)
        return 75
    reader, writer = open_standard_streams()
    transport = StdioClient(Channel(reader, writer))
    runner = WorkerRunner(config, services=worker_services(config))
    install_stop_signals(transport._end)
    try:
        hello = transport.start(__version__)
    except ControllerUnreachable as exc:
        print(f"The controller did not take this session: {exc}", file=sys.stderr)
        return 1
    try:
        pin_machine(config.root, hello.get("machine_id"))
    except ConductorError as exc:
        print(f"Not started: {exc}", file=sys.stderr)
        transport._end(str(exc))
        return 75
    reason = runner.run_stdio(transport)
    logging.getLogger("forgecommand.worker").info("the session ended: %s", reason)
    return 0


def cmd_service_rules(args: argparse.Namespace) -> int:
    given = args.services_file
    if given is None:
        try:
            given = load_config(Path(args.root).expanduser()).services_file     # this worker's own list, when its worker.json names one
        except ConductorError:
            given = None
    path = Path(given or SERVICES_PATH).expanduser()
    entries = load_services(path)
    print(polkit_rule(entries, args.user or getpass.getuser()), end="")
    print(f"# The list this rule was made from: {path} ({len(entries)} service{'s' if len(entries) != 1 else ''}).", file=sys.stderr)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).expanduser())
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    hold_root(config.root, "listener")
    runner = WorkerRunner(config, services=worker_services(config))
    install_stop_signals(lambda why: runner.planned_stop(), signals=(signal.SIGTERM, signal.SIGINT))      # (PX-R8 S3: the planned stop runs in a thread of its own, never in the handler)
    runner.run_forever()
    return 0


def cmd_self_test(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).expanduser())
    results = run_self_test(config)
    lines, gating = summary_lines(results)
    lines.append("This machine can be enrolled." if not gating else "This machine cannot be enrolled until the failed checks above are fixed: an agent never runs without its sandbox.")
    _say(args, {"self_test": results, "can_enroll": not gating}, lines)
    return 0 if not gating else 1


def cmd_setup(args: argparse.Namespace) -> int:
    from .setup import run_setup
    return run_setup(args, enroll=enroll_machine)


def cmd_space_guard_release(args: argparse.Namespace) -> int:
    from .space_guard_reset import run_release
    return run_release(args)


def cmd_space_guard_reset(args: argparse.Namespace) -> int:
    from .space_guard_reset import run
    return run(args)


def cmd_reset(args: argparse.Namespace) -> int:
    from .reset import run_reset
    return run_reset(args)


def cmd_upgrade(args: argparse.Namespace) -> int:
    from .upgrade import run_upgrade
    return run_upgrade(args)


def cmd_front(args: argparse.Namespace) -> int:
    from .front import run_front
    return run_front(args)


def cmd_endpoint(args: argparse.Namespace) -> int:
    from .endpoints_cmd import run_endpoint
    return run_endpoint(args)


def cmd_pod(args: argparse.Namespace) -> int:
    from .pod import PodSeams, run_pod, run_probe
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    if args.probe:
        return run_probe()
    _no_core_dumps_or_memory_reads()
    return run_pod(seams=PodSeams(signals=True, contain_processes=True))


def _no_core_dumps_or_memory_reads() -> None:
    """Best effort, Linux only: this process is marked not dumpable, so a process of the same user (the agent, on a pod-only cluster) cannot read its memory or its /proc entries."""
    from ..runtime.pod_only import make_not_dumpable
    make_not_dumpable()


def cmd_status(args: argparse.Namespace) -> int:
    config = load_config(Path(args.root).expanduser())
    identity = WorkerIdentity(config.identity_dir)
    left = identity.seconds_until_expiry()
    info: dict[str, Any] = {"controller": config.controller, "machine_id": config.machine_id, "enrolled": identity.has_certificate(), "certificate_days_left": None if left is None else round(left / 86400, 1),
                            "endpoints": [item.name for item in config.endpoints], "concurrency": config.concurrency}
    lines = [f"Controller: {config.controller or 'not enrolled'}", f"Machine ID: {config.machine_id or 'none'}"]
    from .setup import worker_program_path
    program = worker_program_path()
    info["worker_program"] = program
    if program:
        lines.append(f"Worker program: {program}")
    if left is not None:
        lines.append(f"Certificate: {max(0, left) / 86400:.1f} days left (this machine's clock; the controller decides)")
    if identity.has_certificate() and config.controller:
        try:
            answer = ControllerClient(*config.host_and_port(), authority_path=identity.authority_path, certificate_path=identity.certificate_path, key_path=identity.key_path,
                                      server_name=config.server_name).post_json(NEXT_PATH, {"free_slots": 0, "wait_seconds": 0})
            if answer.status == 200:
                info["controller_says"] = answer.json().get("state")
                lines.append(f"The controller says this machine is: {info['controller_says']}")
            else:
                code, message = answer.error()
                info["controller_says"] = code
                lines.append(f"The controller refused this machine: {message or code}")
        except ControllerUnreachable as exc:
            info["controller_says"] = None
            lines.append(f"The controller could not be reached: {exc}")
    from .job_group import marked_reason, remediation, unqualified
    if unqualified(config.root):
        # (PX-R9 S7: the reason and its one remediation text, printed word for word as the health report carries it)
        reason = marked_reason(config.root)
        from .optin import read_state
        info["signal_bound"] = {"reason": reason, "remediation": remediation(reason), "process_group_optin": read_state(config.root)}
        lines.append(f"Signal bound: unqualified ({reason or 'no per-job cgroup'}): this worker identifies jobs by process group, not by a job cgroup")
        if remediation(reason) is not None:
            lines.append(str(remediation(reason)))
    if config.ledger_path.exists():
        from .ledger import WorkerLedger
        held = [dict(row) for row in WorkerLedger(config.ledger_path).query("SELECT job_id,kind,state,updated_at FROM jobs WHERE state NOT IN ('RELEASED') ORDER BY started_at DESC LIMIT 10")]
        info["jobs"] = held
        lines.append(f"Jobs held here: {len(held)}" + "".join(f"\n    {item['job_id']} ({item['kind']}) {item['state'].lower()}" for item in held))
    _say(args, info, lines)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return {"enroll": cmd_enroll, "setup": cmd_setup, "reset": cmd_reset, "upgrade": cmd_upgrade, "front": cmd_front, "endpoint": cmd_endpoint, "run": cmd_run, "self-test": cmd_self_test, "status": cmd_status, "pod": cmd_pod, "stdio": cmd_stdio, "service-rules": cmd_service_rules, "space-guard-reset": cmd_space_guard_reset, "space-guard-release": cmd_space_guard_release}[args.command](args)
    except ConductorError as exc:
        _say(args, {"error": str(exc)}, [f"Not done: {exc}"])
        return 1


if __name__ == "__main__":
    sys.exit(main())
