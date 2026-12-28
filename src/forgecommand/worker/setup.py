"""``forgecommand-worker setup`` (FC-44g1, FC-44g2): ask what this machine is for, the controller's worker address and the one-time code, test the machine for that, and enroll; a model
host then waits for the controller's telemetry grant, checks the model server on its own address and writes the endpoint into ``worker.json``.  A work machine then asks for the agent program and the model server its agents use, writes both into ``worker.json``, starts the worker as a user service
and only then prints the approve command.

The code is read at a hidden prompt, never from the command line, and is never printed: the parsed code is shown back with its secret part masked.  Setup works in one folder
(``--root``) and changes nothing outside it.  Its progress record there is a cursor (the step reached, the machine id, the address that answered), never proof and never the code:
a record that cannot be read or does not fit is ignored and that step's checks run again.
"""
from __future__ import annotations

import argparse
import errno
import getpass
import hashlib
import json
import os
import re
import shlex
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..enrollment import ROLE_MODEL_HOST, EnrollmentError, parse_code
from ..machine_ca import MachineAuthorityError, run_openssl
from ..errors import ConductorError, ConfigurationError
from ..terminal_input import confirm, terminal_ask
from ..worker_protocol import REPORT_PATH
from .client import ControllerClient, ControllerUnreachable
from .config import MAX_ENDPOINTS, WorkerConfig, WorkerEndpoint, load_config, validate_front_address
from .grants import GrantFacts, parse_grants
from .identity import WorkerIdentity
from .service_lookup import LookupRefused, ServiceFound, check_unit, find_service
from .services import _UNIT, SCOPES, ServicesError, load_services, machine_services_path
from .services_write import ServicesTarget, services_problem, write_machine_services
from .user_unit import UnitRefused, UnitTarget, start_user_unit, started_record, unit_folder, unit_name
from .selftest import MODE_MODEL_HOST, MODE_WORK_MACHINE, agent_check, build_report, run_self_test, summary_lines

MAX_CODE_TRIES = 3
INTERRUPTED = "Nothing was enrolled; run `forgecommand-worker setup` again."
MAY_HAVE_ENROLLED = "The enrollment call may have finished before it stopped, so this machine may be enrolled."
PROGRESS_NAME = "setup-progress.json"
STEPS = ("enrolling", "enrolled", "agent-written", "granted", "written", "service-found", "services-written", "unit-written", "worker-started")
GRANT_POLL_SECONDS = 10.0
GRANT_POLL_LIMIT = 360          # about an hour; a grant not seen by then is picked up with --resume
MAX_ADDRESS_TRIES = 5
DEFAULT_MODEL_ADDRESS = "127.0.0.1"
_ADDRESS = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$")
MODES = (
    (MODE_MODEL_HOST, "This machine only serves a model to ForgeCommand"),
    (MODE_WORK_MACHINE, "This machine will also run ForgeCommand's agents"),
)


class _Stop(Exception):
    """Setup ends here with this exit code (the plain line was already said)."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


def normalise_code(text: str) -> str:
    """Drop ASCII spaces and ASCII hyphens only (a code read aloud or copied in groups); everything else is left for the exact parser to refuse."""
    return text.replace(" ", "").replace("-", "")


def shown_code(token: str, secret: str, fingerprint: str) -> str:
    """The code grouped for reading back: its prefix, token, a masked secret and the fingerprint in groups of eight hex digits."""
    groups = " ".join(fingerprint[i:i + 8] for i in range(0, len(fingerprint), 8))
    return f"fcw1  {token}  {'*' * len(secret)} (secret, hidden)  {groups}"


def local_key_fingerprint(root: Path) -> str | None:
    """sha256 (64 hex digits) of this machine's own public key, worked out here from its own key file; never from anything the controller sent.  ``None`` when it cannot be read."""
    key = WorkerIdentity(root / "identity").key_path
    if not key.is_file():
        return None
    try:
        der = run_openssl(["pkey", "-in", str(key), "-pubout", "-outform", "DER"])
    except MachineAuthorityError:
        return None
    return hashlib.sha256(der.stdout).hexdigest() if der.returncode == 0 and der.stdout else None


def key_check_lines(root: Path) -> list[str]:
    """The words that let the administrator at the controller confirm that this is the machine that enrolled (the last 16 digits of this machine's key fingerprint, two groups of 8)."""
    digest = local_key_fingerprint(root)
    if digest is None:
        return ["This machine's key fingerprint could not be worked out, so the administrator cannot check that this is the machine that enrolled. Run `openssl` to check it works, then enroll again."]
    tail = digest[-16:]
    return [f"This machine's key fingerprint ends: {tail[:8]} {tail[8:]}",
            "Read these 16 digits to the administrator at the controller. They type them there, and the controller's wizard grants nothing unless they match. "
            f"Full fingerprint (sha256 of this machine's public key): {digest}"]


def refuse_if_taken(root: Path) -> None:
    """A root that already holds an enrollment, or is an SSH machine's root, is not set up again: nothing is changed."""
    marker = root / "transport"
    if marker.is_file() and marker.read_text(encoding="utf-8").strip() == "ssh":
        raise ConductorError(f"{root} belongs to an SSH machine's worker, so setup did not change anything. Use another folder with `--root`.")
    if WorkerIdentity(root / "identity").has_certificate() or load_config(root).machine_id:
        raise ConductorError(f"{root} already holds an enrollment, so setup did not change anything. To set up another worker, use another folder with `--root`. "
                             "To move this worker to a newer release, run `forgecommand-worker upgrade`; it covers only a worker setup started as a user unit (an SSH machine's `authorized_keys` line is changed by hand).")


def _runs_as_unit(root: Path, target: UnitTarget) -> bool:
    """True when this folder is an enrolled worker whose setup finished starting its user unit and the unit file is still there: `setup` then hands over to `upgrade`."""
    record = read_progress(root)
    if not (record and record["step"] == "worker-started" and "unit" in record and load_config(root).machine_id):
        return False
    return os.path.lexists(unit_folder(target) / record["unit"]["name"])


ReportSender = Callable[[WorkerConfig, dict[str, Any]], tuple[int, dict[str, Any]]]
ModelsFetcher = Callable[[str, int], list[str]]
ServiceLookup = Callable[[str, int], ServiceFound]
ServiceCheck = Callable[[str, str], str | None]      # (unit, scope) -> why it cannot be used, or None
PairCheck = Callable[[str, int], None]       # raises OSError when the exact (address, port) pair cannot be bound by this process


def resume_line(args: argparse.Namespace) -> str:
    """The one command that continues setup, written to run from a new login shell (where no worker launcher is on ``PATH``).

    When the installer started setup it is named (``<installer> --worker``; it resumes by itself); otherwise the running environment's own
    ``forgecommand-worker`` is named by full path.  A folder other than the default is named in either form.
    """
    from .main import _default_root
    root = str(getattr(args, "root", "") or "")
    named = bool(root) and root != _default_root()
    installer = os.environ.get("FORGECOMMAND_INSTALLER", "")
    if installer and os.path.isabs(installer) and os.path.isfile(installer) and "\n" not in installer:
        return (f"FORGECOMMAND_WORKER_ROOT={shlex.quote(root)} " if named else "") + f"{shlex.quote(installer)} --worker"
    program = Path(sys.executable).parent / "forgecommand-worker"
    name = shlex.quote(str(program)) if program.is_file() else "forgecommand-worker"
    return name + (f" --root {shlex.quote(root)}" if named else "") + " setup --resume"


def run_setup(args: argparse.Namespace, *, enroll: Callable[..., int], ask: Callable[[str], str] = terminal_ask, ask_secret: Callable[[str], str] = getpass.getpass,
              say: Callable[[str], None] = print, report: ReportSender | None = None, fetch_models: ModelsFetcher | None = None, sleep: Callable[[float], None] = time.sleep,
              lookup: ServiceLookup | None = None, services_target: ServicesTarget | None = None, unit_target: UnitTarget | None = None, euid: Callable[[], int] = os.geteuid,
              pair_check: PairCheck | None = None, unit_check: ServiceCheck | None = None) -> int:
    if euid() == 0:
        say("Setup was not started: it is running as root. It matters because setup is meant to run as the account that runs the worker; as root it would make the worker's files and "
            "its service belong to root. Nothing was changed. Run `forgecommand-worker setup` again as that ordinary account (setup asks for sudo itself, once, only for the one file it must put in a root-owned folder).")
        return 1
    root = Path(args.root).expanduser()
    where, unit = services_target or ServicesTarget(), unit_target or UnitTarget()
    send, fetch, find = report or _send_report, fetch_models or _fetch_models, lookup or find_service
    pair, check = pair_check or bind_pair, unit_check or check_unit
    enrolling_now = False
    try:
        if _runs_as_unit(root, unit):
            say(f"{root} is a worker that setup already started as a user unit, so this is an upgrade to the release you are running, not a new setup.")
            from .upgrade import run_upgrade
            return run_upgrade(args, target=unit, ask=ask, out=say, interactive=lambda: True)      # setup is an asking command; no answer is no
        if getattr(args, "resume", False):
            return _resume(args, root, ask, say, send, fetch, sleep, find, where, unit, pair, check)
        refuse_if_taken(root)
        mode = _ask_mode(ask, say)
        controller = _ask_address(root, ask, say)
        code = _ask_code(ask_secret, say)
        config = load_config(root)
        say("Testing this machine" + (" (it runs no agent, so the agent program is not needed)" if mode == MODE_MODEL_HOST else "") + " ...")
        results = run_self_test(config, mode=mode)
        lines, gating = summary_lines(results, mode)
        say("\n".join(lines))
        if gating:
            say("This machine cannot be enrolled until the failed checks above are fixed: an agent never runs without its sandbox. Nothing was enrolled; run `forgecommand-worker setup` again after fixing them.")
            return 1
        enrolling = argparse.Namespace(root=args.root, json=args.json, controller=controller, code=code, server_name=None, machine_id=None)
        write_progress(root, step="enrolling", mode=mode)
        enrolling_now = True
        done = enroll(enrolling, self_test=results, closing=_closing(mode), **({"role": ROLE_MODEL_HOST} if mode == MODE_MODEL_HOST else {}))
        enrolling_now = False
        enrolled = load_config(root).machine_id
        if done != 0 or not enrolled:
            clear_progress(root)
            return done or 1
        write_progress(root, step="enrolled", mode=mode, machine_id=enrolled)
        if mode != MODE_MODEL_HOST:
            return _work_machine(args, root, enrolled, None, ask, say, send, fetch, sleep, unit)
        return _model_host(args, root, enrolled, None, ask, say, send, fetch, sleep, find, where, unit, pair, check)
    except (KeyboardInterrupt, EOFError):
        say("")
        if enrolling_now:
            say(f"Setup was interrupted while the enrollment was being sent. {MAY_HAVE_ENROLLED} To check, and carry on from there, run: {resume_line(args)}  (it checks first).")
        else:
            say(f"Setup was interrupted. {INTERRUPTED}")
        return 130
    except _Stop as stop:
        return stop.code


# ---- the progress record: a cursor, never proof and never the code
def write_progress(root: Path, *, step: str, mode: str, machine_id: str | None = None, address: str | None = None, service: dict[str, str] | None = None,
                   unit: dict[str, str] | None = None) -> None:
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".setup-", dir=root)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump({"step": step, "mode": mode, "machine_id": machine_id, "address": address, **({"service": service} if service else {}), **({"unit": unit} if unit else {})}, handle, sort_keys=True)
            handle.write("\n")
        os.chmod(temporary, 0o600)
        os.replace(temporary, root / PROGRESS_NAME)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def read_progress(root: Path) -> dict[str, Any] | None:
    """The record, or ``None`` when it is missing, unreadable, too open, or does not fit exactly (then the step's checks run again)."""
    path = root / PROGRESS_NAME
    try:
        if path.stat().st_mode & 0o077:
            return None
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    base = {"step", "mode", "machine_id", "address"}
    if not isinstance(body, dict) or not base <= set(body) <= base | {"service", "unit"}:
        return None
    if body["step"] not in STEPS or body["mode"] not in (MODE_MODEL_HOST, MODE_WORK_MACHINE):
        return None
    for key in ("machine_id", "address"):
        if body[key] is not None and (not isinstance(body[key], str) or not body[key] or len(body[key]) > 300):
            return None
    if "service" in body:
        service = body["service"]
        if body["step"] not in ("service-found", "services-written", "unit-written", "worker-started") or not isinstance(service, dict) or set(service) not in ({"unit", "scope"}, {"unit", "scope", "container"}):
            return None
        if "container" in service and (not isinstance(service["container"], str) or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", service["container"]) is None):
            return None
        if service["scope"] not in SCOPES or not isinstance(service["unit"], str) or _UNIT.fullmatch(service["unit"]) is None:
            return None
    if "unit" in body:
        unit = body["unit"]
        if body["step"] not in ("unit-written", "worker-started") or not isinstance(unit, dict) or set(unit) != {"name", "sha256"}:
            return None
        if not isinstance(unit["name"], str) or not isinstance(unit["sha256"], str) or re.fullmatch(r"[0-9a-f]{64}", unit["sha256"]) is None:
            return None
        if not isinstance(body["machine_id"], str) or unit["name"] != unit_name_or_empty(body["machine_id"]):
            return None
    return body


def unit_name_or_empty(machine_id: str) -> str:
    try:
        return unit_name(machine_id)
    except UnitRefused:
        return ""


def clear_progress(root: Path) -> None:
    (root / PROGRESS_NAME).unlink(missing_ok=True)


# ---- resume
def _resume(args: argparse.Namespace, root: Path, ask: Callable[[str], str], say: Callable[[str], None], send: ReportSender, fetch: ModelsFetcher, sleep: Callable[[float], None],
            find: ServiceLookup, where: ServicesTarget, unit: UnitTarget, pair: PairCheck, check: ServiceCheck) -> int:
    config = load_config(root)
    if not (WorkerIdentity(config.identity_dir).has_certificate() and config.machine_id):
        clear_progress(root)
        say("There is nothing to resume: this folder holds no finished enrollment. Nothing was changed. Run `forgecommand-worker setup` again (with a new code if the old one was used).")
        return 1
    record = read_progress(root)
    if record is None:
        say(f"This folder is enrolled as {config.machine_id}, but setup's progress record is missing or cannot be trusted, so setup cannot tell what this machine was set up for. Nothing was changed. "
            "To set up again, use another folder: forgecommand-worker --root NEW_FOLDER setup")
        say("\n".join(by_hand_lines(config.machine_id, root)))
        return 1
    if record["machine_id"] not in (None, config.machine_id):
        say("The progress record names another machine than this folder's enrollment, so it was not used. Nothing was changed.")
        say("\n".join(by_hand_lines(config.machine_id, root)))
        return 1
    say(f"Resuming setup of {config.machine_id}: the enrollment is done (step: {record['step']}). Checking that the controller still knows this machine first ...")
    if record["mode"] != MODE_MODEL_HOST:
        return _work_machine(args, root, config.machine_id, record, ask, say, send, fetch, sleep, unit)
    return _model_host(args, root, config.machine_id, record, ask, say, send, fetch, sleep, find, where, unit, pair, check)


# ---- a model host: wait for the grant, check the model server locally, write the endpoint
def _model_host(args: argparse.Namespace, root: Path, machine_id: str, record: dict[str, Any] | None, ask: Callable[[str], str], say: Callable[[str], None], send: ReportSender,
                fetch: ModelsFetcher, sleep: Callable[[float], None], find: ServiceLookup, where: ServicesTarget, unit: UnitTarget, pair: PairCheck, check: ServiceCheck) -> int:
    resume = resume_line(args)
    try:
        config = load_config(root)
        results = run_self_test(config, mode=MODE_MODEL_HOST)
        if record is not None and record["step"] in ("written", "service-found", "services-written", "unit-written", "worker-started") and config.endpoints:
            outcome, _grant = _poll_grant(config, results, machine_id, send, say, sleep, resume, limit=1)
            if outcome == "refused":
                return 1
            if record["step"] == "written":
                endpoint = config.endpoints[0]
                port = urllib.parse.urlsplit(endpoint.url).port
                if port is None or not record["address"]:
                    say(f"The endpoint {endpoint.name} in {config.path} has no port, or setup's record has no address, so the service that runs the model server was not looked for. Nothing was changed.")
                    return 1
                if config.front_address is None:
                    _ask_front_address(config, endpoint.url, port, ask, say, pair)
                return _name_service(root, machine_id, record["address"], endpoint.name, port, ask, say, find, resume, where, unit, check)
            if record["step"] == "service-found" and record.get("service"):
                return _write_services(root, machine_id, record["address"], config.endpoints[0].name, record["service"], ask, say, resume, where, unit)
            if record["step"] in ("services-written", "unit-written", "worker-started") and record.get("service"):
                problem = _services_record_problem(config, machine_id, record["service"], where)
                if problem is not None:
                    say(f"Setup's record says the services list was written, but it is not as it should be: {problem}. The record is only a note of where setup stopped, not proof, so the list is "
                        "checked again and, where needed, written again (with your yes).")
                    return _write_services(root, machine_id, record["address"], config.endpoints[0].name, record["service"], ask, say, resume, where, unit)
            if record["step"] in ("services-written", "unit-written") and record.get("service"):
                return _start_worker(root, machine_id, record["address"], record["service"], ask, say, resume, unit)
            say(f"Setup of this model host is already done: {config.endpoints[0].name} is in {config.path}"
                + (f", {record['service']['unit']} ({record['service']['scope']} service) was confirmed as the service that runs the model server and its services list is in {machine_services_path(machine_id)}"
                   if record.get("service") else "")
                + (f", and the worker runs as the user service {record['unit']['name']}" if record.get("unit") else "") + ".")
            return 0
        outcome, grant = _poll_grant(config, results, machine_id, send, say, sleep, resume, limit=GRANT_POLL_LIMIT)
        if outcome != "grant" or grant is None:
            return 1
        write_progress(root, step="granted", mode=MODE_MODEL_HOST, machine_id=machine_id, address=record["address"] if record else None)
        answered = _confirm_address(grant, record["address"] if record and record["address"] else DEFAULT_MODEL_ADDRESS, ask, say, fetch)
        if answered is None:
            say(f"Nothing was written to {config.path}. Fix the model server or the address, then run: {resume}")
            return 1
        endpoint = WorkerEndpoint(name=grant.name, url=f"http://{answered}:{grant.port}/v1", model_identity=grant.model_identity, served_model_id=grant.served_model_id,
                                  context_capacity=grant.context_capacity, max_output_tokens=grant.max_output_tokens)
        current = load_config(root)
        others = tuple(item for item in current.endpoints if item.name != endpoint.name)
        if len(others) + 1 > MAX_ENDPOINTS:
            say(f"{current.path} already lists the most endpoints it can (and none of them is {endpoint.name}), so nothing was written.")
            return 1
        current.with_changes(endpoints=(*others, endpoint)).save()
        write_progress(root, step="written", mode=MODE_MODEL_HOST, machine_id=machine_id, address=answered)
        say(f"Wrote the endpoint {endpoint.name} ({endpoint.url}) to {current.path}. The model server answered on {answered}:{grant.port} with the granted model.")
        _ask_front_address(current.with_changes(endpoints=(*others, endpoint)), endpoint.url, grant.port, ask, say, pair)
        return _name_service(root, machine_id, answered, grant.name, grant.port, ask, say, find, resume, where, unit, check)
    except (KeyboardInterrupt, EOFError):
        say("")
        say(f"Setup was interrupted. This machine is enrolled as {machine_id}. To continue where it stopped, run: {resume}  (it skips what is done and checks the enrollment first).")
        return 130


# ---- a work machine: the agent program, the model server the agents use, the user service, then the approve command
def _work_machine(args: argparse.Namespace, root: Path, machine_id: str, record: dict[str, Any] | None, ask: Callable[[str], str], say: Callable[[str], None], send: ReportSender,
                  fetch: ModelsFetcher, sleep: Callable[[float], None], unit: UnitTarget) -> int:
    """Carry a work machine from "enrolled" to "the worker is running": write ``agent_executable`` and a model endpoint, then write and start the user service, and only then print the approve
    command.  The record is a cursor, not proof: a recorded step whose result is not in worker.json is done again."""
    resume = resume_line(args)
    step = record["step"] if record and record["step"] in ("agent-written", "written", "unit-written", "worker-started") else "enrolled"
    try:
        config = load_config(root)
        if record is not None:
            outcome, _grant = _poll_grant(config, run_self_test(config, mode=MODE_WORK_MACHINE), machine_id, send, say, sleep, resume, limit=1)
            if outcome == "refused":
                return 1
        if step == "worker-started" and _agent_usable(config) and config.endpoints:
            say(f"Setup of this work machine is already done: the worker runs as the user service {record['unit']['name'] if record and record.get('unit') else 'setup started'}.")
            _say_approve(machine_id, say)
            return 0
        address = record["address"] if record else None
        need_agent = step == "enrolled" or not _agent_usable(config)
        need_endpoint = step in ("enrolled", "agent-written") or not config.endpoints
        if need_agent or need_endpoint:
            if need_agent:
                path = _ask_agent(config, ask, say, resume)
                if path is None:
                    return 1
                config = config.with_changes(agent_executable=path)
                config.save()
                write_progress(root, step="agent-written", mode=MODE_WORK_MACHINE, machine_id=machine_id)
                say(f"Wrote the agent program {path} to {config.path}.")
            if need_endpoint:
                endpoint = _ask_endpoint(config, ask, say, fetch, resume)
                if endpoint is None:
                    return 1
                others = tuple(item for item in config.endpoints if item.name != endpoint.name)
                if len(others) + 1 > MAX_ENDPOINTS:
                    say(f"{config.path} already lists the most endpoints it can (and none of them is {endpoint.name}), so nothing was written. Remove one with `forgecommand-worker endpoint remove NAME`, then run: {resume}")
                    return 1
                config = config.with_changes(endpoints=(*others, endpoint))
                config.save()
                address = urllib.parse.urlsplit(endpoint.url).hostname
                say(f"Wrote the endpoint {endpoint.name} ({endpoint.url}) to {config.path}. The model server answered and lists {endpoint.served_model_id}.")
            write_progress(root, step="written", mode=MODE_WORK_MACHINE, machine_id=machine_id, address=address)
            if record is not None and record["step"] in ("unit-written", "worker-started"):
                say(f"The worker reads worker.json when it starts, so restart it to use what was just written: systemctl --user restart {unit_name_or_empty(machine_id)}")
        return _start_work_worker(root, machine_id, address, ask, say, resume, unit)
    except (KeyboardInterrupt, EOFError):
        say("")
        say(f"Setup was interrupted. This machine is enrolled as {machine_id}. To continue where it stopped, run: {resume}  (it skips what is done and checks the enrollment first).")
        return 130


def _agent_usable(config: WorkerConfig) -> bool:
    return bool(config.agent_executable) and bool(agent_check(config)["ok"])


def _ask_agent(config: WorkerConfig, ask: Callable[[str], str], say: Callable[[str], None], resume: str) -> str | None:
    """Ask for the agent program's full path and run the check the worker's own self-test runs on it; ``None`` (nothing written) when none passed."""
    say("Next, the agent program: the installed command-line tool this machine runs for ForgeCommand's agents. Type its full path (starting with /). Setup runs the same check the worker's "
        "self-test runs: it must be an installed file that reports its version.")
    for _ in range(MAX_ADDRESS_TRIES):
        path = ask("The full path of the agent program (for example /opt/agent/bin/agent): ").strip()
        if not path.startswith("/") or "\n" in path or len(path) > 500:
            say(f"{path or 'An empty answer'} is not a full path. It matters because the worker refuses to run any job without an agent program. Type the full path, starting with /.")
            continue
        result = agent_check(config.with_changes(agent_executable=path))
        if not result["ok"]:
            say(f"{path} cannot be used as the agent program: {result['detail']}. It matters because the worker refuses to run any job without it. Install the program or type another path.")
            continue
        say(f"Checked: {result['detail']}.")
        return path
    say(f"No agent program was accepted in {MAX_ADDRESS_TRIES} tries, so nothing was written. Install the agent program, then run: {resume}")
    return None


def _ask_text(ask: Callable[[str], str], say: Callable[[str], None], prompt: str, check: Callable[[str], str | None], *, default: str = "") -> str | None:
    """Ask until ``check`` (which returns the problem, or ``None``) accepts the answer; an empty answer is ``default``.  ``None`` after too many tries."""
    for _ in range(MAX_ADDRESS_TRIES):
        answer = ask(prompt).strip() or default
        problem = check(answer)
        if problem is None:
            return answer
        say(problem)
    say(f"No usable answer was given in {MAX_ADDRESS_TRIES} tries.")
    return None


def _ask_endpoint(config: WorkerConfig, ask: Callable[[str], str], say: Callable[[str], None], fetch: ModelsFetcher, resume: str) -> WorkerEndpoint | None:
    """Ask for the model server the agents on this machine use (the way a model host's server is checked: it must answer on its address and list the served model) and the facts the
    agent's configuration needs; the endpoint is returned for the caller to write, ``None`` (nothing written) when it was not confirmed."""
    say("Next, the model server the agents on this machine use. Setup asks it for its model list before anything is written. The model identity is the name the controller knows the model by "
        "(`forgecommand capabilities` on the controller shows it after \"model\"); a machine's endpoint is used only when that identity is one the controller has qualified.")
    served: list[str] = []
    host_port: list[Any] = []

    def check_address(text: str) -> str | None:
        match = re.fullmatch(r"(.+):([0-9]{1,5})", text)
        if match is None or _ADDRESS.fullmatch(match.group(1)) is None or not 1 <= int(match.group(2)) <= 65535:
            return "That does not look like an address. Write the name or IP address and the port, for example model-server-1.example.test:9000."
        try:
            listed = fetch(match.group(1), int(match.group(2)))
        except (OSError, ValueError) as exc:
            return f"Nothing usable answered at {text} ({type(exc).__name__}: {' '.join(str(exc).split())[:120]}). Start the model server or correct the address."
        if not listed:
            return f"{text} answered, but its model list is empty. Start a model on it, or type another address."
        served[:] = listed
        host_port[:] = [match.group(1), int(match.group(2))]
        return None
    address = _ask_text(ask, say, "The model server's address, HOST:PORT (for example model-server-1.example.test:9000): ", check_address)
    if address is None:
        say(f"Nothing was written. Fix the model server or its address, then run: {resume}")
        return None
    say(f"{address} answered and lists: {', '.join(served[:8])}.")

    def check_served(text: str) -> str | None:
        return None if text in served else f"{address} does not list {text or 'that'}. Type one of its models exactly as listed: {', '.join(served[:8])}."
    model = _ask_text(ask, say, "The served model id the agents ask for" + (f" (Enter for {served[0]})" if len(served) == 1 else "") + ": ", check_served,
                      default=served[0] if len(served) == 1 else "")
    identity = _ask_text(ask, say, "The model identity, the name the controller knows this model by: ", lambda t: None if t and len(t) <= 500 else "A model identity is needed. Copy it from `forgecommand capabilities` on the controller.") if model else None
    if model is None or identity is None:
        say(f"Nothing was written. Run: {resume}")
        return None
    offered = model if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}", model) else ""
    name = _ask_text(ask, say, "A short name for this endpoint" + (f" (Enter for {offered})" if offered else "") + ": ",
                     lambda t: None if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}", t) else "A name is letters, digits and . _ : @ - (at most 128 characters).", default=offered)
    if name is None:
        say(f"Nothing was written. Run: {resume}")
        return None
    sizes: dict[str, int] = {}
    for key, label, default in (("context_capacity", "The model's context size in tokens", WorkerEndpoint.context_capacity), ("max_output_tokens", "The most output tokens one answer may have", WorkerEndpoint.max_output_tokens)):
        value = _ask_text(ask, say, f"{label} (Enter for {default}): ", lambda t: None if t.isdigit() and 1 <= int(t) <= 100_000_000 else "Type a whole number, for example 8192.", default=str(default))
        if value is None:
            say(f"Nothing was written. Run: {resume}")
            return None
        sizes[key] = int(value)
    try:
        return WorkerEndpoint.from_object({"name": name, "url": f"http://{host_port[0]}:{host_port[1]}/v1", "model_identity": identity, "served_model_id": model, **sizes})
    except ConfigurationError as exc:
        say(f"The endpoint was not accepted: {exc}. Nothing was written. Run: {resume}")
        return None


def _say_approve(machine_id: str, say: Callable[[str], None]) -> None:
    say("What to do next: an administrator or an operator approves this machine on the controller with:")
    say(f"    {approve_command(machine_id)}")
    say("The approval starts a short test job on this machine, so the worker must be running; it is.")


def _start_work_worker(root: Path, machine_id: str, address: str | None, ask: Callable[[str], str], say: Callable[[str], None], resume: str, unit: UnitTarget) -> int:
    """Write, enable and start the worker's user unit; the approve command is printed only after the service reports active."""
    def written(started: Any) -> None:
        write_progress(root, step="unit-written", mode=MODE_WORK_MACHINE, machine_id=machine_id, address=address, unit=started_record(started))
    started = start_user_unit(root=root, machine_id=machine_id, ask=ask, say=say, target=unit, resume=resume, on_written=written)
    if started is None:
        return 1
    write_progress(root, step="worker-started", mode=MODE_WORK_MACHINE, machine_id=machine_id, address=address, unit=started_record(started))
    say("Setup of this work machine is done: the worker is running.")
    _say_approve(machine_id, say)
    return 0


def bind_pair(address: str, port: int) -> None:
    """Raise ``OSError`` when this process cannot listen on exactly (address, port): the pair is held by another process (EADDRINUSE) or the address is not on this machine
    (EADDRNOTAVAIL).  No ``SO_REUSEADDR``, so a listener on the same pair is seen; a listener on the same port at another address (the model server on 127.0.0.1) is not."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as probe:
        probe.bind((address, port))


def _ask_front_address(config: WorkerConfig, endpoint_url: str, port: int, ask: Callable[[str], str], say: Callable[[str], None], pair: PairCheck) -> str | None:
    """Ask for the private address on which the controller reaches the model (the TLS front's address) and write it as ``front_address``; ``None`` (nothing written) when skipped
    or not confirmed.  The exact (address, port) pair must be free here: a held pair is usually an old forwarder; the model server on 127.0.0.1 with the same port is fine."""
    offered = ""
    host = urllib.parse.urlsplit(endpoint_url).hostname or ""
    try:
        offered = validate_front_address(host)
    except ConfigurationError:
        offered = ""
    for _ in range(MAX_ADDRESS_TRIES):
        answer = ask(f"The private address of this machine on which the controller reaches the model, port {port} "
                     + (f"(Enter for {offered}, or type skip for no TLS front): " if offered else "(Enter or skip for no TLS front, for example 192.168.1.20 for a front): ")).strip()
        if answer.lower() == "skip" or (not answer and not offered):
            return _no_front(config, say)
        try:
            address = validate_front_address(answer or offered)
        except ConfigurationError as exc:
            say(str(exc))
            continue
        try:
            pair(address, port)
        except OSError as exc:
            if exc.errno == errno.EADDRNOTAVAIL:
                say(f"{address} is not an address of this machine, so a TLS front cannot listen on it. Check the address with `ip -brief address`, then type this machine's own private address.")
            elif exc.errno == errno.EADDRINUSE:
                say(f"Another process already listens on {address} port {port}, so the TLS front could not start there. If it is an old forwarder, stop it (for example `systemctl --user stop <unit>`) "
                    "and run setup again. The model server on 127.0.0.1 with the same port is fine. Nothing was written.")
                return None
            else:
                say(f"{address} port {port} cannot be used on this machine ({type(exc).__name__}: {' '.join(str(exc).split())[:120]}).")
            continue
        config.with_changes(front_address=address).save()
        say(f"Wrote front_address {address} to {config.path}. The worker will start its TLS front on {address} port {port} and pass connections to the model server.")
        return address
    say(f"No front address was confirmed in {MAX_ADDRESS_TRIES} tries, so none was written. Run setup again with --resume to be asked again.")
    return None


def _no_front(config: WorkerConfig, say: Callable[[str], None]) -> None:
    say(f"No TLS front address was written to {config.path}. Without a front the controller reaches the model over plain HTTP, which needs `insecure_network` to be allowed for it.")


def _services_record_problem(config: WorkerConfig, machine_id: str, service: dict[str, str], where: ServicesTarget) -> str | None:
    """Why a recorded "services list written" cannot be believed now, or ``None``: worker.json must name this machine's own path and the file must read back as planned (root-owned, same digest)."""
    try:
        path = machine_services_path(machine_id)
    except ServicesError as exc:
        return str(exc).rstrip(". ")
    if config.services_file != path:
        return f"worker.json names {config.services_file or 'no services list'}, not {path}"
    return services_problem(machine_id, config.endpoints[0].name, service, where)


def _listed_service(root: Path, machine_id: str, endpoint: str, where: ServicesTarget) -> dict[str, str] | None:
    """The service already in this machine's own services list for ``endpoint``, only when worker.json names that list and it reads back exactly as setup would have written it; else ``None``."""
    try:
        config = load_config(root)
        entries = load_services(f"{where.machines_root}/{machine_id}/services.json", owner_uid=where.owner_uid, anchor=where.anchor)
    except (ConductorError, OSError, ValueError):
        return None
    for entry in entries:
        if entry.endpoint != endpoint:
            continue
        candidate = {"unit": entry.unit, "scope": entry.scope, **({"container": entry.container} if entry.container else {})}
        if config.endpoints and _services_record_problem(config, machine_id, candidate, where) is None:
            return candidate
    return None


def _ask_unit(ask: Callable[[str], str], say: Callable[[str], None], check: ServiceCheck, resume: str) -> dict[str, str] | None:
    """Ask for the service that runs the model server, check it with the service manager and ask for a yes; ``None`` (nothing recorded) when none was confirmed or there is no terminal."""
    say("Type the name of the service that runs the model server, for example model-server.service. Setup checks it with the service manager (read only) before anything is recorded.")
    for _ in range(MAX_ADDRESS_TRIES):
        try:
            name = ask("Service name (for example model-server.service): ").strip()
            if not name:
                say("No name was typed.")
                continue
            scope = ask("Scope of that service, system or user: ").strip().lower()
        except EOFError:
            say(f"Setup needs a terminal to ask which service runs the model server, and none answered. Nothing was recorded. Run this at a terminal: {resume}")
            return None
        if scope not in SCOPES:
            say("Type system or user.")
            continue
        problem = check(name, scope)
        if problem is not None:
            say(f"Setup cannot use {name} ({scope} service): {problem} Nothing was recorded.")
            continue
        say(f"Checked with the {scope} service manager: {name} is loaded, running, and not started by a socket unit.")
        if confirm(ask, say, f"Use {name} ({scope} service) as the service that runs this model server? [y/N] "):
            return {"unit": name, "scope": scope}
        say("Not confirmed, so it was not recorded.")
    say(f"No service was confirmed in {MAX_ADDRESS_TRIES} tries. Nothing was recorded. To be asked again, run: {resume}")
    return None


def _name_service(root: Path, machine_id: str, address: str, endpoint: str, port: int, ask: Callable[[str], str], say: Callable[[str], None], find: ServiceLookup, resume: str,
                  where: ServicesTarget, unit: UnitTarget, check: ServiceCheck) -> int:
    """Find the systemd service that runs the model server by the address that answered and the granted port, and ask the person to confirm it; only a yes is recorded.  When the lookup is
    refused or the found service is not confirmed, the person types the service's name and scope, which is checked with the service manager and confirmed (never a hand edit of a file)."""
    found: ServiceFound | None = None
    try:
        found = find(address, port)
    except LookupRefused as refused:
        say(f"Setup could not name the service that runs the model server at {address}:{port}. {refused.reason}")
    service: dict[str, str] | None = None
    if found is not None:
        if found.container:
            say(f"The model server on {address}:{port} runs in the Docker container {found.container}, which the {found.scope} service {found.unit} runs in the foreground (process {found.pid}).")
            question = f"Is {found.unit} ({found.scope} service) the one that runs the container {found.container}, the model server? [y/N] "
        else:
            say(f"The program listening on {address}:{port} is {found.executable} (process {found.pid}), run by the {found.scope} service {found.unit}.")
            question = f"Is {found.unit} ({found.scope} service) the one that runs this model server? [y/N] "
        if confirm(ask, say, question):
            service = {"unit": found.unit, "scope": found.scope, **({"container": found.container} if found.container else {})}
        else:
            say("Not confirmed, so no service was recorded yet.")
    if service is None:
        listed = _listed_service(root, machine_id, endpoint, where) if found is None else None      # a service the person just declined is never replaced by a list
        if listed is not None:
            say(f"This machine's services list already names {listed['unit']} ({listed['scope']} service) for {endpoint} and reads back as it should, so it is accepted.")
            service = listed
            write_progress(root, step="services-written", mode=MODE_MODEL_HOST, machine_id=machine_id, address=address, service=service)
            return _start_worker(root, machine_id, address, service, ask, say, resume, unit)
        service = _ask_unit(ask, say, check, resume)
        if service is None:
            return 1
    write_progress(root, step="service-found", mode=MODE_MODEL_HOST, machine_id=machine_id, address=address, service=service)
    say(f"Recorded {service['unit']} ({service['scope']} service) as the service that runs the model server. Next, this machine's list of restartable services is written.")
    return _write_services(root, machine_id, address, endpoint, service, ask, say, resume, where, unit)


def _write_services(root: Path, machine_id: str, address: str, endpoint: str, service: dict[str, str], ask: Callable[[str], str], say: Callable[[str], None], resume: str,
                    where: ServicesTarget, unit: UnitTarget) -> int:
    """Put the confirmed service in this machine's own root-owned services list; only when it reads back exactly as planned is ``services_file`` set in worker.json and the step recorded."""
    if not write_machine_services(root=root, machine_id=machine_id, endpoint=endpoint, service=service, ask=ask, say=say, target=where, resume=resume):
        return 1
    path = machine_services_path(machine_id)
    load_config(root).with_changes(services_file=path).save()
    write_progress(root, step="services-written", mode=MODE_MODEL_HOST, machine_id=machine_id, address=address, service=service)
    say(f"The services list is in place at {path} and worker.json names it. A restart of {service['unit']} still needs the controller's "
        "restart switch, the administrator's declaration and (for a system service) the polkit rule printed by `forgecommand-worker service-rules --print`. Next, this worker is started as a user service.")
    return _start_worker(root, machine_id, address, service, ask, say, resume, unit)


def _start_worker(root: Path, machine_id: str, address: str, service: dict[str, str], ask: Callable[[str], str], say: Callable[[str], None], resume: str, unit: UnitTarget) -> int:
    """Write, enable and start the worker's systemd user unit (FC-44i); the step is recorded only when the service reports active."""
    def written(started: Any) -> None:
        write_progress(root, step="unit-written", mode=MODE_MODEL_HOST, machine_id=machine_id, address=address, service=service, unit=started_record(started))
    started = start_user_unit(root=root, machine_id=machine_id, ask=ask, say=say, target=unit, resume=resume, on_written=written)
    if started is None:
        return 1
    write_progress(root, step="worker-started", mode=MODE_MODEL_HOST, machine_id=machine_id, address=address, service=service, unit=started_record(started))
    say("Setup of this model host is done.")
    return 0


def _poll_grant(config: WorkerConfig, results: dict[str, Any], machine_id: str, send: ReportSender, say: Callable[[str], None], sleep: Callable[[float], None], resume: str,
                *, limit: int) -> tuple[str, GrantFacts | None]:
    told = False
    for attempt in range(limit):
        status: int | None = None
        answer: dict[str, Any] = {}
        try:
            status, answer = send(config, build_report(config, self_test=results))
        except ControllerUnreachable as exc:
            if attempt == 0:
                say(f"The controller could not be reached just now ({exc}). Setup keeps trying.")
        if status in (401, 403):
            say(f"The controller did not accept this machine's report (HTTP {status}): it may have been revoked or its certificate may not be accepted. Nothing was changed. Ask an administrator, then run `forgecommand-worker status`.")
            return "refused", None
        if status == 200:
            try:
                grants = parse_grants(answer)
            except ConfigurationError as exc:
                say(f"The controller's answer about this machine's grant was not understood ({exc}), so nothing was used. Nothing was changed.")
                return "refused", None
            if grants:
                grant = grants[0]
                say(f"The controller granted this machine the endpoint {grant.name}: model {grant.served_model_id} ({grant.model_identity}), port {grant.port}, context {grant.context_capacity}, "
                    f"up to {grant.max_output_tokens} output tokens, until {grant.expires_at}.")
                return "grant", grant
        if limit > 1 and not told:
            told = True
            say(f"Waiting for the administrator to make the telemetry grant for {machine_id}. On the controller, step 13 of the wizard should be showing that {machine_id} has enrolled and asking "
                "for the grant. A grant is only delivered here when its endpoint URL has an explicit port and a maximum output token limit, and when the controller knows the endpoint; if this stays empty, "
                "ask the administrator to set both, or, if the controller was started before the model server was set up, to restart the controller service. "
                f"This machine asks every {int(GRANT_POLL_SECONDS)} seconds. Press Ctrl-C to stop; continue later with: {resume}")
        if attempt + 1 < limit:
            sleep(GRANT_POLL_SECONDS)
    if limit > 1:
        say(f"No grant arrived in the time setup waits. Continue later with: {resume}")
    return "timeout", None


def _confirm_address(grant: GrantFacts, offered: str, ask: Callable[[str], str], say: Callable[[str], None], fetch: ModelsFetcher) -> str | None:
    """The address on this machine where the granted model answers, confirmed by the person; ``None`` when none did (nothing is written then).

    The worker does not know the controller's URL for the endpoint (it may be a forward or a proxy, which is allowed), so it offers this machine's own loopback and lets the person type another."""
    candidate: str | None = None
    for _ in range(MAX_ADDRESS_TRIES):
        if candidate is None:
            candidate = ask(f"The address of the model server on this machine, port {grant.port} (Enter for {offered}): ").strip() or offered
        if _ADDRESS.fullmatch(candidate) is None:
            say("That does not look like an address. Write a name or an IP address, with no port.")
            candidate = None
            continue
        try:
            listed = fetch(candidate, grant.port)
        except (OSError, ValueError) as exc:
            say(f"Nothing usable answered at {candidate}:{grant.port} ({type(exc).__name__}: {' '.join(str(exc).split())[:120]}).")
            offered, candidate = candidate, None
            continue
        if grant.served_model_id not in listed:
            say(f"{candidate}:{grant.port} answered, but its /v1/models does not list the granted model {grant.served_model_id}.")
            offered, candidate = candidate, None
            continue
        say(f"{candidate}:{grant.port} answered and lists {grant.served_model_id}. The controller reaches this server by its own URL, which may differ from this address (a forward or a proxy); that is allowed.")
        again = ask("Press Enter to use this address, or type another to try: ").strip()
        if not again:
            return candidate
        offered, candidate = candidate, again
    say(f"No address was confirmed in {MAX_ADDRESS_TRIES} tries.")
    return None


def _send_report(config: WorkerConfig, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    identity = WorkerIdentity(config.identity_dir)
    host, port = config.host_and_port()
    answer = ControllerClient(host, port, authority_path=identity.authority_path, certificate_path=identity.certificate_path, key_path=identity.key_path,
                              server_name=config.server_name).post_json(REPORT_PATH, body)
    return answer.status, (answer.json() if answer.status == 200 else {})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _fetch_models(host: str, port: int) -> list[str]:
    """The model ids ``GET /v1/models`` lists at this address: no proxy, no redirect, a short wait, a bounded read.  Anything else raises (OSError or ValueError)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(f"http://{host}:{port}/v1/models", timeout=5) as response:
            if response.status != 200:
                raise OSError(f"HTTP {response.status}")
            body = json.loads(response.read(1_000_000).decode("utf-8"))
    except urllib.error.URLError as exc:
        raise OSError(str(exc.reason)) from exc
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, list):
        raise ValueError("the answer is not a model list")
    return [item["id"] for item in data if isinstance(item, dict) and isinstance(item.get("id"), str)]


def _ask_mode(ask: Callable[[str], str], say: Callable[[str], None]) -> str:
    for _ in range(MAX_ADDRESS_TRIES):
        say("What is this machine for?")
        for number, (_mode, words) in enumerate(MODES, 1):
            say(f"    {number}. {words}")
        answer = ask("Enter 1 or 2: ").strip()
        if answer in ("1", "2"):
            return MODES[int(answer) - 1][0]
        say("That is not one of the choices. Enter 1 or 2.")
    say(f"No choice was made in {MAX_ADDRESS_TRIES} tries, so setup stopped. Nothing was changed. Run `forgecommand-worker setup` again and enter 1 or 2.")
    raise _Stop(1)


def _ask_address(root: Path, ask: Callable[[str], str], say: Callable[[str], None]) -> str:
    for _ in range(MAX_ADDRESS_TRIES):
        answer = ask("The controller's worker address, HOST:PORT (for example 192.0.2.10:9443): ").strip()
        try:
            WorkerConfig(root=root, controller=answer).host_and_port()
            return answer
        except ConductorError:
            say("That does not look like an address. Write it as HOST:PORT, for example 192.0.2.10:9443.")
    say(f"No controller address was given in {MAX_ADDRESS_TRIES} tries, so setup stopped. Nothing was changed. Ask whoever runs the controller for its worker address, then run setup again.")
    raise _Stop(1)


def _ask_code(ask_secret: Callable[[str], str], say: Callable[[str], None]) -> str:
    for attempt in range(MAX_CODE_TRIES):
        typed = ask_secret("The one-time enrollment code (not shown as you type): ")
        try:
            token, secret, fingerprint = parse_code(normalise_code(typed))
        except EnrollmentError:
            left = MAX_CODE_TRIES - attempt - 1
            say("That is not a valid enrollment code" + (f"; {left} {'try' if left == 1 else 'tries'} left." if left else "."))
            continue
        say("Code read: " + shown_code(token, secret, fingerprint))
        return normalise_code(typed)
    say(f"The code was not valid {MAX_CODE_TRIES} times. Ask an administrator for the code again (forgecommand machine code create). {INTERRUPTED}")
    raise _Stop(1)


def worker_program_path() -> str | None:
    """The absolute path of the worker program that is running now (never a fixed path): ``sys.argv[0]`` when it names ``forgecommand-worker``, else that file beside the running Python."""
    for candidate in (sys.argv[0] if sys.argv else "", str(Path(sys.executable).parent / "forgecommand-worker")):
        if candidate and Path(candidate).name == "forgecommand-worker":
            absolute = os.path.abspath(candidate)
            if os.path.isfile(absolute):
                return absolute
    return None


def worker_program_lines(root: Path) -> list[str]:
    """What a person needs to let the controller reach this machine over SSH: the program's full path and the command that prints the matching authorized_keys line."""
    program = worker_program_path()
    if program is None:
        return []
    return [f"Worker program: {program}",
            "If the controller reaches this machine over SSH, print its authorized_keys line on the controller with: forgecommand ssh-machine authorized-key --print --machine-id MACHINE-ID "
            f"--worker-program {shlex.quote(program)} --worker-root {shlex.quote(str(root))} --from CONTROLLER-ADDRESS"]


def _closing(mode: str) -> Callable[[str, Path], list[str]]:
    def lines(machine_id: str, root: Path) -> list[str]:
        if mode == MODE_MODEL_HOST:
            return [f"Enrolled as {machine_id}. This machine is quarantined and is given no work.",
                    "It serves a model, so it holds only a telemetry grant.", *key_check_lines(root), *worker_program_lines(root)]
        return [f"Enrolled as {machine_id}. This machine is quarantined: the controller can see it but gives it no work.",
                "Setup carries on here: it asks for the agent program and the model server the agents use, then starts this worker as a service. "
                "When the worker is running, setup prints the command that approves this machine.", *key_check_lines(root), *worker_program_lines(root)]
    return lines


def approve_command(machine_id: str) -> str:
    return (f"forgecommand machine approve --machine-id {shlex.quote(machine_id)} --trust-zone restricted --repository REPOSITORY --concurrency 1 "
            "--actor operator --reason 'new machine'")


def run_command(root: Path) -> str:
    return f"forgecommand-worker --root {shlex.quote(str(root))} run"


def by_hand_lines(machine_id: str, root: Path) -> list[str]:
    """The commands a work machine's first setup run prints, for a person who must finish without setup's record: start the worker, then approve the machine."""
    return ["If this machine is meant to run ForgeCommand's agents, the commands to finish are:",
            "    start the worker service on this machine:", f"        {run_command(root)}",
            "    then, on the controller, an administrator or an operator approves it with:", f"        {approve_command(machine_id)}"]
