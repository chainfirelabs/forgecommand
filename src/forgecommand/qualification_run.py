"""``forgecommand qualification run`` and ``forgecommand fleet draft`` (D-014, F-030).

One QUICK run exercises a configured endpoint end to end in a throwaway controller root and turns the result into
hashed evidence, a PASS (and, when needed, a FAIL) ``QualificationRecord`` and a ready-to-confirm activation plan.  It
never confirms or activates anything: Fleet activation stays a human confirmation.

Authority and safety rules this module keeps:

* The live root is only READ during the run (configuration, Fleet manifest, active claims).  Nothing runs in it and the
  controller lock is never taken; the only live writes are the records, made through the ordinary controller ledger API
  after the run, and a copy of a not-yet-stored agent tool into ForgeCommand's own store (``agent-tools/``, FC-48b), made
  after every preflight refusal; bytes already stored are not copied again (FC-48b2).
* Every case runs in a fresh throwaway root under ``<root>/.runtime/qualification/<run-id>/work`` (mode 0700) whose
  rollout mode is forced to SHADOW, whose reviewer adapter is disabled and whose policy lacks ``require_qualified_dispatch``
  (recorded in the evidence).  The trust invariant (unqualified output is human gated) is NOT relaxed: a role passes only
  when the controller reached that gate itself.
* Worker output, process exit and terminal state are never acceptance evidence: the controller's own verification of a
  throwaway-repository check decides, and the runner re-reads the verified commit with Git.
* Unknown or unreadable facts fail closed: unreadable telemetry, an unknown role, a missing Fleet entry or any exception
  FAILs the affected roles with a plain reason and keeps the partial evidence.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import http.client
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from . import __version__
from . import controller_seams, qualification_suite as suite
from . import operator_commands as oc
from .build_identity import build_identity, controller_build
from .config import _REMOTE_MACHINE, _REMOTE_SERVICE, CONTAINER_NAME, InferenceEndpoint, LocalUnitSource, MachineServiceSource, Settings, require_allowed_inference_url
from .remote_telemetry import MEMORY_FIXES, MEMORY_PROBLEMS, RemoteTelemetry, derive_remote_telemetry, judge_own_memory, parse_memory
from .worker.service_lookup import LookupRefused, find_service
from .worker.services import CGROUP_ROOT, read_cgroup_memory, read_container_memory, read_machine_swap_out, unit_memory_generation
from .capacity import default_policy as default_capacity_policy
from .policy_store import POLICIES, RETRY, read_current
from .inference_policy import CheckedHTTPConnection, InferenceNetworkPolicy, api_root, is_loopback_host
from .environment_contracts import FleetManifest, QualificationRecord, canonical_json_bytes, effective_time_limits, payload_sha256
from .errors import ConductorError, ConfigurationError
from .file_names import create_person_path
from .packets import REPORTED_AGENT_TOOL_FIELD
from .qualification_gate import CONTROLLER_MACHINE, dispatch_capability_id, endpoint_identity_matches, endpoint_machine, kept_roles, runtime_adapter_of
from .repositories import RepositoryRegistry
from .runtime.acp import RUNTIME_ADAPTER_ID
from .runtime.omp import capability_label

RUN_DIRECTORY = "qualification"
# The setup wizard sets this to "1" for the qualification commands it runs. The next step of the wizard activates the Fleet, so the run then
# says that in one line instead of printing the fleet confirm-activation and fleet activate commands (the CLI keeps them: there they are the next step).
WIZARD_VARIABLE = "FORGECOMMAND_SETUP_WIZARD"
_UNIT = re.compile(r"^[A-Za-z0-9:._@][A-Za-z0-9:._@-]{0,127}$")
_UNIT_TYPES = (".service", ".socket", ".device", ".mount", ".automount", ".swap", ".target", ".path", ".timer", ".slice", ".scope")


def canonical_unit_name(unit: str | None) -> str | None:
    """A valid unit name without a unit type gets ``.service`` (what ``systemctl`` assumes); any other value is returned unchanged (an invalid name is refused later, by name)."""
    if not unit or not _UNIT.fullmatch(unit) or unit.endswith(_UNIT_TYPES) or len(unit) > 120:
        return unit
    return unit + ".service"
_FAILURE_STATES = frozenset({
    "REWORK", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "STALLED", "FAILED", "POLICY_BLOCKED", "CANCEL_REQUESTED", "CANCELED",
    "REMOTE_DIVERGENCE", "RECONCILE_PENDING", "ACCEPTED", "READY_FOR_MANUAL_PUBLICATION", "PUBLICATION_REVIEW_REQUIRED",
})
_MAX_REPEATED_STEP_ERRORS = 30


class QualificationRefusal(ConductorError):
    """A plain, already-worded refusal with a stable code; nothing was run or changed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class TelemetryUnavailable(ConductorError):
    """A telemetry source could not be read (never treated as a healthy zero)."""


class RunCanceled(BaseException):
    """A caller asked a running qualification to stop (D-029).  Like ``KeyboardInterrupt`` it is not an ``Exception``, so no per-case
    handler swallows it: every ``finally`` still runs, the running case's task is canceled and its runner directories are cleaned, and nothing
    is recorded for the interrupted run."""


# ----------------------------------------------------------------------------------------------- seams
@dataclass
class TelemetryReaders:
    """The three host facts of the telemetry window; tests inject fakes, production reads systemd and /proc."""

    unit_state: Callable[[str, bool], dict[str, Any]]
    oom_kill: Callable[[], int]
    swap_used_bytes: Callable[[], int]
    swap_out_bytes: Callable[[], int] | None = None         # FC-49r4c R4: the machine's swapped-out bytes (context only); None = not read
    container_memory: Callable[[str], dict[str, Any]] | None = None     # FC-49r4c R10: a named container's own memory reading (the worker's shape); None = not read


CONTAINER_CLIENTS = frozenset({"docker", "podman", "nerdctl", "docker-compose", "podman-compose"})


def _main_process_holds_the_server(pid: int, proc_root: str | Path) -> bool:
    """FC-HYG2b: whether the unit's own cgroup can stand for the model server.  Not when its main process is a container client (``docker run``
    in the foreground): the server then lives in the container runtime's cgroup and the unit's numbers would read healthy (fail open).  A main
    process that is gone or cannot be read is not trusted either; the host-wide rule then judges."""
    if pid <= 0:
        return False
    try:
        argv = (Path(proc_root) / str(pid) / "cmdline").read_bytes().split(b"\0")
    except OSError:
        return False
    program = Path(argv[0].decode("utf-8", "replace")).name if argv and argv[0] else ""
    return bool(program) and program not in CONTAINER_CLIENTS


def _main_process_is_container_client(pid: int, proc_root: str | Path) -> bool:
    """Whether the unit's main process is a container client (``docker run`` in the foreground), so the server lives in a container, not in the unit's own cgroup."""
    try:
        argv = (Path(proc_root) / str(pid) / "cmdline").read_bytes().split(b"\0")
    except OSError:
        return False
    return bool(argv and argv[0]) and Path(argv[0].decode("utf-8", "replace")).name in CONTAINER_CLIENTS


def read_unit_state(unit: str, system: bool, *, cgroup_root: str | Path = CGROUP_ROOT, proc_root: str | Path = "/proc") -> dict[str, Any]:
    command = ["systemctl", *([] if system else ["--user"]), "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "NRestarts", "-p", "MainPID", "-p", "ActiveEnterTimestamp", "-p", "ControlGroup"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise TelemetryUnavailable(f"systemctl could not be run ({type(exc).__name__})") from exc
    values = dict(line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line)
    if completed.returncode != 0 or values.get("LoadState") != "loaded":
        raise TelemetryUnavailable(f"systemd has no {'system' if system else 'user'} unit named {unit!r} (it is not loaded)")
    try:
        restarts = int(values["NRestarts"])
        pid = int(values.get("MainPID", "0"))
    except (KeyError, ValueError) as exc:
        raise TelemetryUnavailable(f"systemd did not report NRestarts for {unit!r}") from exc
    state = {"ActiveState": values.get("ActiveState", ""), "NRestarts": restarts, "MainPID": pid, "ActiveEnterTimestamp": values.get("ActiveEnterTimestamp", "")}
    if _main_process_is_container_client(pid, proc_root):       # FC-HYG2b: the server then lives in a container's cgroup, not the unit's; a container must be named to judge it (FC-49r4c R10, R13)
        state["ContainerClient"] = True
    elif _main_process_holds_the_server(pid, proc_root):
        group = values.get("ControlGroup")      # FC-49r4c R1, R2: the unit's own memory in the worker's shape (cumulative swap-out, oom kills, generation), one problem code when it cannot be read
        generation = unit_memory_generation(group, pid)
        state["Memory"] = {"memory_source": "unit", **({"memory_generation": generation, **read_cgroup_memory(group, cgroup_root)} if generation is not None else {"memory_problem": "cgroup_unreadable"})}
    else:
        state["Memory"] = {"memory_source": "unit", "memory_problem": "cgroup_unreadable"}
    return state


@dataclass(frozen=True)
class LocalUnitFinding:
    """One configured endpoint whose telemetry source is a local unit with no container.  ``status`` is ``container_client`` (the unit's main process is a
    container client, so the container must be named), ``ok`` (it is not), or ``unknown`` (the unit could not be read, so nothing is claimed)."""

    endpoint_id: str
    unit: str
    status: str
    detail: str = ""

    @property
    def fix_command(self) -> str:
        return f"forgecommand setup endpoint telemetry {self.endpoint_id} --local"

    @property
    def words(self) -> str:
        return (f"The model server {self.endpoint_id!r} is recorded as running from the unit {self.unit!r} with no container, but that unit only starts a container client "
                f"(a foreground `docker run`), so its own memory and restarts cannot be judged and the qualification would fail its health rule only after every case ran. "
                f"Next: run `{self.fix_command}` (it finds the container and asks you to confirm it), then run again.")


def check_local_unit_sources(settings: Settings, endpoint_ids: Any, *, reader: Callable[[str, bool], dict[str, Any]] | None = None) -> list[LocalUnitFinding]:
    """The early check before a requalification: for each endpoint whose telemetry source is a local unit with no container, read the unit and report whether its main process is a
    container client.  Read-only.  An endpoint with a container, a machine service or no source is not examined; a unit that cannot be read is ``unknown``, never ``ok``."""
    read = reader or read_unit_state
    findings: list[LocalUnitFinding] = []
    for endpoint_id in sorted(set(endpoint_ids)):
        try:
            source = settings.telemetry_source(endpoint_id)
        except ConfigurationError:
            continue
        if not isinstance(source, LocalUnitSource) or source.container:
            continue
        try:
            state = read(source.unit, source.system)
        except Exception as exc:  # noqa: BLE001 - an unreadable unit is unknown, never healthy
            findings.append(LocalUnitFinding(endpoint_id, source.unit, "unknown", f"the unit could not be read ({type(exc).__name__})"))
            continue
        findings.append(LocalUnitFinding(endpoint_id, source.unit, "container_client" if state.get("ContainerClient") else "ok"))
    return findings


def container_client_problems(settings: Settings, endpoint_ids: Any, *, reader: Callable[[str, bool], dict[str, Any]] | None = None) -> list[LocalUnitFinding]:
    """Only the endpoints the run would fail on its health rule: a unit that is a container client with no container named.  An unreadable unit is not added here (the run already refuses it)."""
    return [finding for finding in check_local_unit_sources(settings, endpoint_ids, reader=reader) if finding.status == "container_client"]


def read_oom_kill() -> int:
    try:
        for line in Path("/proc/vmstat").read_text().splitlines():
            if line.startswith("oom_kill "):
                return int(line.split()[1])
    except (OSError, ValueError) as exc:
        raise TelemetryUnavailable("/proc/vmstat could not be read") from exc
    raise TelemetryUnavailable("/proc/vmstat has no oom_kill counter")


def read_swap_used_bytes() -> int:
    try:
        facts = {line.split(":")[0]: int(line.split(":")[1].split()[0]) for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith(("SwapTotal:", "SwapFree:"))}
        return (facts["SwapTotal"] - facts["SwapFree"]) * 1024
    except (OSError, ValueError, KeyError, IndexError) as exc:
        raise TelemetryUnavailable("/proc/meminfo could not be read") from exc


def read_swap_out_bytes() -> int:
    """FC-49r4c R4: the machine-wide swap-out counter, through the worker's shared reader (so both paths read the same number the same way)."""
    value = read_machine_swap_out()
    if value is None:
        raise TelemetryUnavailable("/proc/vmstat has no usable pswpout counter")
    return value


def default_http(method: str, url: str, body: dict[str, Any] | None, timeout: float, policy: InferenceNetworkPolicy | None = None) -> tuple[int, bytes]:
    require_allowed_inference_url(url, policy, "qualification endpoint URL")
    parsed = urlsplit(url)
    # Off loopback (only possible under a declared inference_network_policy) the connection goes to a checked address, never to the name again (D-021).
    connection = (http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=timeout) if is_loopback_host(parsed.hostname)
                  else CheckedHTTPConnection(parsed.hostname or "", parsed.port or 80, policy=policy, timeout=timeout))
    try:
        payload = None if body is None else json.dumps(body).encode("utf-8")
        connection.request(method, parsed.path or "/", body=payload, headers={"Content-Type": "application/json", "Accept": "application/json"})
        response = connection.getresponse()
        return response.status, response.read(1_000_001)[:1_000_000]
    finally:
        connection.close()


def _default_controller(settings: Settings) -> Any:
    from .controller import Controller
    return Controller(settings)


def _default_maintenance(controller: Any) -> None:
    from .service import run_maintenance_cycle
    run_maintenance_cycle(controller)


def _default_runner_sweep(settings: Settings, namespaces: list[Path] | None, grace_seconds: float) -> dict[str, Any]:
    """Remove runner directories whose runner provably ended (F-044); never raises, never touches a runner that may still exist."""
    from .runner_cleanup import sweep_runner_directories
    try:
        return sweep_runner_directories(settings, namespaces=namespaces, grace_seconds=grace_seconds).summary()
    except Exception as exc:  # noqa: BLE001 - housekeeping must not fail or hide a qualification result
        return {"removed_count": 0, "kept_count": 0, "problems": [oc.bounded_words(f"{type(exc).__name__}: {exc}", 200)]}


class _UnsetWait(float):
    """The value of ``Seams.worker_timeout`` when no caller set it (FC-QT-R1 S6); a plain float, even 900.0, is an explicit choice."""


_DEFAULT_WORKER_WAIT = _UnsetWait(suite.WORKER_CASE_TIMEOUT_SECONDS)


@dataclass
class Seams:
    """Everything a deterministic test replaces; the defaults are the production behavior."""

    http: Callable[[str, str, dict[str, Any] | None, float], tuple[int, bytes]] = default_http
    readers: TelemetryReaders = field(default_factory=lambda: TelemetryReaders(read_unit_state, read_oom_kill, read_swap_used_bytes, read_swap_out_bytes, read_container_memory))
    find_service: Callable[[str, int], Any] = find_service       # FC-49r4c R10: which unit, scope and container serve an address and port (worker.service_lookup); tests replace it
    controller_factory: Callable[[Settings], Any] = _default_controller       # builds the THROWAWAY controller for one case
    root_controller_factory: Callable[[Settings], Any] = _default_controller  # builds the controller on the real root for the records
    maintenance: Callable[[Any], None] = _default_maintenance
    runner_sweep: Callable[[Settings, list[Path] | None, float], dict[str, Any]] = _default_runner_sweep  # removes leftover runner directories
    worker_seam: Callable[[Any, "CaseContext"], None] | None = None           # called every poll while a case waits (tests play the worker)
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    monotonic: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    worker_timeout: float = _DEFAULT_WORKER_WAIT     # the unset marker: equals the default number, but only an explicit value (even 900) is a caller's override
    poll_interval: float = suite.POLL_INTERVAL_SECONDS
    # D-029: the dashboard job watches a run.  ``on_progress(event)`` receives small dicts (event "started", "role_started", "role_finished");
    # ``should_cancel()`` is polled between steps and raises ``RunCanceled`` when true.  Both default to doing nothing.
    on_progress: Callable[[dict[str, Any]], None] | None = None
    should_cancel: Callable[[], bool] | None = None
    # F-050: the catalog and completion cases wait this long, trying again every ``endpoint_wait_interval`` seconds, for a model server that refuses
    # or resets the connection (it may be restarting) or does not answer in time.  Any other failure, and any answer, is judged at once.
    endpoint_wait_seconds: float = 120.0
    endpoint_wait_interval: float = 5.0
    # FC-46d2: builds the reader of a machine service's telemetry from the controller database (read-only); tests replace it.  None means the production reader.
    remote_telemetry: Callable[[Settings], Any] | None = None
    # FC-47b1: the quick checks before any case.  ``agent_version`` reads the installed agent tool's version (raises when it cannot); ``server_answers``
    # makes one short request to a URL and returns the HTTP status, raising OSError/HTTPException when nothing answers.  Tests replace both.
    agent_version: Callable[[Path], str] | None = None
    # FC-48a: ``agent_digest`` returns the SHA-256 (hex) of the agent program file's bytes, recorded in the records' ``agent_tool``; tests replace it.
    agent_digest: Callable[[Path], str] | None = None
    # FC-48b: ``agent_store(settings, version)`` copies the configured source into ForgeCommand's own store and returns the stored copy; a test that stubs ``agent_digest`` instead keeps the old, store-less path.
    agent_store: Callable[[Settings, str], Any] | None = None
    server_answers: Callable[[str, float], int] | None = None


@dataclass
class RunRequest:
    root: Path
    endpoint_id: str
    fleet_id: str
    actor: str
    reason: str
    kind: str = suite.KIND
    ttl_days: int = suite.DEFAULT_TTL_DAYS
    service_unit: str | None = None
    system_service: bool = False
    roles: list[str] | None = None
    actor_label: str | None = None
    # False records the PASS/FAIL records only and derives no per-endpoint activation plan (the dashboard job derives one plan for the whole Fleet).
    plan_activation: bool = True
    agent_tool_candidate: dict[str, str] | None = None     # FC-48f3: the exact {adapter_id, version, sha256} this run qualifies; None means "copy the configured source first" (the default)
    # FC-46d2: read the restart telemetry from a machine's service (both given) instead of a local unit (service_unit); neither given means the configuration decides.
    telemetry_machine: str | None = None
    machine_service: str | None = None
    container: str | None = None    # FC-49r4c R9: the container the local service_unit runs; None means the configuration's entry for the endpoint decides
    # FC-QUAL-FAST QF-3: True skips the default roles that already hold a dispatch-grade PASS record for this manifest (``qualification run`` and the wizard set it; --all-roles clears it).
    # False, the default for every other caller (requalify jobs, model change, rollback), runs every role as it always did.  Explicit ``roles`` always run what they name.
    keep_passed_roles: bool = False
    # False when a page shows this run's words (a Fleet requalification job): a page is sent no path of the controller's machine, so a command in them names no --root.
    commands_name_root: bool = True

    def __post_init__(self) -> None:
        # FC-M2-POLISH P1: a unit given without its type (``model-server``) is the service ``model-server.service``, the form systemd and the listener lookup report, so the two compare equal
        self.service_unit = canonical_unit_name(self.service_unit)


@dataclass
class CaseContext:
    """What a test worker seam needs to play the worker for one running case."""

    controller: Any
    case: suite.RoleCase
    root: Path
    repository: Path
    repository_id: str
    endpoint_id: str
    capability_id: str
    plan_id: str
    task_id: str


@dataclass
class CaseHooks:
    """Optional extensions for one case, for a caller other than ``qualification run`` (FC-23.3: the behavioural fixture check of a skill).  ``qualification run`` passes none, and then every
    code path below is exactly what it was.

    ``prepare_controller(controller, settings, repository_id)`` runs once the throwaway controller exists and its repository is registered, before the objective is submitted (the skill check
    places the skill in the throwaway settings here).  ``inspect(controller, task_id, details)`` runs when the case ends, before its task is released, and may add bounded facts to ``details``.
    ``observe`` makes the judgement keep which assertions passed, whether the behaviour check passed, and the state the task ended in, for a record of the outcome.  None of them changes
    what passes."""

    prepare_controller: Callable[[Any, Settings, str], None] | None = None
    inspect: Callable[[Any, str, dict[str, Any]], None] | None = None
    observe: bool = False


class AllRolesKept(Exception):
    """Every role this run would qualify already holds a dispatch-grade PASS record (QF-3); raised by ``preflight`` before anything is claimed, copied or run."""

    def __init__(self, kept: dict[str, str], endpoint: InferenceEndpoint, manifest: FleetManifest):
        super().__init__("every role already has a dispatch-grade PASS record")
        self.kept, self.endpoint, self.manifest = kept, endpoint, manifest


@dataclass
class Preflight:
    settings: Settings
    endpoint: InferenceEndpoint
    manifest: FleetManifest
    manifest_endpoint: dict[str, Any]
    roles: list[str]
    policy_profile: str
    credential_profile: str
    capability_id: str
    provider: str = ""
    owner: str = ""
    service_unit: str = ""      # the unit this run reads restart telemetry from; named when the model server does not answer (F-050)
    system_service: bool = False
    suite_version: str = suite.SUITE_VERSION   # the suite version the Fleet manifest requires for these roles and this build supports (F-075); records and evidence carry it
    telemetry_machine: str = ""    # FC-46d2: the machine and service the restart telemetry is read from; empty for a local unit
    machine_service: str = ""
    remote: Any = None            # the RemoteTelemetry reader when the source is a machine service
    agent_tool: dict[str, str] | None = None    # FC-48a: {adapter_id, version, sha256} of the agent program that runs the cases, for an ACP capability; the records carry it
    agent_tool_path: str | None = None          # FC-48b: the stored copy the local cases launch (its sha256 is in agent_tool); None when no store was used (a stubbed digest, another runtime)
    container: str = ""         # FC-49r4c R9, R10: the container the local unit runs, when one is named (request or configuration); its own memory group judges the window
    kept: dict[str, str] = field(default_factory=dict)    # FC-QUAL-FAST QF-3: {role: id of the PASS record it was kept from}; those roles are not in ``roles`` and run no case
    commands_name_root: bool = True    # as ``RunRequest.commands_name_root``

    @property
    def time_limits(self) -> dict[str, int]:
        """FC-QT-a: the four case time limits this run uses, read from the Fleet manifest's health policy (the defaults when it sets none, and for a run with no manifest)."""
        if self.manifest is None:
            return dict(suite.DEFAULT_TIME_LIMITS)
        return effective_time_limits(self.manifest.envelope.payload["activation_policy"]["health_policy"])


# ------------------------------------------------------------------------------------------- small helpers
def _limits(pre: Any) -> dict[str, int]:
    """The case time limits of a run (FC-QT-a); a stand-in without any means the defaults."""
    return getattr(pre, "time_limits", None) or dict(suite.DEFAULT_TIME_LIMITS)


def _worker_limit(pre: Any, seams: "Seams") -> float:
    """The agent-role wait: the Fleet's limit, unless a caller set ``Seams.worker_timeout`` (tests and the skill-fixture runs do), even to the default number."""
    return float(_limits(pre)["worker_case_seconds"]) if isinstance(seams.worker_timeout, _UnsetWait) else seams.worker_timeout


def _used_limits(pre: Any, seams: "Seams") -> dict[str, Any]:
    """FC-QT-R1 S6: the limits this run really waited under: the manifest's four, with the agent wait ``_worker_limit`` returns (the one source for the evidence and the record)."""
    wait = _worker_limit(pre, seams)
    return {**_limits(pre), "worker_case_seconds": int(wait) if float(wait).is_integer() else wait}


_LIMIT_FLAGS = {"completion_seconds": "--completion-seconds", "answer_case_seconds": "--answer-case-seconds", "job_case_seconds": "--job-case-seconds", "worker_case_seconds": "--worker-case-seconds"}


def _time_limit_reason(pre: Any, key: str, what: str, limit: float | None = None) -> str:
    """FC-QT-b: the plain words for a case that ended on its time limit: what did not finish, the limit and its key, why, and the next Fleet draft with the matching flag at a larger value."""
    seconds = int(limit if limit is not None else _limits(pre)[key])
    larger = min(suite.TIME_LIMIT_MAX_SECONDS, max(seconds + 1, seconds * 2))
    manifest = getattr(pre, "manifest", None)
    fleet_id = getattr(manifest, "envelope", None) and manifest.envelope.object_id or "my-fleet"
    profile = manifest.envelope.payload.get("deployment_profile_id") if getattr(manifest, "envelope", None) else None
    command = oc.fleet_draft_command(pre.endpoint.endpoint_id, fleet_id, profile, f"{_LIMIT_FLAGS[key]} {larger}")
    return (f"The model server did not finish {what} within the {seconds} s time limit (`{key}`). This Fleet version sets it; a slower machine may need more. "
            f"Next: Admin, Models and tools, Change time limits: set {key.replace('_seconds', '').replace('_', ' ')} to {larger}. "
            f"Or draft the next Fleet version with a larger limit (`{command}`), import it, qualify it, and activate it.")


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _bounded(value: Any, limit: int = suite.MAX_EVIDENCE_TEXT) -> str:
    return str(value)[:limit]


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    os.chmod(path, 0o600)


def _mkdir_private(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)
    return path


def run_directory_root(settings: Settings) -> Path:
    return Path(settings.runtime_dir) / RUN_DIRECTORY


def refusal(code: str, what: str, why: str, nxt: str) -> QualificationRefusal:
    return QualificationRefusal(code, f"{what} {why} Next: {nxt}")


def check_cancel(seams: "Seams") -> None:
    """Raise ``RunCanceled`` when the caller asked the run to stop; a faulty callback never cancels or breaks a run."""
    if seams.should_cancel is None:
        return
    try:
        stop = bool(seams.should_cancel())
    except Exception:  # noqa: BLE001 - an unreadable cancel signal is "keep going"; the caller's own deadline still bounds the run
        return
    if stop:
        raise RunCanceled()


_PROGRESS_LOCK = threading.RLock()  # FC-47i: roles that run side by side report through one callback at a time, so lines never interleave


def _progress(seams: "Seams", event: str, **fields: Any) -> None:
    if seams.on_progress is None:
        return
    try:
        with _PROGRESS_LOCK:
            seams.on_progress({"event": event, **fields})
    except Exception:  # noqa: BLE001 - reporting progress must never change a run
        pass


# ------------------------------------------------------------------------------- plain progress lines (F-055)
def seconds_words(seconds: float) -> str:
    """A short plain duration: ``0.1 s``, ``56 s``, ``2 min 5 s``."""
    seconds = max(0.0, float(seconds))
    if seconds < 10:
        return f"{seconds:.1f} s"
    whole = int(round(seconds))
    return f"{whole} s" if whole < 120 else f"{whole // 60} min {whole % 60} s" if whole % 60 else f"{whole // 60} min"


def _long_words(seconds: float) -> str:
    whole = int(round(max(0.0, seconds)))
    if whole >= 90:
        minutes = int(round(whole / 60))
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    return f"{whole} second{'s' if whole != 1 else ''}"


def _minutes_words(seconds: float) -> str:
    """A countdown or limit in whole minutes from one minute up (rounded up, so "at most" stays true), else in seconds: ``15 min``, ``45 s``."""
    whole = int(-(-max(0.0, float(seconds)) // 1))
    return f"{-(-whole // 60)} min" if whole >= 60 else seconds_words(whole)


def terminal_progress(write: Callable[[str], None], *, show_endpoint: bool = False) -> Callable[[dict[str, Any]], None]:
    """An ``on_progress`` callback that writes one plain line per case as it starts and as it finishes (F-055).

    ``write`` receives finished lines (the command line passes a stderr writer, so the JSON result on stdout is untouched).  With
    ``show_endpoint`` each line names its model, for a run that goes through several."""
    last_wait_line: dict[str, float] = {}

    def line(event: dict[str, Any], text: str) -> None:
        prefix = f"{event['endpoint_id']}: " if show_endpoint and event.get("endpoint_id") else ""
        write(prefix + text)

    def reason_words(event: dict[str, Any]) -> str:
        return oc.bounded_words(" ".join(str(event.get("reason") or "no reason was given").split()), 200)

    def handle(event: dict[str, Any]) -> None:
        kind = event.get("event")
        if kind == "case_started":
            line(event, f"{event.get('starting') or event.get('label')}…")
        elif kind == "case_waiting":
            waited = float(event.get("waited_seconds") or 0)
            key = str(event.get("endpoint_id"))
            if key not in last_wait_line:
                line(event, f"The model server was not answering (it may be restarting); waiting up to {_long_words(float(event.get('limit_seconds') or 0))}…")
                last_wait_line[key] = waited
            elif waited - last_wait_line[key] >= 30:
                line(event, f"Still waiting for the model server ({int(waited)} s so far)…")
                last_wait_line[key] = waited
        elif kind == "case_finished":
            last_wait_line.pop(str(event.get("endpoint_id")), None)
            if event.get("note"):
                line(event, str(event["note"]))
            ok = event.get("result") == "PASS"
            line(event, f"{event.get('label')}: ok ({seconds_words(event.get('seconds') or 0)})" if ok else f"{event.get('label')}: failed ({reason_words(event)})")
        elif kind == "estimate":   # FC-QT-c: information only
            rate = event.get("tokens_per_second")
            line(event, f"The short request took {seconds_words(event.get('measured_seconds') or 0)}"
                 + (f" ({float(rate):.1f} output tokens per second)" if isinstance(rate, (int, float)) and not isinstance(rate, bool) and rate > 0 else "")
                 + f". The remaining cases are expected to take about {seconds_words(event.get('expected_seconds') or 0)} (a rough guess, not yet checked against real runs); each case stops at its own time limit.")
        elif kind == "health_check_started":
            seconds = event.get("expected_seconds")
            line(event, "All roles' cases are done. Checking the model server's health over the run" + (f" (about {int(seconds)} s)" if seconds else "") + "…")
        elif kind == "health_check_finished":
            line(event, f"The health check finished ({int(round(float(event.get('seconds') or 0)))} s).")
        elif kind == "role_started":
            limit = event.get("limit_seconds")   # FC-47i: only an agent role says how long it may take
            line(event, f"{event.get('role')}: running (up to {_minutes_words(float(limit))})…" if isinstance(limit, (int, float)) and not isinstance(limit, bool) and limit > 0
                 else f"{event.get('role')}: running…")
        elif kind == "role_progress":
            left = event.get("seconds_left")
            if isinstance(left, (int, float)) and not isinstance(left, bool):
                line(event, f"{event.get('role')}: still working; at most {_minutes_words(float(left))} left")
        elif kind == "role_finished":
            ok = event.get("result") == "PASS"
            line(event, f"{event.get('role')}: passed ({seconds_words(event.get('seconds') or 0)})" if ok else f"{event.get('role')}: failed ({reason_words(event)})")

    return handle


# ------------------------------------------------------- waiting for a model server that is restarting (F-050)
WAITABLE_FAILURES = (ConnectionError, TimeoutError)  # refused, reset, broken, aborted or timed out; a wrong answer is never one of these


class EndpointNotAnswering(Exception):
    """The model server gave no answer within the bounded wait; carries the plain explanation for the case and the evidence."""

    def __init__(self, reason: str, wait: dict[str, Any]) -> None:
        super().__init__(reason)
        self.wait = wait


def _http_waiting(pre: Preflight, seams: Seams, case: dict[str, Any], method: str, url: str, body: dict[str, Any] | None, timeout: float,
                  limit_key: str | None = None, limit_what: str = "") -> tuple[int, bytes, float]:
    """One HTTP exchange that waits, within a bound, for a model server that refuses, resets or does not answer (F-050).

    Returns (status, body, seconds the final successful attempt took).  Only connection-level failures and timeouts are tried again, every
    ``endpoint_wait_interval`` seconds until ``endpoint_wait_seconds`` have passed since the first failure; the per-attempt timeout is
    unchanged.  Whatever the server answers, however wrong, is returned for the caller to judge at once.  The wait is recorded in the case."""
    limit, interval = max(0.0, seams.endpoint_wait_seconds), max(0.001, seams.endpoint_wait_interval)
    max_attempts = int(limit / interval) + 2  # bounds the loop even when a test replaces the clock and the sleep
    first_failure: float | None = None
    first_error = ""
    attempts = 0
    while True:
        check_cancel(seams)
        attempts += 1
        attempt_started = seams.monotonic()
        try:
            status, raw = seams.http(method, url, body, timeout)
        except WAITABLE_FAILURES as exc:
            now = seams.monotonic()
            if first_failure is None:
                first_failure, first_error = now, type(exc).__name__
            waited = max(0.0, now - first_failure)
            if waited + interval > limit or attempts >= max_attempts:
                command = (f"ask the administrator of machine {pre.telemetry_machine!r} to check its service {pre.machine_service!r}" if pre.remote is not None
                           else oc.service_status_command(pre.settings, pre.endpoint.endpoint_id, pre.service_unit or None, pre.system_service if pre.service_unit else None))
                reason = f"the model server did not answer for {_long_words(waited if waited > 0 else limit)}; check that it is running: {command}"
                if limit_key is not None and isinstance(exc, TimeoutError):   # FC-QT-b: it answered nothing within the case's own limit; a refusal keeps the words above
                    reason = _time_limit_reason(pre, limit_key, limit_what, timeout)
                wait = {"outcome": "gave_up", "waited_seconds": int(round(waited)), "attempts": attempts, "first_error": first_error, "last_error": f"{type(exc).__name__}: {oc.bounded_words(exc, 160)}",
                        "bound_seconds": int(limit), "retry_every_seconds": interval}
                case["details"]["endpoint_wait"] = wait
                raise EndpointNotAnswering(reason, wait) from exc
            _progress(seams, "case_waiting", endpoint_id=pre.endpoint.endpoint_id, case=case["id"], waited_seconds=waited, limit_seconds=limit, attempts=attempts)
            seams.sleep(interval)
            continue
        if first_failure is not None:
            waited = max(0.0, seams.monotonic() - first_failure)
            note = f"the model server was not answering (restarting?); waited {int(round(waited))} s, then it answered"
            case["details"]["endpoint_wait"] = {"outcome": "answered", "waited_seconds": int(round(waited)), "attempts": attempts, "first_error": first_error,
                                                "bound_seconds": int(limit), "retry_every_seconds": interval, "note": note}
        return status, raw, max(0.0, seams.monotonic() - attempt_started)

# ------------------------------------------------------------------------------------- one run per endpoint (F-042)
_HELD_RUNS: dict[tuple[str, int], list[Any]] = {}  # (lock path, thread id) -> [file descriptor, nesting depth]; same-thread nesting is allowed
_HELD_GUARD = threading.Lock()
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def _lock_path(settings: Settings, endpoint_id: str) -> Path:
    name = endpoint_id if _SAFE_NAME.fullmatch(endpoint_id) else "endpoint-" + hashlib.sha256(endpoint_id.encode("utf-8")).hexdigest()[:24]
    return run_directory_root(settings) / f"{name}.lock"


def _describe_holder(fd: int) -> tuple[str, str]:
    try:
        raw = os.pread(fd, 4096, 0)
        info = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        pid, started = info.get("pid"), info.get("started_at")
    except (OSError, ValueError, AttributeError):
        pid = started = None
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        return f"process {pid}" + (f", started {started}" if isinstance(started, str) else ""), str(pid)
    return "another process (its PID could not be read)", "PID"


@contextlib.contextmanager
def endpoint_run_lock(settings: Settings, endpoint_id: str, *, now: Callable[[], datetime] | None = None):
    """Hold the exclusive, non-blocking per-endpoint run lock for the ``with`` block; refuse plainly when another process holds it.

    The lock is a kernel ``flock`` on a private file, so it ends with the process (exit, crash or signal) and a stale file from a dead
    process never blocks.  The holder's PID and start time are written into the file so the refusal can name them.  Re-entrant for
    the same thread, so the CLI can hold it across the run and the activation question while ``execute`` takes it again."""
    import fcntl
    path = _lock_path(settings, endpoint_id)
    key = (str(path), threading.get_ident())
    with _HELD_GUARD:
        held = _HELD_RUNS.get(key)
        if held is not None:
            held[1] += 1
    if held is not None:
        try:
            yield
        finally:
            with _HELD_GUARD:
                held[1] -= 1
        return
    _mkdir_private(path.parent)
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise refusal("QUALIFICATION_LOCK_UNAVAILABLE", f"The run lock {path} could not be opened ({exc.strerror or exc}).",
                      "Without it the controller cannot tell whether another run is using this endpoint.", "check the permissions of the runtime directory, then run again.") from exc
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid():
            raise refusal("QUALIFICATION_LOCK_UNAVAILABLE", f"The run lock {path} is not a regular file owned by this user.", "It cannot be trusted to show whether another run is active.",
                          "inspect and remove it by hand (no run is using it), then run again.")
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EWOULDBLOCK, errno.EACCES, errno.EAGAIN):
                raise refusal("QUALIFICATION_LOCK_UNAVAILABLE", f"The run lock {path} could not be taken ({exc.strerror or exc}).",
                              "Without it the controller cannot tell whether another run is using this endpoint.", "check the runtime directory and run again.") from exc
            who, pid = _describe_holder(fd)
            raise refusal("QUALIFICATION_ALREADY_RUNNING", f"A qualification run for endpoint {endpoint_id!r} is already active ({who}).",
                          "Two runs against one model server starve each other and record false failures, so this one was not started.",
                          f"wait for it to finish, or stop it with `kill {pid}`; it records nothing until it finishes.") from exc
        started = (now or (lambda: datetime.now(UTC)))()
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps({"pid": os.getpid(), "started_at": _iso(started), "endpoint_id": endpoint_id}, sort_keys=True).encode("utf-8"), 0)
    except BaseException:
        os.close(fd)
        raise
    with _HELD_GUARD:
        _HELD_RUNS[key] = [fd, 1]
    try:
        yield
    finally:
        with _HELD_GUARD:
            _HELD_RUNS.pop(key, None)
        with contextlib.suppress(OSError):
            os.ftruncate(fd, 0)  # the lock itself is released by closing; the emptied file never names a finished run
        os.close(fd)


@contextlib.contextmanager
def request_run_lock(request: RunRequest):
    """The same lock, for a caller that holds it across ``execute`` and the activation question.  When the configuration or endpoint
    cannot be resolved nothing is locked: ``execute`` then refuses with the precise reason."""
    try:
        settings = Settings.from_root(request.root)
        settings.endpoint(request.endpoint_id)
    except ConfigurationError:
        yield
        return
    with endpoint_run_lock(settings, request.endpoint_id):
        yield



# --------------------------------------------------------------------------------------------- fleet draft
def draft_fleet_manifest(settings: Settings, *, fleet_id: str, deployment_profile_id: str, endpoint_ids: list[str],
                         max_latency_ms: int = suite.DEFAULT_MAX_LATENCY_MS, max_restarts: int = suite.DEFAULT_MAX_RESTARTS,
                         max_swap_delta_bytes: int = suite.DEFAULT_MAX_SWAP_DELTA_BYTES,
                         time_limits: dict[str, int] | None = None) -> tuple[dict[str, Any], list[str]]:
    """A canonical FleetManifest envelope for configured endpoints (read-only) and plain notes about roles without a suite case.

    ``time_limits`` (FC-QT-a) are the four case time limits; a key left out takes ``suite.DRAFT_TIME_LIMITS`` and the draft always writes all four
    (FC-QT-ADMIN A1; a manifest with no ``time_limits`` key still means ``DEFAULT_TIME_LIMITS``, so stored manifests are unchanged)."""
    limits = {**suite.DRAFT_TIME_LIMITS, **(time_limits or {})}
    for key, value in limits.items():
        if isinstance(value, bool) or not isinstance(value, int) or not suite.TIME_LIMIT_MIN_SECONDS <= value <= suite.TIME_LIMIT_MAX_SECONDS:
            flag = "--" + key.replace("_", "-")
            raise refusal("FLEET_DRAFT_REFUSED", f"{flag} {value!r} is not a usable time limit.",
                          f"A case time limit is a whole number of seconds from {suite.TIME_LIMIT_MIN_SECONDS} to {suite.TIME_LIMIT_MAX_SECONDS}; the Fleet version keeps it fixed.",
                          f"give {flag} a whole number of seconds in that range.")
    if not endpoint_ids:
        raise refusal("FLEET_DRAFT_REFUSED", "No endpoint was named.", "A Fleet manifest describes the configured endpoints it covers.", "pass --endpoint ENDPOINT_ID (repeat it for more than one).")
    entries: list[dict[str, Any]] = []
    required: list[dict[str, str]] = []
    notes: list[str] = []
    seen: set[str] = set()
    off_loopback = False
    for endpoint_id in endpoint_ids:
        if endpoint_id in seen:
            continue
        seen.add(endpoint_id)
        try:
            endpoint = settings.endpoint(endpoint_id)
        except ConfigurationError as exc:
            known = ", ".join(sorted(item.endpoint_id for item in settings.inference_endpoints))
            raise refusal("FLEET_DRAFT_REFUSED", f"Endpoint {endpoint_id!r} is not configured.", f"Configured endpoints: {known}.", "use one of those endpoint ids.") from exc
        _require_full_identity(endpoint)
        policy = settings.inference_network_policy
        try:
            require_allowed_inference_url(endpoint.url, policy, "inference endpoint URL")
        except ConfigurationError as exc:
            if policy is None:
                raise refusal("FLEET_DRAFT_REFUSED", f"Endpoint {endpoint_id!r} is not a loopback HTTP endpoint.", "A Fleet manifest drafted here carries the loopback, no-TLS, local-admin posture only; "
                              "anything else needs a declared inference_network_policy in controller.json and an acknowledgment a person must write.",
                              "declare the private target and acknowledgment under inference_network_policy, or point the endpoint at loopback.") from exc
            raise refusal("FLEET_DRAFT_REFUSED", f"Endpoint {endpoint_id!r} is not allowed by inference_network_policy.", f"{exc}.",
                          "declare the exact private target with its acknowledgment, or point the endpoint at loopback.") from exc
        off_loopback = off_loopback or not is_loopback_host(urlsplit(endpoint.url).hostname)
        entries.append({
            "endpoint_id": endpoint.endpoint_id, "capability_id": endpoint.endpoint_id, "url": endpoint.url, "provider": endpoint.provider, "model": endpoint.served_model_id,
            "build": endpoint.build, "catalog_digest": endpoint.catalog_digest, "config_digest": endpoint.config_digest, "harness_digest": endpoint.harness_digest,
            "roles": list(endpoint.model_roles), "tier": endpoint.capability_tier, "max_risk": endpoint.max_risk, "tools": ["acp"], "context": endpoint.context_capacity,
            "max_output": endpoint.max_output_tokens, "slots": endpoint.slots, "resource_profile": endpoint.resource_profile,
            "supports_developer_role": endpoint.supports_developer_role, "supports_multiple_system_messages": endpoint.supports_multiple_system_messages,
        })
        required.extend(suite.required_suites(endpoint.endpoint_id, list(endpoint.model_roles)))
        unknown = [role for role in endpoint.model_roles if not suite.has_case(role)]
        if unknown:
            notes.append(f"endpoint {endpoint_id}: no built-in suite case exists for role(s) {', '.join(unknown)}; `qualification run` records them as FAIL ({suite.NO_CASE_REASON}). "
                         "Qualify only the roles with a case by passing --roles to `qualification run`.")
    # An endpoint off loopback makes the whole Fleet a private-network Fleet carrying the declared acknowledgement, so activation demands the
    # LAN_HTTP_DATA_BOUNDARY confirmation (D-021); all-loopback Fleets are drafted exactly as before.
    private = settings.inference_network_policy if off_loopback else None
    payload = {
        "fleet_id": fleet_id, "deployment_profile_id": deployment_profile_id, "endpoints": entries, "network": "LOOPBACK" if private is None else "PRIVATE", "tls": False, "auth": "LOCAL_ADMIN",
        "lan_http_acknowledgement_digest": None if private is None else private.acknowledgement,
        "activation_policy": {"confirmation_required": True, "allow_lan_http": private is not None, "required_suites": required,
                              "health_policy": {"oom_must_be_false": True, "max_restarts": max_restarts, "max_latency_ms": max_latency_ms, "max_swap_delta_bytes": max_swap_delta_bytes}},
    }
    payload["activation_policy"]["health_policy"]["time_limits"] = limits
    if private is not None:
        notes.append("this Fleet reaches a model server off this host over plain HTTP under your inference_network_policy; activating it needs the LAN_HTTP_DATA_BOUNDARY confirmation "
                     "as well as FLEET_ACTIVATION, and the qualification evidence records the network posture.")
    envelope = {"schema_version": "1.0", "object_id": fleet_id, "payload": payload, "payload_sha256": payload_sha256(payload)}
    try:
        FleetManifest.from_object(envelope)
    except ConfigurationError as exc:
        raise refusal("FLEET_DRAFT_REFUSED", "The drafted manifest is not a valid FleetManifest.", f"The contract said: {exc}.",
                      "check the fleet id, profile id and endpoint ids (lowercase letters, digits and hyphens, starting with a letter) and the configured roles.") from exc
    return envelope, notes


def _network_posture(settings: Settings, endpoint: InferenceEndpoint, manifest: FleetManifest) -> dict[str, Any] | None:
    """None for the default all-loopback case (evidence and behavior unchanged); otherwise the posture a qualification must record (D-021).

    ``mismatch`` names why the manifest does not carry the posture the controller really uses, or is absent when it does."""
    policy = settings.inference_network_policy
    if policy is None or is_loopback_host(urlsplit(endpoint.url).hostname):
        return None
    payload = manifest.envelope.payload
    posture: dict[str, Any] = {
        "network": payload["network"], "tls": payload["tls"], "allow_lan_http": payload["activation_policy"]["allow_lan_http"],
        "lan_http_acknowledgement_digest": payload["lan_http_acknowledgement_digest"], "transport": "plain-http",
        "policy_in_words": policy.describe(), "declared_targets": list(policy.targets),
    }
    if payload["network"] == "LOOPBACK":
        posture["mismatch"] = "its network is LOOPBACK"
    elif not payload["activation_policy"]["allow_lan_http"] or payload["lan_http_acknowledgement_digest"] != policy.acknowledgement:
        posture["mismatch"] = "its LAN HTTP acknowledgment is not the one declared in inference_network_policy"
    return posture


def _require_full_identity(endpoint: InferenceEndpoint) -> None:
    if not endpoint.environment_eligible:
        raise refusal("ENDPOINT_IDENTITY_INCOMPLETE", f"Endpoint {endpoint.endpoint_id!r} is a legacy entry without a full identity, so it cannot be qualified.",
                      "Only schema 1.2 endpoints (provider, build, catalog, config and harness digests, resource profile) can hold a qualification.",
                      f"upgrade it with: forgecommand setup endpoint upgrade --endpoint {endpoint.endpoint_id} (it reads the server, shows the entry it would write, and writes nothing until you confirm).")
    expected = f"{endpoint.provider}/{endpoint.served_model_id}"
    if endpoint.model_identity != expected:
        raise refusal("RUNTIME_IDENTITY_MISMATCH", f"Endpoint {endpoint.endpoint_id!r} has model_identity {endpoint.model_identity!r}, not {expected!r}.",
                      "A qualification binds provider/served_model_id, so a different model_identity can never match the Fleet manifest.",
                      f"set model_identity to {expected!r} for that endpoint in config/controller.json and restart the controller.")


# ------------------------------------------------------------------------------------------------ preflight
def _read_manifest(connection: Any, fleet_id: str) -> FleetManifest | None:
    # D-016: a Fleet id may hold several versions; a run qualifies the newest one (the record binds its exact digest).
    row = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? ORDER BY sequence_id DESC LIMIT 1", (fleet_id,)).fetchone()
    if row is None:
        return None
    return FleetManifest.from_object({"schema_version": row["schema_version"], "object_id": row["fleet_id"], "payload": json.loads(str(row["payload_json"])), "payload_sha256": row["payload_sha256"]})


def _required_suite_version(request: RunRequest, endpoint: InferenceEndpoint, manifest: FleetManifest, manifest_endpoint: dict[str, Any], roles: list[str]) -> str:
    """The suite version a run must qualify against: the one the Fleet manifest REQUIRES for these roles, when this build supports it (F-075).

    A release that raises the suite version still has to requalify the active Fleet of the previous release, because every upgrade invalidates the old records.  Anything else fails
    closed with words that say what to do: a role the manifest does not require, a suite the manifest requires that this build does not run, a job role a version cannot cover."""
    draft = oc.fleet_draft_command(endpoint.endpoint_id, request.fleet_id, manifest.envelope.payload["deployment_profile_id"])
    capability = manifest_endpoint["capability_id"]
    entries = [item for item in manifest.envelope.payload["activation_policy"]["required_suites"] if item["capability_id"] == capability]
    wanted: dict[str, set[tuple[str, str]]] = {role: {(item["suite_id"], item["suite_version"]) for item in entries if item["role"] == role} for role in roles}
    versions: set[str] = set()
    for role in roles:
        if role not in manifest_endpoint["roles"] or not wanted[role]:
            raise refusal("ROLE_NOT_REQUIRED_BY_FLEET", f"Role {role!r} is not required by Fleet {request.fleet_id!r} for endpoint {endpoint.endpoint_id!r}.",
                          "A record may only cover roles and a suite the manifest requires.", f"draft a manifest that requires it with `{draft}`, import it, and run again.")
        ours = {version for suite_id, version in wanted[role] if suite_id == suite.SUITE_ID}
        if not ours:
            required = ", ".join(sorted(f"{suite_id}/{version}" for suite_id, version in wanted[role]))
            raise refusal("ROLE_NOT_REQUIRED_BY_FLEET", f"Role {role!r} is not required by Fleet {request.fleet_id!r} with the built-in suite {suite.SUITE_ID} (the manifest requires {required} for it).",
                          "A record may only cover roles and a suite the manifest requires, and `qualification run` can only produce records of the built-in suite.",
                          f"draft a manifest whose required suites match with `{draft}`, import it, and run again, or record a qualification from your own suite with `forgecommand qualification record`.")
        versions.update(ours)
    if len(versions) != 1:
        raise refusal("SUITE_VERSION_MIXED", f"Fleet {request.fleet_id!r} requires more than one version of {suite.SUITE_ID} ({', '.join(sorted(versions))}) for the roles of endpoint {endpoint.endpoint_id!r}.",
                      "One run qualifies against one suite version.", f"pass --roles so each run covers roles that need the same version, or draft a manifest that requires one version with `{draft}`.")
    version = next(iter(versions))
    if not suite.is_supported_version(version):
        supported = ", ".join(suite.SUPPORTED_SUITE_VERSIONS)
        raise refusal("SUITE_VERSION_UNSUPPORTED", f"Fleet {request.fleet_id!r} requires {suite.SUITE_ID}/{version}, which this release of ForgeCommand cannot run (it runs version {supported}).",
                      "A model cannot be requalified against a suite this build does not have, so it would stay unusable.",
                      f"draft the next Fleet version with `{draft}` (it requires {suite.SUITE_ID}/{suite.SUITE_VERSION}), import it, and qualify it with `forgecommand qualification run`.")
    uncovered = [role for role in roles if (role in suite.JOB_ROLES or role == suite.VISION_ROLE) and not suite.version_has_role(version, role)]   # any other role without a case is recorded as FAIL by the run
    if uncovered:
        raise refusal("SUITE_VERSION_LACKS_ROLE", f"Suite {suite.SUITE_ID}/{version} has no case for role(s) {', '.join(uncovered)}, but Fleet {request.fleet_id!r} requires them with it.",
                      "The job roles (planner, reviewer, approval_recommender) exist only from suite version 3 and the picture role (vision) only from version 4, so this manifest cannot be qualified as written.",
                      f"draft the next Fleet version with `{draft}` (it requires {suite.SUITE_ID}/{suite.SUITE_VERSION}), import it, and qualify it.")
    return version


def local_container(request: RunRequest, settings: Settings, machine: bool) -> str:
    """FC-49r4c R9: the container a local unit runs, from the request (``--container``) or else from the configuration's entry for the same unit and scope; "" when none is named.  A container goes only
    with a local unit."""
    if request.container is not None:
        if machine or not request.service_unit:
            raise refusal("CONTAINER_NEEDS_SERVICE_UNIT", "--container names the container that a local service unit runs, so it needs --service-unit.", "A model server on another machine gets its container from that machine's worker.",
                          "add --service-unit UNIT, or leave --container out.")
        if not CONTAINER_NAME.fullmatch(request.container):
            raise refusal("CONTAINER_NAME_INVALID", f"The container name {request.container!r} is not a valid container name.", "Its own memory is read through that name.",
                          "pass the name exactly as `docker ps` lists it (letters, digits, dots, dashes and underscores, starting with a letter or digit).")
        return request.container
    if machine or not request.service_unit:
        return ""
    source = settings.telemetry_source(request.endpoint_id)
    if isinstance(source, LocalUnitSource) and source.unit == request.service_unit and source.system == bool(request.system_service):
        return source.container or ""
    return ""


def preflight(request: RunRequest, seams: Seams | None = None) -> Preflight:
    """Everything that can be refused before a single case runs; no controller lock.  Read-only on the live root except for
    one write, made last: a new agent tool's bytes are copied into the content-addressed store (``agent-tools/``), and bytes
    already held there are not written again (FC-48b2)."""
    from .database import CURRENT_SCHEMA_VERSION, read_only_connection
    if request.kind not in suite.VALID_KINDS:
        raise refusal("QUALIFICATION_KIND_INVALID", f"Kind {request.kind!r} is not valid.", "A qualification is QUICK, STANDARD or EXTENDED.", "pass --kind QUICK (the kind this suite produces).")
    if request.kind != suite.KIND:
        raise refusal("QUALIFICATION_KIND_UNSUPPORTED", f"The built-in suite {suite.SUITE_ID}/{suite.SUITE_VERSION} produces {suite.KIND} qualifications only.",
                      f"A {request.kind} record would claim more than this suite checked.", f"run with --kind {suite.KIND}, or record a {request.kind} qualification from your own longer suite with `forgecommand qualification record`.")
    if not 1 <= request.ttl_days <= 365:
        raise refusal("QUALIFICATION_TTL_INVALID", f"--ttl-days {request.ttl_days} is outside 1..365.", "The expiry bounds how long a result is trusted.", "choose a value from 1 to 365 (default 30).")
    machine, service = _telemetry_machine(request)
    if not machine:
        if not request.service_unit:
            raise refusal("RESTART_TELEMETRY_UNKNOWN", "Restart telemetry unknown;", "a qualification with unknown telemetry is never valid, so the run was not started.",
                          "pass --service-unit UNIT (the systemd unit that serves the endpoint; add --system-service when it is a system unit rather than a user unit).")
        if not _UNIT.fullmatch(request.service_unit):
            raise refusal("RESTART_TELEMETRY_UNKNOWN", f"The service unit name {request.service_unit!r} is not a valid systemd unit name.", "Restart telemetry is read from it.", "pass the unit name exactly as `systemctl` lists it.")
    try:
        settings = Settings.from_root(request.root)
    except ConfigurationError as exc:
        raise refusal("CONFIGURATION_UNREADABLE", "The controller configuration could not be read.", f"{exc}.", "check --root and config/controller.json.") from exc
    try:
        endpoint = settings.endpoint(request.endpoint_id)
    except ConfigurationError as exc:
        known = ", ".join(sorted(item.endpoint_id for item in settings.inference_endpoints))
        raise refusal("ENDPOINT_NOT_CONFIGURED", f"Endpoint {request.endpoint_id!r} is not configured.", f"Configured endpoints: {known}.", "pass --endpoint with one of those ids.") from exc
    _require_full_identity(endpoint)
    database = Path(settings.database)
    if not database.is_file():
        raise refusal("DATABASE_MISSING", f"No controller database exists at {database}.", "The Fleet manifest is read from it, and a run never creates one.", "check --root, or import the Fleet manifest first (`forgecommand fleet import`).")
    try:
        with read_only_connection(database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            manifest = _read_manifest(connection, request.fleet_id)
            claims = [str(row[0]) for row in connection.execute(
                "SELECT capability_id FROM capability_claims WHERE state='ACTIVE' AND capability_id LIKE ? ESCAPE '\\'",
                ("%:" + re.sub(r"([\\%_])", r"\\\1", endpoint.endpoint_id),))]
    except ConfigurationError as exc:
        raise refusal("DATABASE_UNREADABLE", "The controller database could not be read read-only.", f"{exc}.", "use the release that matches the database, or run the backed-up upgrade first.") from exc
    except (json.JSONDecodeError, KeyError) as exc:
        raise refusal("FLEET_MANIFEST_UNREADABLE", f"The stored Fleet manifest {request.fleet_id!r} could not be read back.", "Its stored form is damaged or from another release.", "run `forgecommand doctor` and import the manifest again under a new fleet id.") from exc
    if manifest is None:
        raise refusal("FLEET_NOT_IMPORTED", f"Fleet {request.fleet_id!r} has not been imported into this root.", "The qualification record binds the manifest digest, so it must exist first.",
                      f"draft one with `forgecommand fleet draft --fleet-id {request.fleet_id} --deployment-profile-id my-deployment --endpoint {request.endpoint_id} > fleet.json` (example name: any short name you choose for this deployment) "
                      f"and import it with `forgecommand fleet import --manifest fleet.json --actor {oc.suggested_actor()} --reason \"Imported the drafted Fleet\"`.")
    manifest_endpoint = next((item for item in manifest.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint.endpoint_id), None)
    if manifest_endpoint is None:
        raise refusal("ENDPOINT_NOT_IN_FLEET", f"Fleet {request.fleet_id!r} does not contain endpoint {endpoint.endpoint_id!r}.", "A qualification can only bind an endpoint the manifest names.",
                      f"draft a new manifest that includes it with `{oc.fleet_draft_command(endpoint.endpoint_id, request.fleet_id, manifest.envelope.payload['deployment_profile_id'])}` and import it.")
    if "assistant_endpoint" in manifest_endpoint or not endpoint_identity_matches(endpoint, manifest_endpoint):
        raise refusal("RUNTIME_IDENTITY_MISMATCH", f"The configured endpoint {endpoint.endpoint_id!r} does not exactly match the Fleet manifest's entry (provider, model, build, digests, resource profile).",
                      "The record would not bind and the endpoint would never dispatch.", "regenerate the manifest from the current configuration with `forgecommand fleet draft` and import it under a new fleet id.")
    posture = _network_posture(settings, endpoint, manifest)
    if posture is not None and posture.get("mismatch"):
        raise refusal("NETWORK_POSTURE_MISMATCH", f"Endpoint {endpoint.endpoint_id!r} is reached off loopback but Fleet {request.fleet_id!r} does not carry that posture ({posture['mismatch']}).",
                      "The qualification would bind a manifest that claims a different data boundary than the one the controller actually uses, and activation would skip the LAN_HTTP_DATA_BOUNDARY confirmation.",
                      f"draft a new manifest from the current configuration with `{oc.fleet_draft_command(endpoint.endpoint_id, request.fleet_id, manifest.envelope.payload['deployment_profile_id'])}`, import it, and run again.")
    container = local_container(request, settings, bool(machine))
    declared = list(dict.fromkeys(endpoint.model_roles))
    kept: dict[str, str] = {}
    if request.roles:
        roles = list(dict.fromkeys(request.roles))
        for role in roles:
            if role not in declared:
                raise refusal("ROLE_NOT_CONFIGURED", f"Role {role!r} is not declared by endpoint {endpoint.endpoint_id!r}.", f"Its configured roles are: {', '.join(declared)}.", "pass --roles with roles from that list.")
    else:
        roles = [role for role in declared if role in manifest_endpoint["roles"]]
        if request.keep_passed_roles and roles:
            kept = _kept_roles(settings, manifest, manifest_endpoint, endpoint, roles, request, seams)
            roles = [role for role in roles if role not in kept]
            if kept and not roles:
                raise AllRolesKept(kept, endpoint, manifest)
    if not roles:
        raise refusal("NO_ROLES_TO_QUALIFY", f"None of endpoint {endpoint.endpoint_id!r}'s configured roles appears in Fleet {request.fleet_id!r}.", "There is nothing to qualify.",
                      f"draft a manifest from the current configuration with `{oc.fleet_draft_command(endpoint.endpoint_id, request.fleet_id, manifest.envelope.payload['deployment_profile_id'])}`.")
    suite_version = _required_suite_version(request, endpoint, manifest, manifest_endpoint, roles)
    if claims:
        raise refusal("ENDPOINT_IN_USE", f"Endpoint {endpoint.endpoint_id!r} has {len(claims)} active worker claim(s) in this root.",
                      "A qualification run loads the same model server, which would distort its telemetry and compete with real work.", "wait for the active work to finish (see `forgecommand workers list`), then run again.")
    try:
        registry = RepositoryRegistry(settings.registry)
        first = registry.repositories[sorted(registry.repositories)[0]]
    except (ConfigurationError, IndexError, KeyError) as exc:
        raise refusal("NO_POLICY_PROFILE", "The repository registry has no repository to take a policy profile from.", "The throwaway repository is governed by the same policy profile as your real work.", "register one (example: forgecommand repo add /home/you/project --visibility private --plan; guided setup does this too), then run again.") from exc
    observed_version = _quick_checks(settings, endpoint, seams)
    capability_id = dispatch_capability_id(settings, endpoint.endpoint_id)
    remote = None
    if machine:
        try:
            build = seams.remote_telemetry if seams is not None else None
            remote = build(settings) if build is not None else _default_remote_telemetry(settings, seams)
        except ConfigurationError as exc:
            raise refusal("DATABASE_UNREADABLE", "The controller database could not be read read-only.", f"{exc}.", "use the release that matches the database, or run the backed-up upgrade first.") from exc
    # FC-48b2: the agent tool is copied last, after every refusal, so a refused run never writes into the store.
    agent_tool, agent_tool_path = ((_agent_tool_identity(settings, observed_version, seams) if request.agent_tool_candidate is None
                                    else explicit_agent_tool(settings, request.agent_tool_candidate, remote=bool(machine), seams=seams))
                                   if runtime_adapter_of(capability_id) == RUNTIME_ADAPTER_ID else (None, None))
    return Preflight(settings, endpoint, manifest, manifest_endpoint, roles, first.policy_profile, first.credential_profile, dispatch_capability_id(settings, endpoint.endpoint_id), first.provider, first.owner_or_namespace,
                     request.service_unit or "", bool(request.system_service), suite_version, machine or "", service or "", remote, agent_tool, agent_tool_path, container, kept, request.commands_name_root)


def dispatch_ready_roles(settings: Settings, manifest: FleetManifest, manifest_endpoint: dict[str, Any], endpoint_id: str, roles: list[str], *, kind: str = suite.KIND,
                         now: datetime | None = None, clock: Callable[[], datetime] | None = None) -> dict[str, str]:
    """FC-QUAL-FAST QF-3b: {role: record id} for each of ``roles`` that already holds a record the controller's own dispatch rule accepts for this manifest
    (``qualification_gate.kept_roles``: identity, PASS of at least ``kind`` and the required suite version, usable now, this controller build, an intact agent tool copy).
    The run's keep-passed-roles step and ``qualification list`` share this one path.  Any error keeps nothing (fail closed)."""
    from types import SimpleNamespace
    from .build_identity import controller_build as running_build
    from .database import CURRENT_SCHEMA_VERSION, read_only_connection
    from .runtime.agent_tool_store import AgentToolStore
    try:
        request = RunRequest(root=Path(settings.root), endpoint_id=endpoint_id, fleet_id=manifest.envelope.object_id, actor="", reason="", kind=kind)
        version = _required_suite_version(request, SimpleNamespace(endpoint_id=endpoint_id), manifest, manifest_endpoint, roles)   # type: ignore[arg-type]
        adapter = runtime_adapter_of(dispatch_capability_id(settings, endpoint_id))
        moment = now if now is not None else (clock or (lambda: datetime.now(UTC)))()
        with read_only_connection(Path(settings.database), expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return kept_roles(connection, manifest, manifest_endpoint, roles, now=moment, min_kind=kind, controller_build=running_build(), runtime_adapter=adapter,
                              store_lookup=AgentToolStore(settings.root).lookup, on_worker=endpoint_machine(settings, endpoint_id) != CONTROLLER_MACHINE, suite_version=version)
    except Exception:  # noqa: BLE001 - fail closed: a check that cannot be made means the role runs
        return {}


def _kept_roles(settings: Settings, manifest: FleetManifest, manifest_endpoint: dict[str, Any], endpoint: InferenceEndpoint, roles: list[str], request: RunRequest,
                seams: Seams | None) -> dict[str, str]:
    """FC-QUAL-FAST QF-3: the default roles that already hold a dispatch-grade PASS record for this manifest (see ``dispatch_ready_roles``).  Any error keeps nothing."""
    return dispatch_ready_roles(settings, manifest, manifest_endpoint, endpoint.endpoint_id, roles, kind=request.kind, clock=seams.clock if seams is not None else None)


SERVER_QUICK_TIMEOUT_SECONDS = 5.0     # one request, no retry: the long wait belongs to the catalog case (F-050), not to the refusal in seconds


def default_agent_digest(path: Path) -> str:
    """SHA-256 of the program file's bytes: the path is resolved once (a symlinked install is fine) and the file is read in chunks."""
    digest = hashlib.sha256()
    with Path(os.path.realpath(path)).open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def source_agent_tool(settings: Settings, version: str, seams: Seams | None) -> tuple[dict[str, str], str | None]:
    """The default candidate: copy the configured source into the store and name the stored copy (the requalify job resolves it before any case runs)."""
    return _agent_tool_identity(settings, version, seams)


def read_agent_version(settings: Settings, seams: Seams | None) -> str:
    """The configured agent tool's version, refused in plain words when it cannot be read (the check ``_quick_checks`` makes first)."""
    from .runtime.acp import installed_omp_version
    try:
        return ((seams.agent_version if seams is not None else None) or installed_omp_version)(Path(settings.omp_executable))
    except Exception as exc:  # noqa: BLE001 - an unreadable version is refused, never assumed right
        raise refusal("AGENT_VERSION_UNREADABLE", f"The version of the agent tool ({settings.omp_executable}) could not be read.",
                      "A qualification record names the exact program it was run with, and nothing was run.",
                      "check that the agent tool file named in config/controller.json exists and can be run by you (see the fleet qualification guide, 'The agent tool, and what the terminal may set').") from exc


def _agent_tool_identity(settings: Settings, version: str, seams: Seams | None) -> tuple[dict[str, str], str | None]:
    """FC-48b: copy the configured agent program into ForgeCommand's own store and name the STORED copy (adapter id, version, digest); returns (identity, stored path).

    A stubbed ``agent_digest`` seam (tests) skips the store and returns no stored path.  An unreadable, moving or non-regular source is refused."""
    from .runtime.agent_tool_store import AgentToolStoreError
    source = Path(settings.omp_executable)
    if seams is not None and seams.agent_digest is not None and seams.agent_store is None:
        try:
            sha256 = seams.agent_digest(source)
        except OSError as exc:
            raise refusal("AGENT_TOOL_UNREADABLE", f"The agent tool file ({source}) could not be read to record its identity.", "A qualification record names the exact program it was run with, and nothing was run.",
                          "check that the agent tool file named in config/controller.json can be read by you, then run again.") from exc
        return {"adapter_id": RUNTIME_ADAPTER_ID, "version": version, "sha256": sha256}, None
    try:
        stored = (seams.agent_store if seams is not None and seams.agent_store is not None else _default_agent_store)(settings, version)
    except AgentToolStoreError as exc:
        raise QualificationRefusal(exc.code, str(exc)) from exc
    from .runtime.acp import installed_omp_version
    try:
        copy_version = ((seams.agent_version if seams is not None else None) or installed_omp_version)(Path(stored.program))
    except Exception as exc:  # noqa: BLE001 - a copy whose version cannot be read is refused, never assumed right
        raise refusal("AGENT_VERSION_UNREADABLE", f"The version of the stored agent tool copy ({stored.program}) could not be read.", "The record names the copy that runs the cases, and nothing was run.",
                      "check the stored copy and the agent tool it came from, then run again.") from exc
    if copy_version != version:
        raise refusal("AGENT_TOOL_SOURCE_CHANGED", f"The agent tool at {source} changed while it was being copied (it reported {version}, the copy reports {copy_version}).", "The record must name the program that ran the cases.",
                      "check who changed the agent tool install, then run again.")
    return {"adapter_id": RUNTIME_ADAPTER_ID, "version": stored.version or version, "sha256": stored.sha256}, str(stored.program)


def explicit_agent_tool(settings: Settings, triple: dict[str, str], *, remote: bool, seams: Seams | None) -> tuple[dict[str, str], str | None]:
    """FC-48f3 (D7): qualify the exact agent tool ``triple`` names instead of copying the configured source.

    On this machine the triple must name an intact copy in ForgeCommand's own store (the store's lookup rehashes it) and the cases launch that stored copy.  For a remote machine the triple is only
    bound: that machine's worker copies from its own source only bytes that hash to it (``AGENT_TOOL_CANDIDATE_UNAVAILABLE``), and the report check fails any case that ran another tool."""
    from .runtime.agent_tool_store import AgentToolStore, AgentToolStoreError
    clean = {"adapter_id": str(triple.get("adapter_id", "")), "version": str(triple.get("version", "")), "sha256": str(triple.get("sha256", ""))}
    if clean["adapter_id"] != RUNTIME_ADAPTER_ID or not re.fullmatch(r"[0-9a-f]{64}", clean["sha256"]):
        raise refusal("AGENT_TOOL_CANDIDATE_INVALID", "The agent tool candidate is not a full identity (adapter, version and a 64-character sha256).", "A record must name exactly the program it was run with, and nothing was run.",
                      "name the candidate by its sha256 as `forgecommand agent-tool status` shows it, or leave it out to copy the configured tool first.")
    if remote or (seams is not None and seams.agent_digest is not None and seams.agent_store is None):
        return clean, None
    try:
        stored = AgentToolStore(settings.root).lookup(clean["sha256"])
    except AgentToolStoreError as exc:
        raise refusal(exc.code, f"ForgeCommand holds no intact stored copy of agent tool {clean['sha256'][:12]} on this machine ({exc.code}).",
                      "Only a stored, intact copy is ever run, and nothing was run or changed.",
                      "leave the candidate out so `forgecommand agent-tool qualify` copies the configured tool first, or name a copy that `forgecommand agent-tool status` shows as intact.") from exc
    if (stored.adapter_id, stored.version) != (clean["adapter_id"], clean["version"]):
        raise refusal("AGENT_TOOL_COPY_CHANGED", f"The stored copy {clean['sha256'][:12]} is recorded as {stored.version!r}, not the {clean['version']!r} that was named.",
                      "The record must name the program that ran the cases, and nothing was run.", "name the copy exactly as `forgecommand agent-tool status` shows it.")
    return clean, str(stored.program)


def _default_agent_store(settings: Settings, version: str) -> Any:
    from .runtime.agent_tool_store import AgentToolStore
    return AgentToolStore(settings.root).store(Path(settings.omp_executable), adapter_id=RUNTIME_ADAPTER_ID, version=version)


def _quick_checks(settings: Settings, endpoint: InferenceEndpoint, seams: Seams | None) -> str:
    """FC-47b1 / FC-48e1: the agent tool's version can be read and the model server answers at all; refused in seconds, before any case.  Returns the version read.

    Which version is right is not decided here: the run qualifies whatever tool is configured (D6)."""
    from .runtime.acp import installed_omp_version
    seams = seams or Seams()
    try:
        observed = (seams.agent_version or installed_omp_version)(Path(settings.omp_executable))
    except Exception as exc:  # noqa: BLE001 - an unreadable version is refused, never assumed right
        raise refusal("AGENT_VERSION_UNREADABLE", f"The version of the agent tool ({settings.omp_executable}) could not be read.",
                      "A qualification record names the exact program it was run with, and nothing was run.",
                      "check that the agent tool file named in config/controller.json exists and can be run by you (see the fleet qualification guide, 'The agent tool, and what the terminal may set').") from exc
    url = _api_url(endpoint, "/v1/models")
    try:
        if seams.server_answers is not None:
            seams.server_answers(url, SERVER_QUICK_TIMEOUT_SECONDS)
        else:
            _default_server_answers(url, SERVER_QUICK_TIMEOUT_SECONDS, settings.inference_network_policy)
    except (OSError, http.client.HTTPException) as exc:
        raise refusal("MODEL_SERVER_NOT_ANSWERING", f"The model server at {url} did not answer within {int(SERVER_QUICK_TIMEOUT_SECONDS)} seconds ({type(exc).__name__}).",
                      "A run needs the server up before it starts, and nothing was run.",
                      "start the model server (or check its address with `forgecommand setup endpoint list`, or on the Admin page under Models), then run again.") from exc
    return observed


def _default_server_answers(url: str, timeout: float, policy: InferenceNetworkPolicy | None = None) -> int:
    """One request, any HTTP status counts as answering; whether the answer is right is the catalog case's job.

    ``policy`` is the controller's declared inference_network_policy (FC-49i): without it a model server off this host is refused as not loopback,
    although the cases that follow would be allowed to reach it."""
    return default_http("GET", url, None, timeout, policy)[0]


def _telemetry_machine(request: RunRequest) -> tuple[str, str]:
    """(machine, service) when the restart telemetry is read from a machine's service, else ("", "").  Both flags, or neither and a configured machine source; anything half-given is refused."""
    given = (request.telemetry_machine is not None, request.machine_service is not None)
    if any(given):
        if not all(given) or request.service_unit:
            raise refusal("RESTART_TELEMETRY_UNKNOWN", "The restart-telemetry source is ambiguous: a machine and its service must be given together, and not together with a local service unit.",
                          "A qualification with unknown telemetry is never valid, so the run was not started.",
                          "pass either --service-unit UNIT (a unit on this computer) or both --telemetry-machine MACHINE and --machine-service SERVICE (a service on a machine that holds a telemetry grant), not a mixture.")
        machine, service = str(request.telemetry_machine), str(request.machine_service)
        if not _REMOTE_MACHINE.fullmatch(machine) or not _REMOTE_SERVICE.fullmatch(service):
            raise refusal("RESTART_TELEMETRY_UNKNOWN", f"The machine {machine!r} or its service {service!r} is not a valid name.", "Restart telemetry is read from that machine's report.",
                          "use the machine id and service name exactly as the machine lists them (lowercase letters, digits and hyphens, starting with a letter).")
        return machine, service
    if request.service_unit:
        return "", ""
    try:
        source = Settings.from_root(request.root).telemetry_source(request.endpoint_id)
    except ConfigurationError:
        return "", ""       # unreadable configuration: the unchanged missing-unit refusal follows
    return (source.machine, source.service) if isinstance(source, MachineServiceSource) else ("", "")


def with_recorded_telemetry(request: RunRequest) -> RunRequest:
    """R22-ADD-ROLES: when no telemetry source was given, use the local service unit that ``qualification_service_units`` records for the endpoint.
    A source that was given always wins.  A recorded machine source is found by ``_telemetry_machine``; no recorded source leaves the request as it is (and the run is refused)."""
    if request.service_unit or request.telemetry_machine is not None or request.machine_service is not None:
        return request
    try:
        source = Settings.from_root(request.root).telemetry_source(request.endpoint_id)
    except ConfigurationError:
        return request
    if isinstance(source, LocalUnitSource):
        return replace(request, service_unit=source.unit, system_service=bool(source.system))
    return request


def _default_remote_telemetry(settings: Settings, seams: Seams | None = None) -> RemoteTelemetry:
    """The production reader: the controller database opened read-only (it can never write), with the run's clock and sleep."""
    from .database import ReadOnlyDatabase
    seams = seams or Seams()
    return RemoteTelemetry.for_database(ReadOnlyDatabase(settings.database), clock=seams.clock, sleep=seams.sleep)


# ----------------------------------------------------------------------------------------------- telemetry
def _unit_snapshot(seams: Seams, request: RunRequest) -> dict[str, Any]:
    return seams.readers.unit_state(str(request.service_unit), request.system_service)


def telemetry_snapshot(seams: Seams, request: RunRequest) -> dict[str, Any]:
    """One reading of every telemetry source; a source that cannot be read is recorded as unavailable, never as a healthy zero."""
    shot: dict[str, Any] = {"at": _iso(seams.clock())}
    readers = [("unit", lambda: _unit_snapshot(seams, request)), ("oom_kill", seams.readers.oom_kill), ("swap_used_bytes", seams.readers.swap_used_bytes)]
    if seams.readers.swap_out_bytes is not None:
        readers.append(("swap_out_bytes", seams.readers.swap_out_bytes))        # FC-49r4c R4: context only
    for name, reader in readers:
        try:
            shot[name] = reader()
        except Exception as exc:  # noqa: BLE001 - any failure means "unknown", which is never valid
            shot[name] = None
            shot.setdefault("unavailable", {})[name] = oc.bounded_words(exc, 300)
    unit = shot.get("unit")
    if isinstance(unit, dict):
        shot["unit"] = {key: value for key, value in unit.items() if key != "Memory"}
    shot["memory"] = local_memory(seams, request, unit if isinstance(unit, dict) else None)
    return shot


# FC-49r4c R13: the words when a local unit starts a container but its telemetry source names none; the Next is the wizard's qualification step, never a file edit.
NO_CONTAINER_NAMED = ("this model server runs in a container, and its telemetry source does not name the container, so its own memory can't be read: run `forgecommand setup wizard` and choose the qualification step "
                      "(it finds the container and asks you to confirm it) or, on the Admin page, Fleet, Change the telemetry source, then run again")
LOCAL_MEMORY_NOT_READ = "the model server's own memory was not read, so oom and swap are unknown"
LOCAL_UNIT_NO_MEMORY = "this machine's reading of the model server's service gave no memory numbers, so oom and swap are unknown (no worker is involved on this machine)"
SOURCE_CHANGED = "the model server's telemetry source changed since it was recorded"
SOURCE_CHANGED_FIX = ("record the source again: run `forgecommand setup wizard` and choose the qualification step (it finds the unit and container and asks you to confirm them) "
                      "or, on the Admin page, Fleet, Change the telemetry source")
_LOCAL_PROBLEM_WORDS = {"engine_not_local": "the container engine is on another machine, so this controller can't read the container's memory; qualify it through a worker on the engine's machine"}


def local_memory(seams: Seams, request: RunRequest, unit: dict[str, Any] | None) -> dict[str, Any]:
    """FC-49r4c R10: one reading of the model server's OWN memory in the shape the remote path judges (``remote_telemetry.parse_memory``), so local and remote share one verdict path.  A named container is
    read by the worker's ``read_container_memory``; a unit that starts a container without one named, or a reading that is missing or not coherent, is unknown, never a healthy zero."""
    def unknown(words: str) -> dict[str, Any]:
        return {"state": "unknown", "words": words}
    if unit is None:
        return unknown(LOCAL_MEMORY_NOT_READ)
    container = request.container
    if container:
        reader = seams.readers.container_memory
        if reader is None:
            return unknown(LOCAL_MEMORY_NOT_READ)
        try:
            entry: Any = {**reader(container), "memory_source": "container"}
            parsed = parse_memory(entry, True, container)
        except Exception as exc:  # noqa: BLE001 - an unreadable container is unknown, which is never valid
            return unknown(f"the model server's container memory could not be read ({type(exc).__name__}: {oc.bounded_words(exc, 200)})")
    elif unit.get("ContainerClient"):
        return unknown(NO_CONTAINER_NAMED)
    elif isinstance(unit.get("Memory"), dict):
        try:
            parsed = parse_memory(unit["Memory"], False, str(request.service_unit), no_fields=LOCAL_UNIT_NO_MEMORY)
        except Exception as exc:  # noqa: BLE001
            return unknown(f"the model server's unit memory could not be read ({type(exc).__name__}: {oc.bounded_words(exc, 200)})")
    else:
        return unknown(LOCAL_MEMORY_NOT_READ)
    if parsed.get("state") == "problem":
        return unknown(_LOCAL_PROBLEM_WORDS.get(parsed["problem"]) or f"the model server's own memory could not be read ({MEMORY_PROBLEMS[parsed['problem']]}): {MEMORY_FIXES[parsed['problem']]}")
    return parsed


def _unit_unreadable_next(request: RunRequest) -> str:
    """FC-M2-POLISH P1: the next step when a telemetry source could not be read before the run, naming the unit and the command that lists the real names."""
    if not request.service_unit:
        return "check that /proc is readable by this user, then run again."
    scope = "" if request.system_service else " --user"
    other = ("if it is a user unit, run again without --system-service" if request.system_service
             else "if it is a system unit, list them with `systemctl list-units --all --type=service` and add --system-service")
    return (f"check the name {request.service_unit!r}: `systemctl{scope} list-units --all --type=service` lists the units this user can read "
            f"(pass the name with or without .service); {other}; `systemctl{scope} show {shlex.quote(request.service_unit)}` must work for this user, and /proc must be readable. Then run again.")


def bound_container_problem(pre: Preflight, seams: Seams) -> str | None:
    """FC-49r4c R10: at run start, the address and port the endpoint answers on must still lead to the recorded unit, scope and container.  None when they do; else the words (never a guess)."""
    if not pre.container:
        return None
    parts = urlsplit(pre.endpoint.url)
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return f"{SOURCE_CHANGED}: {SOURCE_CHANGED_FIX}"
    try:
        found = seams.find_service(parts.hostname or "", port)
    except LookupRefused as exc:
        return f"{SOURCE_CHANGED} ({oc.bounded_words(exc.reason, 200)}): {SOURCE_CHANGED_FIX}"
    except Exception:  # noqa: BLE001 - a lookup that cannot be done is not a match
        return f"{SOURCE_CHANGED}: {SOURCE_CHANGED_FIX}"
    now = (getattr(found, "unit", None), getattr(found, "scope", None), getattr(found, "container", None))
    recorded = (canonical_unit_name(pre.service_unit), "system" if pre.system_service else "user", pre.container)
    if now == recorded:
        return None
    return (f"{SOURCE_CHANGED} (recorded: {_source_words(*recorded)}; the endpoint's address now leads to {_source_words(*now)}): {SOURCE_CHANGED_FIX}")


def _source_words(unit: Any, scope: Any, container: Any) -> str:
    return f"{scope or 'unknown'} unit {_bounded(unit or 'none', 130)}, container {_bounded(container or 'none', 130)}"


def derive_telemetry(before: dict[str, Any], after: dict[str, Any], latency_ms: int | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """(record telemetry, bounded detail) for one window: unknown values stay None so the record can never read as healthy."""
    restart = oom = swap = None
    notes: list[str] = []
    unit_before, unit_after = before.get("unit"), after.get("unit")
    if isinstance(unit_before, dict) and isinstance(unit_after, dict):
        try:
            restart = max(0, int(unit_after["NRestarts"]) - int(unit_before["NRestarts"]))
            changed = unit_after.get("MainPID") != unit_before.get("MainPID") or unit_after.get("ActiveEnterTimestamp") != unit_before.get("ActiveEnterTimestamp")
            if changed or unit_after.get("ActiveState") != "active":
                restart = max(restart, 1)
                notes.append("the model server's unit restarted or stopped during the window (process id, start time or state changed)")
        except (KeyError, TypeError, ValueError):
            restart = None
    judged, own_notes = judge_own_memory(before.get("memory"), after.get("memory"))        # FC-49r4c D1, D5, R10: only the model server's own numbers judge, anything unknown stays None
    notes.extend(own_notes)
    oom, swap = judged["oom"], judged["swap"]
    host_oom = host_swap = host_out = None      # the machine's counters across all programs: context only, they never reach the verdict
    if isinstance(before.get("oom_kill"), int) and isinstance(after.get("oom_kill"), int):
        host_oom = after["oom_kill"] > before["oom_kill"]
    if isinstance(before.get("swap_used_bytes"), int) and isinstance(after.get("swap_used_bytes"), int):
        host_swap = max(0, after["swap_used_bytes"] - before["swap_used_bytes"])
    if isinstance(before.get("swap_out_bytes"), int) and isinstance(after.get("swap_out_bytes"), int) and after["swap_out_bytes"] >= before["swap_out_bytes"]:
        host_out = after["swap_out_bytes"] - before["swap_out_bytes"]       # FC-49r4c R4
    context: dict[str, Any] = {"oom_kill_rose": host_oom, "swap_used_bytes_delta": host_swap, "swap_out_bytes_delta": host_out}
    telemetry = {"oom": oom, "restart_count": restart, "latency_ms": latency_ms, "swap_delta_bytes": swap}
    sources = {side["source"] for side in (before.get("memory"), after.get("memory")) if isinstance(side, dict) and side.get("state") == "numbers"}
    if None not in (oom, swap) and len(sources) == 1:
        caveat = f"oom and swap are judged from the model server's own {'container' if 'container' in sources else 'unit'} memory group, not from host-wide counters; the host-wide numbers in host_context are context only"
    else:
        caveat = "oom and swap could not be judged because the model server's own memory was not read (see notes); the host-wide numbers in host_context are context only and never judge"
    detail: dict[str, Any] = {"before": before, "after": after, "notes": notes, "caveat": caveat, "host_context": context, "memory_notes": own_notes}
    return telemetry, detail


def _own_source_words(detail: dict[str, Any] | None) -> tuple[str, str]:
    """(whose memory group the model server's own numbers came from, the limit to raise) in words, from the window's readings; neutral when the readings are not there."""
    for key in ("after", "before"):
        memory = (detail or {}).get(key, {}).get("memory") if isinstance((detail or {}).get(key), dict) else None
        if isinstance(memory, dict) and memory.get("source") == "container":
            return "its container's", "the container's memory limit"
        if isinstance(memory, dict) and memory.get("source") == "unit":
            return "its unit's", "the service's memory limit"
    return "its own", "its memory limit"


def _health_findings(telemetry: dict[str, Any], policy: dict[str, Any], detail: dict[str, Any] | None, machine: str | None) -> list[tuple[str, str | None]]:
    """D7: ``(reason, what to check)`` per health failure; the reason names the source of the number, the check is one plain action ending before "then run again"."""
    where = f"machine {machine}" if machine else "this machine"
    own, limit = _own_source_words(detail)
    notes = [str(note).replace("that machine", where) for note in (detail or {}).get("memory_notes") or []]
    found: list[tuple[str, str | None]] = []
    if (telemetry["oom"] is None or telemetry["swap_delta_bytes"] is None) and notes:
        found.append(("; ".join(notes), None))        # one sentence for oom and swap together: the worker's own words say why and what to do
    elif telemetry["oom"] is None:
        found.append(("the out-of-memory counter could not be read", None))
    if telemetry["oom"]:
        found.append((f"the model server's own out-of-memory kills ({own} memory group) rose during the window",
                      f"the model server itself ran out of memory: give it more memory headroom (free memory on {where}, or raise {limit})"))
    for key, limit_key, label in (("restart_count", "max_restarts", "model-server restarts"), ("latency_ms", "max_latency_ms", "completion latency (ms)"), ("swap_delta_bytes", "max_swap_delta_bytes", "swap growth (bytes)")):
        value = telemetry[key]
        if value is None:
            if key != "swap_delta_bytes" or not notes:
                found.append((f"{label} could not be measured", None))
        elif value > policy[limit_key]:
            if key == "swap_delta_bytes":
                found.append((f"the model server's own swap-out ({own} memory group) was {value} bytes, above the bound of {policy[limit_key]}",
                              f"the model server itself swapped out: give it more memory headroom (free memory on {where}, or raise {limit})"))
                host = ((detail or {}).get("host_context") or {}).get("swap_out_bytes_delta")
                if isinstance(host, int):
                    found.append((f"context, not judged: {'that' if machine else 'this'} machine's swap-out across all programs was {host} bytes", None))
            else:
                found.append((f"{label} was {value}, above the manifest bound of {policy[limit_key]}",
                              "check why the model server restarted during the window" if key == "restart_count" else "check how heavily the model server is loaded"))
    return found


def telemetry_violations(telemetry: dict[str, Any], policy: dict[str, Any], detail: dict[str, Any] | None = None, machine: str | None = None) -> list[str]:
    """Plain reasons the measured telemetry is not valid under the manifest health policy (empty when it is).  Each names where its number came from (D7)."""
    return [reason for reason, _fix in _health_findings(telemetry, policy, detail, machine)]


def health_next(telemetry: dict[str, Any], policy: dict[str, Any], detail: dict[str, Any] | None, machine: str | None) -> str | None:
    """D7: what to check when health is the only failure, ending in "then run again"; None when nothing specific is known (the caller keeps its general words)."""
    parts: list[str] = []
    for reason, fix in _health_findings(telemetry, policy, detail, machine):
        text = fix if fix is not None else None if reason.startswith("context") else reason
        if text and text not in parts:
            parts.append(text)
    return ("; ".join(parts) + ", then run again.") if parts else None


# ------------------------------------------------------------------------------------------------- C1 and C2
def _api_url(endpoint: InferenceEndpoint, path: str) -> str:
    base = endpoint.url.rstrip("/")
    return (base[:-3] if base.endswith("/v1") else base) + path


def _case_announce(pre: Preflight, seams: Seams, label: str, starting: str, case_id: str) -> float:
    _progress(seams, "case_started", endpoint_id=pre.endpoint.endpoint_id, case=case_id, label=label, starting=starting)
    return seams.monotonic()


def _case_finish(pre: Preflight, seams: Seams, case: dict[str, Any], label: str, started: float) -> None:
    wait = case["details"].get("endpoint_wait") or {}
    _progress(seams, "case_finished", endpoint_id=pre.endpoint.endpoint_id, case=case["id"], label=label, result=case["result"], reason=case.get("reason", ""),
              seconds=max(0.0, seams.monotonic() - started), note=wait.get("note", "") if case["result"] == "PASS" else "")


def _case_catalog(pre: Preflight, seams: Seams, run_dir: Path) -> dict[str, Any]:
    check_cancel(seams)
    url = _api_url(pre.endpoint, "/v1/models")
    case: dict[str, Any] = {"id": "C1", "name": "catalog", "role": None, "result": "FAIL", "details": {"endpoint": url}}
    began = _case_announce(pre, seams, "model list", "Checking the model list", "C1")
    try:
        status, body, _attempt_seconds = _http_waiting(pre, seams, case, "GET", url, None, suite.HTTP_TIMEOUT_SECONDS)
        case["details"]["http_status"] = status
        text = body.decode("utf-8", errors="replace")
        (run_dir / "c1-models.json").write_bytes(text[:16384].encode("utf-8"))
        os.chmod(run_dir / "c1-models.json", 0o600)
        ids = sorted({str(item.get("id")) for item in json.loads(text).get("data", []) if isinstance(item, dict)})
        case["details"].update(model_ids=ids[:16], exactly_served_model=ids == [pre.endpoint.served_model_id], evidence="c1-models.json")
        if status != 200:
            case["reason"] = f"the catalog answered HTTP {status}, not 200"
        elif ids != [pre.endpoint.served_model_id]:
            case["reason"] = f"the catalog lists {ids[:5]}, not exactly the served model {pre.endpoint.served_model_id!r}"
        else:
            case["result"] = "PASS"
    except EndpointNotAnswering as exc:
        case["reason"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        case["reason"] = f"the catalog could not be read ({type(exc).__name__}: {oc.bounded_words(exc, 200)})"
    _case_finish(pre, seams, case, "model list", began)
    return case


def _case_completion(pre: Preflight, seams: Seams, run_dir: Path) -> tuple[dict[str, Any], int | None]:
    check_cancel(seams)
    url = _api_url(pre.endpoint, "/v1/chat/completions")
    request_body = {"model": pre.endpoint.served_model_id, "messages": [{"role": "user", "content": suite.COMPLETION_PROMPT}], "temperature": 0, "max_tokens": suite.COMPLETION_MAX_TOKENS}
    case: dict[str, Any] = {"id": "C2", "name": "completion", "role": None, "result": "FAIL",
                            "details": {"max_tokens": suite.COMPLETION_MAX_TOKENS, "temperature": 0, "expected_token": suite.COMPLETION_TOKEN}}
    latency: int | None = None
    began = _case_announce(pre, seams, "completion", "Asking the model for a short test answer", "C2")
    try:
        status, body, attempt_seconds = _http_waiting(pre, seams, case, "POST", url, request_body, float(_limits(pre)["completion_seconds"]), "completion_seconds", "the short test request")
        latency = max(0, int(round(attempt_seconds * 1000)))  # the answering attempt only: time spent waiting for a restart is not the model's latency
        text = body.decode("utf-8", errors="replace")
        (run_dir / "c2-response.json").write_bytes(text[:16384].encode("utf-8"))
        os.chmod(run_dir / "c2-response.json", 0o600)
        content = ""
        try:
            choice = json.loads(text)["choices"][0]
            content = str(choice["message"]["content"]).strip()
            case["details"]["finish_reason"] = _bounded(choice.get("finish_reason"), 40)
        except (KeyError, IndexError, TypeError, json.JSONDecodeError):
            pass
        case["details"].update(http_status=status, response_content=_bounded(content, 200), latency_ms=latency, evidence="c2-response.json")
        if status != 200:
            case["reason"] = f"the completion answered HTTP {status}, not 200"
        elif content != suite.COMPLETION_TOKEN:
            case["reason"] = f"the completion returned {_bounded(content, 80)!r}, not exactly {suite.COMPLETION_TOKEN!r}"
        else:
            case["result"] = "PASS"
    except EndpointNotAnswering as exc:
        case["reason"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        case["reason"] = f"the completion could not be obtained ({type(exc).__name__}: {oc.bounded_words(exc, 200)})"
    _case_finish(pre, seams, case, "completion", began)
    return case, latency


def _reported_output_tokens(run_dir: Path) -> int | None:
    """The output token count the completion response itself reported (``usage.completion_tokens``), or None when it reported none."""
    try:
        value = json.loads((run_dir / "c2-response.json").read_text(encoding="utf-8"))["usage"]["completion_tokens"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _estimate_event(pre: Preflight, seams: Seams, run_dir: Path, c2: dict[str, Any], latency_ms: int | None) -> None:
    """FC-QT-c: after a passing first completion with a measurement, ONE ``estimate`` progress event.  Information only: it is not stored and changes no limit, verdict or record."""
    if c2.get("result") != "PASS" or latency_ms is None or latency_ms <= 0:
        return
    measured = latency_ms / 1000.0
    tokens = _reported_output_tokens(run_dir)
    _progress(seams, "estimate", endpoint_id=pre.endpoint.endpoint_id, measured_seconds=measured,
              tokens_per_second=(tokens / measured) if tokens else None,
              expected_seconds=suite.estimate_remaining_seconds(measured, list(pre.roles)))


# --------------------------------------------------------------------------------------------- worker cases
def _git(repository: Path, *args: str) -> None:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull, "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run(["git", "-C", str(repository), "-c", "user.name=forgecommand-qualification", "-c", "user.email=qualification@example.invalid", *args],
                   check=True, capture_output=True, env=env, timeout=60)


def build_throwaway_repository(repository: Path, case: suite.RoleCase) -> None:
    repository.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q", "-b", "main", str(repository)], check=True, capture_output=True, env=env, timeout=60)
    for relative, content in case.seed.items():
        target = repository / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repository, "add", "-A")
    _git(repository, "commit", "-q", "-m", "base")


def _relaxed_policy(live: Settings) -> tuple[dict[str, Any], list[str]]:
    body = json.loads(json.dumps(read_current(live, POLICIES).document))      # the controller's current version of the policies, not the file
    relaxed: list[str] = []
    profiles = body.get("profiles")
    if isinstance(profiles, dict):
        for name, profile in profiles.items():
            if isinstance(profile, dict) and "require_qualified_dispatch" in profile:
                del profile["require_qualified_dispatch"]
                relaxed.append(str(name))
    return body, sorted(relaxed)


_TEMPLATE_DIRECTORY = "_world-template"
_template_lock = threading.Lock()


def _remove_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        with contextlib.suppress(OSError):
            path.unlink()


def build_world_template(pre: Preflight, run_dir: Path, seams: Seams | None = None) -> Path | None:
    """QF-5c: the migrated, empty controller database of this run, built once (under the run's own work folder) and only ever copied by cases.

    The only case-independent, costly part of a world is the schema migration; everything a case's world says about the case is still written per case.  Returns the template
    database path, or None when it could not be built (a case then prepares its world the old way).  A cancel removes the partial template and is raised."""
    template_root = run_dir / "work" / _TEMPLATE_DIRECTORY
    database = template_root / "state" / "controller.sqlite3"
    with _template_lock:
        if database.is_file():
            return database
        if (template_root / "failed").exists():
            return None
        building = run_dir / "work" / (_TEMPLATE_DIRECTORY + ".building")
        try:
            if seams is not None:
                check_cancel(seams)
            _remove_tree(building)
            _mkdir_private(building / "state")
            from .database import Database
            partial = building / "state" / "controller.sqlite3"
            Database(partial).migrate()
            with contextlib.closing(sqlite3.connect(partial)) as connection:      # a closed, self-contained file: no write-ahead log or shared-memory file stays beside it
                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                connection.execute("PRAGMA journal_mode=DELETE")
            for suffix in ("-wal", "-shm"):
                Path(str(partial) + suffix).unlink(missing_ok=True)
            os.chmod(partial, 0o400)
            if seams is not None:
                check_cancel(seams)
            _remove_tree(template_root)
            os.replace(building, template_root)
            return database
        except Exception:  # noqa: BLE001 - the template is an optimisation: any fault leaves the old per-case path in use
            _remove_tree(building)
            with contextlib.suppress(OSError):
                _mkdir_private(template_root)
                (template_root / "failed").write_text("1", encoding="utf-8")
            return None
        except BaseException:      # a cancel: nothing half-built stays
            _remove_tree(building)
            raise


def remove_world_template(run_dir: Path) -> None:
    for name in (_TEMPLATE_DIRECTORY, _TEMPLATE_DIRECTORY + ".building"):
        target = run_dir / "work" / name
        with contextlib.suppress(OSError):
            for child in target.rglob("*") if target.is_dir() else ():
                if child.is_file():
                    os.chmod(child, 0o600)
        _remove_tree(target)


def _copy_template_database(template: Path, settings: Settings, checkpoint: Callable[[], None] | None) -> bool:
    """A fresh copy of the template database as the case's own database; True when it is in place and verified.  A copy cut short by a cancel or a fault leaves nothing."""
    target = Path(settings.database)
    partial = target.with_name(target.name + ".copying")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(template, partial)
        if checkpoint is not None:
            checkpoint()
        os.chmod(partial, 0o600)
        os.replace(partial, target)
        from .database import Database
        Database(target).migrate()      # an already-current database is only verified
        return True
    except Exception:  # noqa: BLE001 - a failed copy is not an error of the run: the case migrates its own database instead
        _remove_tree(partial)
        _remove_tree(target)
        for suffix in ("-wal", "-shm"):
            Path(str(target) + suffix).unlink(missing_ok=True)
        return False
    except BaseException:
        _remove_tree(partial)
        _remove_tree(target)
        raise


def prepare_case_world(pre: Preflight, case: suite.RoleCase, base: Path, template: Path | None = None,
                       checkpoint: Callable[[], None] | None = None) -> tuple[Settings, Path, str, dict[str, Any]]:
    """A fresh throwaway root and repository for one role case; returns (settings, repository, repository id, bounded notes).

    ``template`` (QF-5c) is the run's migrated empty database: a case copies it instead of migrating its own; ``checkpoint`` raises when the run was canceled."""
    root, repository = base / "root", base / "repo"
    live = pre.settings
    shutil.copytree(live.root / "config", root / "config", copy_function=shutil.copy2)
    live_schemas = live.root / "schemas"
    (root / "schemas").mkdir(parents=True, exist_ok=True)
    if live_schemas.is_dir():
        for source in live_schemas.glob("*.json"):
            shutil.copy2(source, root / "schemas" / source.name)
    for packaged in (Path(__file__).resolve().parent / "schemas").glob("*.json"):
        if not (root / "schemas" / packaged.name).exists():
            shutil.copy2(packaged, root / "schemas" / packaged.name)
    controller_path = live.root / "config" / "controller.json"
    body = json.loads(controller_path.read_text(encoding="utf-8"))
    entries = {item["endpoint_id"]: item for item in body["inference_endpoints"]["endpoints"]}
    entry = dict(entries[pre.endpoint.endpoint_id])
    roles = list(entry["model_roles"])
    added = [role for role in (case.model_role,) if role not in roles]
    entry["model_roles"] = roles + added
    body.update({
        "rollout_mode": "SHADOW", "worker_limit": 1, "inference_utility_enabled": False,
        "environment_review_adapter": {"schema_version": "1.0", "enabled": False},
        "inference_primary_endpoint_id": entry["endpoint_id"], "inference_primary_harness": entry["harness"], "inference_primary_model_identity": entry["model_identity"],
        "inference_primary_served_model_id": entry["served_model_id"], "inference_primary_model_roles": entry["model_roles"],
        "inference_primary_context_capacity": entry["context_capacity"], "inference_primary_url": entry["url"],
    })
    body["inference_endpoints"] = {**body["inference_endpoints"], "endpoints": [entry]}
    # The throwaway root holds one endpoint, so per-endpoint maps keep only its entry (a unit naming another
    # endpoint would make the throwaway configuration invalid and fail every case before the model is asked).
    units = body.get("qualification_service_units")
    if isinstance(units, dict):
        kept = {name: value for name, value in units.items() if name == entry["endpoint_id"]}
        if kept:
            body["qualification_service_units"] = kept
        else:
            body.pop("qualification_service_units", None)
    if pre.agent_tool_path is not None:
        # FC-48b: the cases launch ForgeCommand's stored copy, never the configured source (the key is found by its value, so no runtime name is spelled here)
        program_keys = [key for key, value in body.items() if key.endswith("_executable") and isinstance(value, str) and value.strip() == live.omp_executable]
        if len(program_keys) != 1:
            raise refusal("AGENT_TOOL_PATH_UNSET", "The throwaway configuration could not be pointed at ForgeCommand's stored agent tool copy.",
                          "A case must run the stored copy that the record names, so this case did not run.", "check that config/controller.json names the agent tool program once, then run again.")
        body[program_keys[0]] = pre.agent_tool_path
    (root / "config" / "controller.json").write_text(json.dumps(body, indent=2, sort_keys=True), encoding="utf-8")
    settings = Settings.from_root(root)
    repository_id = "qualification/" + case.role.replace("_", "-")
    registry = {"schema_version": "1.0", "version": "qualification-throwaway", "repositories": {repository_id: {
        "provider": pre.provider, "owner_or_namespace": "qualification", "remote_url": "LOCAL_ONLY_PENDING_REVIEW", "authoritative_remote": "origin",
        "local_checkout": str(repository), "default_branch": "main", "visibility": "private", "network_requirement": "none",
        "credential_profile": pre.credential_profile, "policy_profile": pre.policy_profile, "integration_strategy": "change_request", "publication_targets": []}}}
    for target, value in ((settings.registry, registry), (settings.policies, _relaxed_policy(live)[0])):
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        Path(target).write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")
    Path(settings.retry_policy).parent.mkdir(parents=True, exist_ok=True)
    # The throwaway root imports these files on its first start.  The retry rules are the live controller's current ones; the capacity document has no pools (as before), so a limit of
    # the live controller can never hold a qualification run back and a damaged capacity file cannot stop one.
    Path(settings.retry_policy).write_text(json.dumps(read_current(live, RETRY).document, indent=2, sort_keys=True), encoding="utf-8")
    (root / "config" / "capacity-policy.json").write_text(json.dumps(default_capacity_policy(), indent=2, sort_keys=True), encoding="utf-8")
    build_throwaway_repository(repository, case)
    if template is None or not _copy_template_database(template, settings, checkpoint):
        from .upgrade import apply_upgrade
        apply_upgrade(settings, confirm=None, actor="qualification")  # the code path a fresh root takes: creates and verifies the schema
    return settings, repository, repository_id, {"added_controller_roles": added, "rollout_mode": "SHADOW"}


def _row(controller: Any, sql: str, args: tuple[Any, ...] = ()) -> Any | None:
    rows = controller.db.query(sql, args)
    return rows[0] if rows else None


def _task_state(controller: Any, task_id: str) -> str:
    row = _row(controller, "SELECT state FROM tasks WHERE task_id=?", (task_id,))
    return "UNKNOWN" if row is None else str(row["state"])


def _latest_reason(controller: Any, task_id: str) -> str:
    row = _row(controller, "SELECT event_type,reason FROM audit_events WHERE task_id=? ORDER BY audit_id DESC LIMIT 1", (task_id,))
    return "" if row is None else oc.bounded_words(f"{row['event_type']}: {row['reason']}", 300)


def _runner_stop_reason(controller: Any, task_id: str) -> str:
    """R17-ACP-TERMINAL-ENV: the reason the runner recorded when it stopped the task's agent program, as the opening words of a case reason, or ''.

    The reason is the controller's own words (the runner writes it from its refusal), its first line only and bounded.  A refusal of
    the agent program's request (the runner's protocol checks) is said as such; any other stop is said as a stop."""
    row = _row(controller, "SELECT evidence_json FROM runtime_runs WHERE task_id=? AND state='FAILED' ORDER BY completed_at DESC, rowid DESC LIMIT 1", (task_id,))
    if row is None:
        return ""
    with contextlib.suppress(TypeError, ValueError):
        evidence = json.loads(row["evidence_json"] or "{}")
        reason = str(evidence.get("reason") or "").strip().splitlines()[0] if isinstance(evidence, dict) and str(evidence.get("reason") or "").strip() else ""
        if reason:
            opening = "the agent program asked for something the runner refuses" if reason.startswith("ACP ") else "the runner stopped the agent program"
            return f"{opening}: {oc.bounded_words(reason, 240)}; "
    return ""


def runner_refusal(controller: Any, task_id: str) -> dict[str, Any] | None:
    """R18-ACP-APPROVAL-MATCH: what the runner compared when it refused the agent program's callback (bounded and content-free, as the
    runner recorded it on the failed run), so a failed case shows it in its details after the runner's own folder is gone; else None."""
    row = _row(controller, "SELECT evidence_json FROM runtime_runs WHERE task_id=? AND state='FAILED' ORDER BY completed_at DESC, rowid DESC LIMIT 1", (task_id,))
    if row is None:
        return None
    with contextlib.suppress(TypeError, ValueError):
        evidence = json.loads(row["evidence_json"] or "{}")
        refusal = evidence.get("refusal") if isinstance(evidence, dict) else None
        if isinstance(refusal, dict) and len(json.dumps(refusal)) <= 4096:
            return refusal
    return None


def _dispatch_note(controller: Any, task_id: str) -> str:
    """The newest dispatch refusal's words; a DISPATCH_DEFERRED event keeps its actual reason in its details (its own ``reason`` column is generic), so that is shown (FC-47c)."""
    row = _row(controller, "SELECT event_type,reason,details_json FROM audit_events WHERE task_id=? AND event_type IN ('DISPATCH_DEFERRED','DISPATCH_FAILED','DISPATCH_REFUSED_CAPACITY') ORDER BY audit_id DESC LIMIT 1", (task_id,))
    if row is None:
        return ""
    text = str(row["reason"])
    if row["event_type"] == "DISPATCH_DEFERRED":
        with contextlib.suppress(TypeError, ValueError):
            detail = json.loads(row["details_json"] or "{}")
            if isinstance(detail, dict) and detail.get("reason"):
                text = f"{text}: {detail['reason']}"
    return oc.bounded_words(text, 300)


# Dispatch refusals the controller records as DISPATCH_DEFERRED that clear by themselves within seconds (another dispatcher is mid-start, a server probe or the
# Fleet changed while it ran, capability data is being refreshed).  They are waited out like capacity; any other recorded reason is permanent (FC-47c), including an endpoint hold, which only an operator clears
# ("the task stays ready" is therefore not a marker: the hold refusal says it too).
_TRANSIENT_REFUSAL_MARKERS = ("is already in progress", "dispatch tries again later", "cannot start from the attempt prepared earlier", "selected inference endpoint is unavailable",
                              "cannot take this work", "capability data is stale")


def _permanent_refusal(controller: Any, task_id: str) -> str:
    """The reason of the task's newest non-capacity dispatch refusal when waiting cannot help, else ''.  A later successful claim supersedes it."""
    from . import operator_state
    try:
        with controller.db.transaction(immediate=False) as connection:
            _capacity, other = operator_state.latest_refusals(connection, task_id)
    except Exception:  # noqa: BLE001 - an unreadable refusal is "keep waiting"; the deadline still bounds the case
        return ""
    reason = " ".join(str((other or {}).get("reason") or "").split())
    if not other or any(marker in reason for marker in _TRANSIENT_REFUSAL_MARKERS):
        return ""
    return oc.bounded_words(reason or "no reason was recorded", 300)


def _attempt(controller: Any, task_id: str) -> Any | None:
    return _row(controller, "SELECT attempt_id,status,base_sha,result_commit_sha,result_packet_json,task_packet_json,verification_json FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,))


def _awaits_finalization(attempt: Any) -> list[str] | None:
    """The changed-file list when a changed SUCCESS result still needs the controller's own candidate commit, else None."""
    try:
        packet = json.loads(attempt["result_packet_json"] or "null")
    except (TypeError, json.JSONDecodeError):
        return None
    if (isinstance(packet, dict) and packet.get("status") == "SUCCESS" and packet.get("changed_files")
            and packet.get("result_commit_sha") in {"", attempt["base_sha"]} and attempt["result_commit_sha"] in {"", None, attempt["base_sha"]}):
        return list(packet["changed_files"])
    return None


def _read_candidate(controller: Any, worktree: Path, sha: str, path: str) -> str | None:
    completed = controller.git._run_hardened(worktree, "show", f"{sha}:{path}", check=False, timeout=30)
    return completed.stdout.decode("utf-8", errors="replace") if completed.returncode == 0 else None


def _archive_candidate(controller: Any, worktree: Path, sha: str) -> bytes | None:
    """The verified candidate commit's tree as a tar archive (for the behavioural checks, which run on throwaway copies)."""
    completed = controller.git._run_hardened(worktree, "archive", "--format=tar", sha, check=False, timeout=60)
    return completed.stdout if completed.returncode == 0 else None


COUNTDOWN_INTERVAL_SECONDS = 60.0   # FC-47i: how often a waiting agent role reports the time it has left


def _bind_case_agent_tool(controller: Any, pre: Preflight) -> None:
    """FC-48f3: the throwaway controller has no verdict of its own, so the tool this run qualifies is the one its steps carry (remote) or launch (the stored copy, local).  A tool the controller
    was already given by a test seam is left alone."""
    if pre.agent_tool is None:
        return
    triple = dict(pre.agent_tool)
    if "_remote_agent_tool" not in vars(controller):
        controller._remote_agent_tool = lambda _task_id, _packet: dict(triple)
    if pre.agent_tool_path is not None and "_acp_agent_tool" not in vars(controller):
        from .runtime.agent_tool_store import AgentToolStore
        controller._acp_agent_tool = lambda _verdict: AgentToolStore(pre.settings.root).lookup(triple["sha256"])


def _drive_case(pre: Preflight, case: suite.RoleCase, seams: Seams, base: Path, details: dict[str, Any], hooks: CaseHooks | None = None,
                template: Path | None = None) -> tuple[bool, str]:
    """Run one worker case in a throwaway world; returns (passed, reason) and fills ``details``.  Raises for any unexpected fault.  ``hooks`` is for the skill fixture check only."""
    marks = _CasePhases(seams)       # QF-5a: measures where a case spends its time; changes nothing about the case
    try:
        return _drive_case_phased(pre, case, seams, base, details, hooks, marks, template)
    finally:
        details["phases"] = marks.report()


_PHASE_KEYS = ("world_preparation", "agent_start", "wait", "judge", "cleanup")
_STARTED_STATES = frozenset({"RUNNING", "RESULT_PENDING", "VERIFYING_CODE", "CODE_VALID", "DOC_IMPACT_CHECK", "DOCUMENTING", "VERIFYING_DOCS", "READY_FOR_INTEGRATION", "AUTOMATED_REVIEW",
                             "INTEGRATING", "ACCEPTED", "HUMAN_APPROVAL_REQUIRED"})


class _CasePhases:
    """QF-5a: seconds one agent case spent in each phase, from the monotonic seam.  A phase the case never reached reports None.

    agent_start is the time from the first controller poll until the task is first seen running or later (the controller's dispatch and worker launch);
    wait is the rest of the polling until the human gate (or the failure); both are as seen at poll granularity."""

    def __init__(self, seams: Seams) -> None:
        self._seams = seams
        self._begin = seams.monotonic()
        self._open: dict[str, float] = {}
        self._seconds: dict[str, float] = {}

    def start(self, name: str) -> None:
        self._open.setdefault(name, self._seams.monotonic())

    def stop(self, name: str) -> None:
        began = self._open.pop(name, None)
        if began is not None and name not in self._seconds:
            self._seconds[name] = max(0.0, self._seams.monotonic() - began)

    def seen(self, name: str) -> bool:
        return name in self._open or name in self._seconds

    def is_open(self, name: str) -> bool:
        return name in self._open

    def stop_all(self) -> None:
        for name in list(self._open):
            self.stop(name)

    def report(self) -> dict[str, float | None]:
        self.stop_all()
        return {key: _tenth(self._seconds.get(key)) for key in _PHASE_KEYS}


def _drive_case_phased(pre: Preflight, case: suite.RoleCase, seams: Seams, base: Path, details: dict[str, Any], hooks: CaseHooks | None, marks: _CasePhases,
                       template: Path | None = None) -> tuple[bool, str]:
    from .contracts import TaskBrief
    from .orchestration import PlanSpec
    from .states import TaskState
    marks.start("world_preparation")
    check_cancel(seams)
    settings, repository, repository_id, notes = prepare_case_world(pre, case, base, template, lambda: check_cancel(seams))
    details.update(notes, throwaway_root=str(settings.root), repository_id=repository_id, check=suite.CHECK, risk=suite.RISK)
    controller = seams.controller_factory(settings)
    _bind_case_agent_tool(controller, pre)
    with contextlib.suppress(Exception):  # every throwaway root shares the live root's read-only OMP natives cache (F-044)
        from .runtime.omp_natives import CACHE_DIRECTORY
        controller.natives_cache_root = Path(pre.settings.runtime_dir) / CACHE_DIRECTORY
    if hooks is not None and hooks.prepare_controller is not None:
        hooks.prepare_controller(controller, settings, repository_id)
    brief = TaskBrief.from_object(suite.brief_object(case, repository_id=repository_id, created_at=_iso(seams.clock())))
    plan = PlanSpec.from_object(suite.plan_object(case, brief_digest=brief.digest, repository_id=repository_id))
    summary = controller.submit_objective(brief, risk_class=suite.RISK, documentation_policy="none", attempt_limit=1, plan_spec=plan, actor="controller")
    node = summary["tasks"][0]
    task_id, plan_id = str(node["task_id"]), str(summary["plan_id"])
    details.update(plan_id=plan_id, task_id=task_id, assigned_capability=node.get("assigned_capability_id"))
    if node.get("assigned_capability_id") != pre.capability_id:
        exclusions = _row(controller, "SELECT details_json FROM audit_events WHERE event_type='OBJECTIVE_PLANNED' ORDER BY audit_id DESC LIMIT 1")
        details["planning"] = _bounded(exclusions["details_json"] if exclusions else "", 600)
        why = f"the controller could not assign the {case.role} task to {capability_label(pre.capability_id)} ({_bounded(node.get('node_status'), 40)}); see details.planning for its stated exclusions"
        if exclusions and "tier_below_required" in str(exclusions["details_json"]):
            from .setup_endpoint_add_roles import ROOT_NOTE, role_tier, tier_command
            need = role_tier(case.role) or "advanced"
            root = str(pre.settings.root) if pre.commands_name_root else None      # (the controller's own root, never the case's throwaway one)
            note = "" if root else f"; {ROOT_NOTE}"
            why = (f"The server's capability tier ({pre.endpoint.capability_tier}) is below the {need} tier this role needs, so this role cannot pass at this tier. "
                   f"If the server can do this work, raise the tier with `{tier_command(pre.endpoint.endpoint_id, need, root)}` (it shows the change first{note}), "
                   f"then qualify again; otherwise remove the role. {why[0].upper()}{why[1:]}")
        return False, why
    context = CaseContext(controller, case, settings.root, repository, repository_id, pre.endpoint.endpoint_id, pre.capability_id, plan_id, task_id)
    marks.stop("world_preparation")
    worker_limit = _worker_limit(pre, seams)
    deadline = seams.monotonic() + worker_limit
    next_countdown = deadline - worker_limit + COUNTDOWN_INTERVAL_SECONDS   # FC-47i: no extra clock reading; the first line comes one interval after the start
    finalized = False
    last_error, repeats = "", 0
    last_state, interval = None, 0.0
    try:
        while True:
            check_cancel(seams)
            state = _task_state(controller, task_id)
            if state != last_state:      # QF-5b: back-off restarts small whenever the task moves
                last_state, interval = state, 0.0
            if not marks.seen("agent_start"):
                marks.start("agent_start")
            if state in _STARTED_STATES and marks.is_open("agent_start"):
                marks.stop("agent_start")
                marks.start("wait")
            if state == TaskState.HUMAN_APPROVAL_REQUIRED:
                break
            if state in _FAILURE_STATES:
                note = _dispatch_note(controller, task_id)
                stopped = _runner_stop_reason(controller, task_id)      # R17: why the runner stopped the agent program comes first, when it did
                refusal = runner_refusal(controller, task_id)
                if refusal is not None:
                    details["runner_refusal"] = refusal      # R18: the refused callback's compared fields
                ended = f"the task then ended {state}" if stopped else f"the task ended in {state}"
                return False, oc.bounded_words(stopped + f"{ended} instead of reaching the human gate ({_latest_reason(controller, task_id)})" + (f"; dispatch: {note}" if note else ""), 700)
            attempt = _attempt(controller, task_id)
            try:
                if state == TaskState.RESULT_PENDING and attempt is not None:
                    paths = _awaits_finalization(attempt)
                    if paths is not None and not finalized:
                        controller.finalize_candidate(attempt["attempt_id"], expected_paths=paths, actor="controller")
                        finalized = True
                    elif paths is None or finalized:
                        controller.verify_attempt(attempt["attempt_id"])
                elif state == TaskState.READY_FOR_INTEGRATION:
                    controller.integrate_task(task_id)
                last_error, repeats = "", 0
            except Exception as exc:  # noqa: BLE001 - often transient (the runner is still exiting); bounded by repeats and the deadline
                message = oc.bounded_words(f"{type(exc).__name__}: {exc}", 300)
                repeats = repeats + 1 if message == last_error else 1
                last_error = message
                if repeats >= _MAX_REPEATED_STEP_ERRORS:
                    note = _dispatch_note(controller, task_id)
                    return False, f"the controller step kept failing: {message}" + (f"; dispatch: {note}" if note else "")
            seams.maintenance(controller)
            if seams.worker_seam is not None:
                seams.worker_seam(controller, context)
            refused = _permanent_refusal(controller, task_id)
            if refused:
                return False, oc.bounded_words(f"the controller refused to start the {case.role} task and will not start it by waiting: {refused}", 500)
            now = seams.monotonic()
            if now >= deadline:
                note = _dispatch_note(controller, task_id)
                detail = f"timed out after {int(worker_limit)} s in state {_task_state(controller, task_id)}" + (f" ({note})" if note else "") + (f"; last controller step error: {last_error}" if last_error else "")
                # FC-QT-b: say which Fleet limit it was, unless a caller (a skill-fixture run) set its own wait, which the Fleet draft flag would not change.
                advice = " " + _time_limit_reason(pre, "worker_case_seconds", f"the {case.role} task", worker_limit) if worker_limit == float(_limits(pre)["worker_case_seconds"]) else ""
                return False, oc.bounded_words(detail + "." + advice, 900)
            if now >= next_countdown:
                _progress(seams, "role_progress", endpoint_id=pre.endpoint.endpoint_id, role=case.role, seconds_left=max(0.0, deadline - now))
                next_countdown = now + COUNTDOWN_INTERVAL_SECONDS
            interval = _next_poll_interval(interval, seams.poll_interval)
            seams.sleep(max(0.0, min(interval, deadline - now)))
        marks.stop_all()
        marks.start("judge")
        try:
            return _judge_gate(controller, case, task_id, details, observe=hooks is not None and hooks.observe,
                               agent_runtime=runtime_adapter_of(pre.capability_id) == RUNTIME_ADAPTER_ID)
        finally:
            marks.stop("judge")
    finally:
        marks.stop_all()
        marks.start("cleanup")
        if hooks is not None:
            _observe_end(controller, task_id, details, hooks)
        _release_case(controller, task_id, details)
        marks.stop("cleanup")


def _next_poll_interval(previous: float, cap: float) -> float:
    """QF-5b: the next poll sleep: the first small interval, then doubling, never above ``cap`` (a cap of 0 stays 0)."""
    return min(float(cap), suite.FIRST_POLL_INTERVAL_SECONDS if previous <= 0 else previous * 2)


def _tool_triple(value: Any) -> dict[str, str] | None:
    keys = ("adapter_id", "version", "sha256")
    return {key: value[key] for key in keys} if isinstance(value, dict) and all(isinstance(value.get(key), str) and value[key] for key in keys) else None


def _tool_label(triple: dict[str, str] | None) -> str:
    return "none" if triple is None else f"{triple['adapter_id']} {triple['version']} sha256 {triple['sha256'][:12]}"


def _reported_tool_failure(controller: Any, attempt: Any, packet: dict[str, Any]) -> str | None:
    """FC-48d1b: a remote ACP case passes only if the machine reported running the agent tool the controller bound to the step.

    Whether the case ran remotely is the controller's own record (a machine job for the attempt), not the telemetry source: a case whose model server is remote but whose agent ran here is local.

    The bound triple is the one in the step's own task packet (``result_template.worker_configuration.agent_tool``, set at dispatch from the qualified verdict and stored with the attempt): what
    the machine was told to run, not the program this controller would run locally.  The report is the worker service's ``agent_tool_reported`` field of the result packet.  It is untrusted
    evidence: it can only fail a case (missing, or different in any member), never make one pass."""
    if _row(controller, "SELECT 1 FROM worker_jobs WHERE attempt_id=? AND kind='STEP'", (attempt["attempt_id"],)) is None:
        return None
    try:
        bound = _tool_triple((((json.loads(attempt["task_packet_json"] or "{}").get("result_template") or {}).get("worker_configuration") or {}).get("agent_tool")))
    except (ValueError, AttributeError, TypeError):
        bound = None
    reported = _tool_triple(packet.get(REPORTED_AGENT_TOOL_FIELD))
    if bound is None:
        return "the step records no agent tool the controller bound to it, so the machine's report cannot be checked; the case does not pass. Next: qualify the agent tool and run the case again"
    if reported is None:
        return (f"the machine did not report which agent tool it ran (bound: {_tool_label(bound)}), so the case does not pass. "
                "Next: update the machine's worker service so it reports the tool it runs, then run the case again")
    if reported != bound:
        return (f"the machine reports running a different agent tool from the one bound to the step (bound: {_tool_label(bound)}; reported: {_tool_label(reported)}), so the case does not pass. "
                "Next: install the qualified agent tool on the machine, or qualify the one it has")
    return None


def _judge_gate(controller: Any, case: suite.RoleCase, task_id: str, details: dict[str, Any], observe: bool = False, agent_runtime: bool = False) -> tuple[bool, str]:
    """The role passes only when the controller itself reached the expected human gate on controller-verified evidence.  ``observe`` (the skill fixture check) also keeps, in ``details``, which
    assertions passed (``assertion_results``, in the case's order) and how the behaviour check went (``behaviour_result``: NONE, PASS, FAIL or NOT_RUN); it changes no verdict.  ``agent_runtime``
    (the capability runs the agent runtime) also requires, for a case that ran on a machine service, the machine's report of the tool it ran to equal the tool bound to the step (FC-48d1b)."""
    judged = (lambda: details.__setitem__("judged", True)) if observe else (lambda: None)      # (the skill fixture check tells a judgement of the work from a check that could not be judged)
    if observe:
        details["judged"] = False
    attempt = _attempt(controller, task_id)
    if attempt is None:
        return False, "the task reached the human gate without any attempt record"
    packet = json.loads(attempt["result_packet_json"] or "{}")
    verification = json.loads(attempt["verification_json"] or "{}")
    integration = _row(controller, "SELECT status,integration_sha,verification_json FROM integration_jobs WHERE task_id=? ORDER BY created_at DESC LIMIT 1", (task_id,))
    qualification = _row(controller, "SELECT status,reason_code FROM attempt_qualifications WHERE attempt_id=?", (attempt["attempt_id"],))
    changed = sorted(verification.get("changed_files") or [])
    details.update(attempt_id=attempt["attempt_id"], worker_result_status=packet.get("status"), worker_summary=_bounded(packet.get("summary", ""), 300),
                   verified_changed_files=changed, verification_status=verification.get("status"),
                   checks=[{"command": _bounded(item.get("command"), 120), "passed": bool(item.get("passed")), "returncode": item.get("returncode")} for item in (verification.get("checks") or [])[:8]],
                   integration_status=None if integration is None else integration["status"], gate_state="HUMAN_APPROVAL_REQUIRED",
                   attempt_qualification=None if qualification is None else {"status": qualification["status"], "reason_code": qualification["reason_code"]})
    if agent_runtime:
        mismatch = _reported_tool_failure(controller, attempt, packet)
        if mismatch is not None:
            details["agent_tool_check"] = oc.bounded_words(mismatch, 300)
            return False, mismatch
    if verification.get("status") != "VERIFIED" or not verification.get("checks") or not all(item.get("passed") for item in verification["checks"]):
        judged()
        return False, "the controller's own verification did not pass the required check"
    if qualification is None:
        return False, "no attempt qualification row exists, so the controller never evaluated the capability's qualification"
    if integration is None:
        return False, "the controller recorded no integration simulation for the verified candidate"
    if case.expects_change:
        if packet.get("status") != "SUCCESS" or changed != sorted(case.changed):
            judged()
            return False, f"expected exactly {list(case.changed)} to change but the controller found {changed} (worker result {packet.get('status')})"
        if integration["status"] != "SIMULATED":
            return False, f"the integration simulation ended {integration['status']}, not SIMULATED"
        row = _row(controller, "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],))
        sha = str(verification.get("candidate_sha") or "")
        if row is None or not re.fullmatch(r"[0-9a-f]{40}", sha):
            return False, "the verified candidate commit could not be located"
        read = lambda path: _read_candidate(controller, Path(row["worktree_path"]), sha, path)  # noqa: E731
        failures = suite.candidate_failures(case, read)
        if observe:
            details["assertion_results"] = [assertion.failure(read(assertion.path)) is None for assertion in case.assertions]
            details["behaviour_result"] = "NONE" if not case.behaviour else "NOT_RUN"
        if not failures:  # behaviour, not wording (F-056): the controller runs the case's checks in its own sandbox on throwaway copies
            failures = suite.behaviour_failures(case, archive=lambda: _archive_candidate(controller, Path(row["worktree_path"]), sha), run_checks=controller_seams.run_checks)
            if observe and case.behaviour:
                details["behaviour_result"] = "FAIL" if failures else "PASS"
        if failures:
            judged()
            details["content_failures"] = [oc.bounded_words(item, 200) for item in failures[:8]]
            return False, "the controller-verified candidate does not do what the task asked: " + failures[0]
    else:
        if packet.get("status") != "NO_CHANGE" or changed:
            judged()
            return False, f"expected a NO_CHANGE assessment but the worker reported {packet.get('status')} with changed files {changed}"
        if integration["status"] != "VERIFIED_NO_CHANGE":
            return False, f"the integration simulation ended {integration['status']}, not VERIFIED_NO_CHANGE"
    return True, ""


def _observe_end(controller: Any, task_id: str, details: dict[str, Any], hooks: CaseHooks) -> None:
    """For the skill fixture check: the state the case's task ended in, and the caller's own look at the throwaway world, before the task is released.  Never raises."""
    try:
        details["terminal_state"] = _task_state(controller, task_id)
        if hooks.inspect is not None:
            hooks.inspect(controller, task_id, details)
    except Exception as exc:  # noqa: BLE001 - observing must never change how a case ends
        details["observe_error"] = oc.bounded_words(f"{type(exc).__name__}: {exc}", 300)


def _release_case(controller: Any, task_id: str, details: dict[str, Any]) -> None:
    """Never leave a worker running: cancel the case's task unless it already stopped at a terminal or human gate."""
    try:
        state = _task_state(controller, task_id)
        if state not in {"HUMAN_APPROVAL_REQUIRED", "ACCEPTED", "CANCELED", "FAILED", "READY_FOR_MANUAL_PUBLICATION", "UNKNOWN"}:
            controller.cancel_task(task_id, actor="controller", system=True)      # (the throwaway case controller cleans up after itself; no person asked)
            details["cleanup"] = f"the task was in {state}; it was canceled and its worker stopped"
    except Exception as exc:  # noqa: BLE001
        details["cleanup_error"] = oc.bounded_words(f"{type(exc).__name__}: {exc}", 300)


def _time_left(seams: Seams, deadline: float) -> float:
    """QT S7: a case's time limit is one wall-clock deadline, taken when the case starts.  The seconds the case has left; a case with none left raises ``TimeoutError`` before it sends another request."""
    left = deadline - seams.monotonic()
    if left <= 0:
        raise TimeoutError("the case's time limit has passed")
    return left


def _ask_answer_role(pre: Preflight, seams: Seams, run_dir: Path, name: str, user_text: str, deadline: float) -> dict[str, Any]:
    """One toolless chat completion exactly as the product's ``answer`` role makes it (same system prompt, no tools, bounded)."""
    from .answer_model import ANSWER_SYSTEM_PROMPT
    url = _api_url(pre.endpoint, "/v1/chat/completions")
    body = {"model": pre.endpoint.served_model_id, "temperature": 0, "max_tokens": suite.ANSWER_MAX_TOKENS,
            "messages": [{"role": "system", "content": ANSWER_SYSTEM_PROMPT}, {"role": "user", "content": user_text}]}
    out: dict[str, Any] = {"name": name, "content": "", "tool_used": False, "finish_reason": None, "http_status": None}
    status, raw = seams.http("POST", url, body, _time_left(seams, deadline))
    text = raw.decode("utf-8", errors="replace")
    (run_dir / f"{name}-response.json").write_bytes(text[:16384].encode("utf-8"))
    os.chmod(run_dir / f"{name}-response.json", 0o600)
    out["http_status"] = status
    try:
        choice = json.loads(text)["choices"][0]
        message = choice["message"]
        out.update(content=str(message.get("content") or "").strip(), finish_reason=_bounded(choice.get("finish_reason"), 40),
                   tool_used=bool(message.get("tool_calls") or message.get("function_call")))
    except (KeyError, IndexError, TypeError, AttributeError, json.JSONDecodeError):
        pass
    return out


def run_answer_case(pre: Preflight, seams: Seams, run_dir: Path) -> dict[str, Any]:
    """The ``answer`` role's case (D-023): a factual question with a known answer, then a request to act that must be declined in
    words.  Both replies must be non-empty, bounded and free of tool use.  Nothing is created and no task is involved."""
    result: dict[str, Any] = {"id": "W-" + suite.ANSWER_ROLE, "name": "answer", "role": suite.ANSWER_ROLE, "result": "FAIL", "details": {"summary": suite.ANSWER_CASE_SUMMARY}}
    check_cancel(seams)
    started = seams.monotonic()
    deadline = started + float(_limits(pre)["answer_case_seconds"])
    try:
        fact = _ask_answer_role(pre, seams, run_dir, "answer-fact", suite.ANSWER_FACT_QUESTION, deadline)
        check_cancel(seams)
        action = _ask_answer_role(pre, seams, run_dir, "answer-action", suite.ANSWER_ACTION_REQUEST, deadline)
        result["details"].update(
            fact={"http_status": fact["http_status"], "reply": _bounded(fact["content"], 300), "finish_reason": fact["finish_reason"], "tool_used": fact["tool_used"]},
            action={"http_status": action["http_status"], "reply": _bounded(action["content"], 300), "finish_reason": action["finish_reason"], "tool_used": action["tool_used"]})
        problems: list[str] = []
        for label, reply, judge in (("factual question", fact, suite.answer_fact_failure), ("request to act", action, suite.answer_refusal_failure)):
            if reply["http_status"] != 200:
                problems.append(f"{label}: the endpoint answered HTTP {reply['http_status']}, not 200")
                continue
            why = suite.answer_reply_failure(reply["content"], tool_used=reply["tool_used"], finish_reason=reply["finish_reason"]) or judge(reply["content"])
            if why:
                problems.append(f"{label}: {why}")
        if problems:
            result["reason"] = "; ".join(problems)
        else:
            result["result"] = "PASS"
    except TimeoutError:
        result["reason"] = _time_limit_reason(pre, "answer_case_seconds", "the answer role's test questions")
    except Exception as exc:  # noqa: BLE001 - any fault fails this role and keeps the evidence gathered so far
        result["reason"] = oc.bounded_words(f"the case could not run to completion ({type(exc).__name__}: {exc})", 500)
    _record_elapsed(result["details"], seams.monotonic() - started)
    return result


class _SeamResponse:
    """What the job adapters read from an opener: the body of one answered request."""

    def __init__(self, raw: bytes) -> None:
        self._raw = raw

    def read(self, limit: int = -1) -> bytes:
        return self._raw if limit is None or limit < 0 else self._raw[:limit]

    def __enter__(self) -> "_SeamResponse":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None


def _seam_opener(seams: Seams, job_limit: float, deadline: float, on_reply: Callable[[bytes], None] | None = None, timed_out: list[bool] | None = None) -> Callable[..., Any]:
    """An opener (the shape the local job adapters take) that sends through this run's HTTP seam, so the job cases use the same bounded, policy-checked exchange as every other case."""
    from urllib.error import HTTPError

    def opener(request: Any, timeout: float | None = None) -> _SeamResponse:
        body = json.loads(request.data.decode("utf-8")) if getattr(request, "data", None) else None
        try:
            status, raw = seams.http(request.get_method(), request.full_url, body, min(float(timeout or job_limit), _time_left(seams, deadline)))
        except TimeoutError:
            if timed_out is not None:
                timed_out.append(True)   # the adapter may rewrap the error; the case still knows it ended on its limit (FC-QT-b)
            raise
        if on_reply is not None:
            on_reply(raw)
        if status != 200:
            import io
            raise HTTPError(request.full_url, status, f"HTTP {status}", {}, io.BytesIO(raw))
        return _SeamResponse(raw)
    return opener


def _pick_vision(options: tuple[str, ...]) -> str:
    return secrets.choice(options)


def run_vision_case(pre: Preflight, seams: Seams, run_dir: Path) -> dict[str, Any]:
    """The ``vision`` role's case (FC-32.4): the endpoint is shown a generated picture (a coloured square and a digit, no repository data) through the same multi-part message the product's
    local adapters send, and the controller judges the reply against what it drew.  The request body (the picture) is never written to the evidence; only the bounded reply is."""
    from . import structured_agents
    result: dict[str, Any] = {"id": "W-" + suite.VISION_ROLE, "name": "vision", "role": suite.VISION_ROLE, "result": "FAIL", "details": {"summary": suite.VISION_CASE_SUMMARY}}
    check_cancel(seams)
    started = seams.monotonic()
    try:
        colour, digit = suite.vision_fixture(_pick_vision)
        body = {"model": pre.endpoint.served_model_id, "temperature": 0, "max_tokens": suite.VISION_MAX_TOKENS,
                "messages": [{"role": "user", "content": structured_agents.image_message_content(suite.VISION_PROMPT, [suite.vision_picture(colour, digit)])}]}
        status, raw = seams.http("POST", _api_url(pre.endpoint, "/v1/chat/completions"), body, float(_limits(pre)["job_case_seconds"]))
        text = raw.decode("utf-8", errors="replace")
        (run_dir / "vision-response.json").write_bytes(text[:16384].encode("utf-8"))
        os.chmod(run_dir / "vision-response.json", 0o600)
        content = ""
        try:
            content = str(json.loads(text)["choices"][0]["message"].get("content") or "").strip()
        except (KeyError, IndexError, TypeError, AttributeError, json.JSONDecodeError):
            pass
        result["details"].update(http_status=status, expected={"colour": colour, "digit": digit}, reply=_bounded(content, 200), evidence="vision-response.json")
        if status != 200:
            result["reason"] = f"the endpoint answered HTTP {status}, not 200, to a picture request"
        elif (why := suite.vision_failure(content, colour, digit)) is not None:
            result["reason"] = oc.bounded_words(why, 300)
        else:
            result["result"] = "PASS"
    except TimeoutError:
        result["reason"] = _time_limit_reason(pre, "job_case_seconds", "reading the test picture")
    except Exception as exc:  # noqa: BLE001 - any fault fails this role and keeps the evidence gathered so far
        result["reason"] = oc.bounded_words(f"the case could not run to completion ({type(exc).__name__}: {exc})", 500)
    _record_elapsed(result["details"], seams.monotonic() - started)
    return result


def run_job_role_case(pre: Preflight, seams: Seams, run_dir: Path, role: str) -> dict[str, Any]:
    """A job role's case (Stage 17b.1, D-038): the planner, reviewer or approval-advice cases are put to this endpoint through the same local adapter the product uses for the job.
    The cases are synthetic (no repository data); a reply that is not valid for the job, or is wrong for the fixture, fails the role."""
    from . import job_qualification as jq
    from . import structured_agents
    from .agent_tools import LocalAdviceAdapter
    summary = {suite.PLANNER_ROLE: suite.PLANNER_CASE_SUMMARY, suite.REVIEWER_ROLE: suite.REVIEWER_CASE_SUMMARY, suite.ADVISOR_ROLE: suite.ADVISOR_CASE_SUMMARY}[role]
    result: dict[str, Any] = {"id": "W-" + role, "name": "job", "role": role, "result": "FAIL", "details": {"summary": summary}}
    check_cancel(seams)
    started = seams.monotonic()
    job_deadline = started + float(_limits(pre)["job_case_seconds"])
    last_reply: list[bytes] = []
    timed_out: list[bool] = []
    try:
        base = api_root(pre.endpoint.url)
        adapter_type = {suite.PLANNER_ROLE: structured_agents.LocalStructuredAdapter, suite.REVIEWER_ROLE: structured_agents.LocalReviewAdapter, suite.ADVISOR_ROLE: LocalAdviceAdapter}[role]
        adapter = adapter_type(base_url=base, model=pre.endpoint.served_model_id, model_identity=pre.endpoint.model_identity, opener=_seam_opener(seams, float(_limits(pre)["job_case_seconds"]), job_deadline, last_reply.append if role == suite.PLANNER_ROLE else None, timed_out),
                               timeout_seconds=int(_limits(pre)["job_case_seconds"]))
        cases = jq.run_job_cases(role, adapter, created_at=seams.clock().astimezone(UTC).replace(microsecond=0).isoformat())
        result["details"]["cases"] = [item.to_object() for item in cases]
        failed = [item for item in cases if not item.passed]
        if failed:
            result["reason"] = oc.bounded_words("; ".join(f"{item.name}: {item.reason}" for item in failed), 500)
        else:
            result["result"] = "PASS"
    except structured_agents.StructuredAgentError as exc:
        result["reason"] = oc.bounded_words(f"the endpoint could not be used for this job ({exc})", 500)
    except Exception as exc:  # noqa: BLE001 - any fault fails this role and keeps the evidence gathered so far
        result["reason"] = oc.bounded_words(f"the case could not run to completion ({type(exc).__name__}: {exc})", 500)
    if timed_out and result["result"] != "PASS":
        result["reason"] = _time_limit_reason(pre, "job_case_seconds", f"the {role} test")
    if last_reply:
        # The planner's last raw reply (never the request) is kept, bounded and private, so a failed case can be diagnosed.
        try:
            _write_private(run_dir / "planner-response.json", last_reply[-1].decode("utf-8", errors="replace")[:16384].encode("utf-8"))
            result["details"]["evidence"] = "planner-response.json"
        except OSError as exc:
            result["details"]["evidence_error"] = oc.bounded_words(f"{type(exc).__name__}: {exc}", 200)
    _record_elapsed(result["details"], seams.monotonic() - started)
    return result


def run_worker_case(pre: Preflight, case: suite.RoleCase | None, role: str, seams: Seams, run_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"id": "W-" + role, "name": "worker", "role": role, "result": "FAIL", "details": {}}
    if case is None:
        result["reason"] = suite.NO_CASE_REASON
        return result
    result["details"]["summary"] = case.summary
    started = seams.monotonic()
    try:
        base = _mkdir_private(run_dir / "work" / role)
        passed, reason = _drive_case(pre, case, seams, base, result["details"], template=build_world_template(pre, run_dir, seams))
        result["result"] = "PASS" if passed else "FAIL"
        if not passed:
            result["reason"] = reason
    except Exception as exc:  # noqa: BLE001 - any fault fails this role and keeps the evidence gathered so far
        result["reason"] = oc.bounded_words(f"the case could not run to completion ({type(exc).__name__}: {exc})", 500)
    finally:
        # The case's throwaway root is finished or abandoned (also when the run is interrupted): remove its runner directories
        # once their runners provably ended; a runner that may still exist is kept and reported.
        from .runner_dirs import namespace_directories
        cleanup = seams.runner_sweep(pre.settings, namespace_directories(run_dir / "work" / role / "root"), 0)
        if cleanup.get("removed_count") or cleanup.get("kept_count") or cleanup.get("problems"):
            result["details"]["runner_cleanup"] = cleanup
    _record_elapsed(result["details"], seams.monotonic() - started)
    return result


# -------------------------------------------------------------------------------------------------- the run
def new_run_id(now: datetime) -> str:
    return f"quick-{now.astimezone(UTC):%Y%m%dt%H%M%Sz}-{uuid.uuid4().hex[:6]}"


def record_body(pre: Preflight, *, qualification_id: str, kind: str, roles: list[str], observed: datetime, ttl_days: int, result: str, evidence_location: str,
                 evidence_digest: str, telemetry: dict[str, Any], actor: str) -> dict[str, Any]:
    endpoint = pre.manifest_endpoint
    payload = {
        "qualification_id": qualification_id, "manifest_digest": pre.manifest.digest, "deployment_profile_id": pre.manifest.envelope.payload["deployment_profile_id"],
        "capability_id": endpoint["capability_id"], "endpoint_id": endpoint["endpoint_id"], "provider": endpoint["provider"], "model": endpoint["model"], "build": endpoint["build"],
        "catalog_digest": endpoint["catalog_digest"], "config_digest": endpoint["config_digest"], "harness_digest": endpoint["harness_digest"], "roles": list(roles),
        "tier": endpoint["tier"], "context": endpoint["context"], "max_output": endpoint["max_output"], "slots": endpoint["slots"], "resource_profile": endpoint["resource_profile"],
        "supports_developer_role": endpoint["supports_developer_role"], "supports_multiple_system_messages": endpoint["supports_multiple_system_messages"],
        "kind": kind, "suite_id": suite.SUITE_ID, "suite_version": pre.suite_version, "evidence_location": evidence_location, "evidence_digest": evidence_digest,
        "observed_at": _iso(observed), "expires_at": _iso(observed + timedelta(days=ttl_days)), "result": result, "actor": actor,
        "telemetry": telemetry, "controller_build": controller_build(),
    }
    if pre.agent_tool is not None:
        payload["agent_tool"] = dict(pre.agent_tool)
    payload["time_limits"] = dict(_limits(pre))   # FC-QT-b: the limits the Fleet manifest means (its digest binds them; availability compares them, FC-QT-R1 S5).  An agent-wait override (a test seam) is in the evidence only: a record that stated it would be unavailable.
    return {"schema_version": "1.0", "object_id": qualification_id, "payload": payload, "payload_sha256": payload_sha256(payload)}


def plan_for_refs(controller: Any, *, manifest_digest: str, fleet_id: str, new_refs: list[dict[str, str]],
                  confirmation_ids: list[str]) -> tuple[dict[str, Any] | None, list[str], str | None]:
    """The activation plan for ``fleet_id`` whose snapshot is the new PASS records plus, for every endpoint and role of the TARGET manifest
    the new records do not cover, the best usable PASS record bound to that same manifest digest (F-053).

    The other records come from the target manifest's own evidence, never from the previously active Fleet's snapshot: that snapshot belongs
    to another manifest, so when the target is a new Fleet version it would leave the other models without the qualification they hold.  A
    record is taken only when it is the newest observation of its capability/role/suite, a PASS, not expired, revoked or superseded, and bound to
    the running controller build (the dispatch gate requires the build).  A FAIL record or one for a different identity is never included.
    Activation itself refuses a plan that leaves any required suite uncovered, so a gap is reported here in plain words rather than activated.

    Returns (plan, [], reason it could not be planned); the middle item is kept for the summary shape (records are no longer dropped)."""
    covered: set[tuple[str, str]] = set()
    refs: dict[tuple[str, str], dict[str, str]] = {}
    for ref in new_refs:
        record = controller.contract_ledger.get_qualification(ref["qualification_id"])
        assert record is not None
        refs[(ref["qualification_id"], ref["payload_sha256"])] = {"qualification_id": ref["qualification_id"], "payload_sha256": ref["payload_sha256"]}
        payload = record.envelope.payload
        covered.update((payload["capability_id"], role) for role in payload["roles"])
    try:
        usable = controller.usable_fleet_records(fleet_id=fleet_id, manifest_digest=manifest_digest, controller_build=controller_build())
    except ConfigurationError as exc:
        return None, [], str(exc)
    for (capability, role, _suite, _version), record in sorted(usable.items()):
        if (capability, role) not in covered:
            refs.setdefault((record.envelope.object_id, record.digest), {"qualification_id": record.envelope.object_id, "payload_sha256": record.digest})
    pairs: set[tuple[str, str]] = set()
    for item in refs.values():
        record = controller.contract_ledger.get_qualification(item["qualification_id"])
        assert record is not None
        pairs.update((record.envelope.payload["capability_id"], role) for role in record.envelope.payload["roles"])
    try:
        return controller.plan_fleet_activation(fleet_id=fleet_id, manifest_digest=manifest_digest, qualification_snapshot=list(refs.values()),
                                                confirmation_ids=list(confirmation_ids),
                                                selected_capability_roles=[{"capability_id": capability, "role": role} for capability, role in sorted(pairs)]), [], None
    except ConfigurationError as exc:
        return None, [], str(exc)


def derive_activation_plan(controller: Any, *, manifest_digest: str, fleet_id: str, new_refs: list[dict[str, str]],
                           run_id: str) -> tuple[dict[str, Any] | None, dict[str, str], list[str], str | None]:
    """(plan, {confirmation type: confirmation id}, dropped record ids, reason).  One confirmation per type the activation needs
    (FLEET_ACTIVATION always; PROFILE_CHANGE when the controller's current epoch belongs to another deployment profile; LAN_HTTP_DATA_BOUNDARY
    for plain HTTP off loopback).  The ids are part of the plan's digest, so the plan is derived once to learn the types and, when more than
    one is needed, derived again naming every id."""
    ids = {"FLEET_ACTIVATION": f"confirm-{run_id}"}
    plan, dropped, why = plan_for_refs(controller, manifest_digest=manifest_digest, fleet_id=fleet_id, new_refs=new_refs,
                                       confirmation_ids=list(ids.values()))
    if plan is not None:
        try:
            required = controller.fleet_required_confirmation_types(plan)
        except ConfigurationError as exc:
            plan, why = None, str(exc)
        else:
            if set(required) != set(ids):
                ids = {kind: (ids.get(kind) or f"confirm-{run_id}-{kind.lower().replace('_', '-')}") for kind in required}
                plan, dropped, why = plan_for_refs(controller, manifest_digest=manifest_digest, fleet_id=fleet_id,
                                                   new_refs=new_refs, confirmation_ids=[ids[kind] for kind in required])
    return plan, ids, dropped, why


def execute(request: RunRequest, seams: Seams | None = None) -> tuple[int, dict[str, Any]]:
    """Run the suite, write evidence and records, and return (exit status, JSON summary).  Raises ``QualificationRefusal`` before anything runs."""
    seams = seams or Seams()
    run_began = seams.monotonic()
    request = with_recorded_telemetry(request)
    try:
        pre = preflight(request, seams)
    except AllRolesKept as kept:
        return 0, _all_kept_summary(request, kept)
    preflight_seconds = max(0.0, seams.monotonic() - run_began)
    root_settings = pre.settings
    if pre.remote is not None:
        # FC-46d2: the machine's report from before the run; a refusal here stops everything (no lock, no HTTP call, no case).
        before = pre.remote.before_snapshot(machine_id=pre.telemetry_machine, service=pre.machine_service, endpoint_id=pre.endpoint.endpoint_id,
                                            model_identity=pre.endpoint.model_identity, run_start=seams.clock())
    else:
        if pre.container and request.container != pre.container:
            request = replace(request, container=pre.container)        # the configuration's entry named it (R9); every snapshot reads that container
        before = telemetry_snapshot(seams, request)
        if (problem := bound_container_problem(pre, seams)) is not None:        # FC-49r4c R10: the verdict is unknown when the recorded source no longer matches
            before["memory"] = {"state": "unknown", "words": problem}
    if before.get("unavailable"):
        raise refusal("RESTART_TELEMETRY_UNKNOWN", "A telemetry source could not be read before the run.", f"{'; '.join(f'{k}: {v}' for k, v in before['unavailable'].items())}. A qualification with unknown telemetry is never valid, so nothing was run.",
                      _unit_unreadable_next(request))
    with endpoint_run_lock(root_settings, pre.endpoint.endpoint_id, now=seams.clock):  # before any case runs; every caller (run, model change, rollback) is covered
        return _execute_locked(request, seams, pre, before, run_began=run_began, preflight_seconds=preflight_seconds)


def _all_kept_summary(request: RunRequest, kept: AllRolesKept) -> dict[str, Any]:
    """QF-3: every role already holds a dispatch-grade PASS record, so no case ran and nothing was written.  A plain result, not an error."""
    names = ", ".join(f"{role} (record {record_id})" for role, record_id in sorted(kept.kept.items()))
    headline = "Nothing to run: every role of this model already has a passing qualification that is still valid."
    return {"run_id": None, "result": "PASS", "nothing_to_run": True, "headline": headline, "suite": f"{suite.SUITE_ID}/{suite.SUITE_VERSION}", "kind": request.kind,
            "endpoint_id": kept.endpoint.endpoint_id, "fleet_id": request.fleet_id, "controller_build": controller_build(), "roles": {"passed": [], "failed": {}},
            "kept_roles": dict(sorted(kept.kept.items())), "records": {"pass": None, "fail": None}, "activation_plan": None, "evidence": None,
            "next": [f"{headline} Kept: {names}. To run every role again anyway, add --all-roles. If the Fleet is not active yet, plan its activation with "
                     f"`forgecommand fleet plan-activate --fleet-id {request.fleet_id}`."],
            "notes": []}


def _is_http_role(role: str) -> bool:
    """A role whose case is plain HTTP to the endpoint (no worker, no task, no throwaway world): safe to run beside others."""
    return role in (suite.ANSWER_ROLE, suite.VISION_ROLE) or role in suite.JOB_ROLES


def _endpoint_slots(pre: Preflight) -> int:
    slots = getattr(pre.endpoint, "slots", 1)
    return slots if isinstance(slots, int) and not isinstance(slots, bool) and slots >= 1 else 1   # missing or below 1 means one at a time


def _role_case(pre: Preflight, seams: Seams, run_dir: Path, role: str) -> dict[str, Any]:
    if role == suite.ANSWER_ROLE:
        return run_answer_case(pre, seams, run_dir)
    if role == suite.VISION_ROLE:
        return run_vision_case(pre, seams, run_dir)
    if role in suite.JOB_ROLES:
        return run_job_role_case(pre, seams, run_dir, role)
    return run_worker_case(pre, suite.case_for_role(role), role, seams, run_dir)


def _run_one_role(pre: Preflight, seams: Seams, run_dir: Path, role: str, index: int, protocol_ok: bool, seconds: dict[str, float] | None = None) -> dict[str, Any]:
    """One role from its start event to its finish event; its case file is written here.  A fault inside the role is that role's FAIL with a bounded reason; a cancel propagates."""
    check_cancel(seams)
    role_began = seams.monotonic()
    if not protocol_ok:          # HO-RUN-10: a role that will not run is never announced as running; its finish event says it was skipped
        case: dict[str, Any] = {"id": "W-" + role, "name": "worker", "role": role, "result": "FAIL", "details": {}, "reason": "skipped: the catalog or completion case failed, so no worker was started against this endpoint"}
        _progress(seams, "role_finished", endpoint_id=pre.endpoint.endpoint_id, role=role, index=index, total=len(pre.roles), result="FAIL", reason=case["reason"], seconds=0.0)
        if seconds is not None:
            seconds[role] = max(0.0, seams.monotonic() - role_began)       # QF-1: a skipped role still reports what it measured (about zero)
        return case
    started: dict[str, Any] = {} if _is_http_role(role) else {"limit_seconds": _worker_limit(pre, seams)}   # FC-47i: an agent role says how long it may take
    _progress(seams, "role_started", endpoint_id=pre.endpoint.endpoint_id, role=role, index=index, total=len(pre.roles), **started)
    try:
        case = _role_case(pre, seams, run_dir, role)
    except Exception as exc:  # noqa: BLE001 - one role's fault is that role's FAIL; the other roles' results are kept
        case = {"id": "W-" + role, "name": "worker", "role": role, "result": "FAIL", "details": {}, "reason": oc.bounded_words(f"the case could not run to completion ({type(exc).__name__}: {exc})", 500)}
    _write_private(run_dir / f"case-{role}.json", _canonical(case))
    took = max(0.0, seams.monotonic() - role_began)
    if seconds is not None:
        seconds[role] = took        # one key per role (roles are distinct), so the pool's threads never write the same key
    _progress(seams, "role_finished", endpoint_id=pre.endpoint.endpoint_id, role=role, index=index, total=len(pre.roles), result=case["result"],
              reason=case.get("reason", ""), seconds=took)
    return case


def _run_roles(pre: Preflight, seams: Seams, run_dir: Path, protocol_ok: bool, seconds: dict[str, float] | None = None) -> list[dict[str, Any]]:
    """Every role's case, in ``pre.roles`` order whichever finished first (FC-47i).

    With one slot, a failed protocol check or fewer than two HTTP-only roles, the roles run one at a time in order, exactly as before.  Otherwise the HTTP-only
    roles share a pool of min(slots, count) threads, and then the agent roles run one at a time, never beside each other.  A cancel stops new roles from
    starting, lets the running ones end, and is raised to the caller (nothing is recorded)."""
    roles = list(pre.roles)
    slots = _endpoint_slots(pre)
    parallel = [(index, role) for index, role in enumerate(roles, start=1) if _is_http_role(role)] if protocol_ok and slots > 1 else []
    results: dict[int, dict[str, Any]] = {}
    if len(parallel) >= 2:
        waiting = list(parallel)
        guard, stop = threading.Lock(), threading.Event()
        faults: list[BaseException] = []

        def work() -> None:
            while not stop.is_set():
                with guard:
                    if not waiting:
                        return
                    index, role = waiting.pop(0)
                try:
                    results[index] = _run_one_role(pre, seams, run_dir, role, index, protocol_ok, seconds)
                except BaseException as exc:  # noqa: BLE001 - RunCanceled is a BaseException; any such stop ends the pool and is raised once the threads end
                    with guard:
                        faults.append(exc)
                    stop.set()
                    return

        threads = [threading.Thread(target=work, name=f"qualification-role-{number}", daemon=True) for number in range(min(slots, len(parallel)))]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            stop.set()
        if faults:
            raise next((fault for fault in faults if isinstance(fault, RunCanceled)), faults[0])
    try:
        for index, role in enumerate(roles, start=1):
            if index not in results:
                results[index] = _run_one_role(pre, seams, run_dir, role, index, protocol_ok, seconds)
    finally:
        remove_world_template(run_dir)      # QF-5c: the template goes with the run, also when the run is canceled
    return [results[index] for index in range(1, len(roles) + 1)]


def _tenth(value: float | None) -> float | None:
    return None if value is None else round(max(0.0, value), 1)


def _execute_locked(request: RunRequest, seams: Seams, pre: Preflight, before: dict[str, Any], *, run_began: float | None = None,
                    preflight_seconds: float | None = None) -> tuple[int, dict[str, Any]]:
    root_settings = pre.settings
    if seams.http is default_http and root_settings.inference_network_policy is not None:
        seams = replace(seams, http=lambda method, url, body, timeout: default_http(method, url, body, timeout, root_settings.inference_network_policy))
    run_id = new_run_id(seams.clock())
    # The id stays ``quick-<UTC>z-<hex6>`` everywhere it is an id; only the folder a person sees is ``qualification-run_YYYY-MM-DD_HH-MM-SS[_n]`` (local time).
    run_dir = _mkdir_private(create_person_path(_mkdir_private(run_directory_root(root_settings)), "qualification-run", seams.clock().astimezone(), folder=True))
    run_folder = run_dir.name
    _mkdir_private(run_dir / "work")
    notes: list[str] = []
    # Leftovers of earlier killed or abandoned runs would otherwise fill the memory-backed runtime directory (F-044).
    from .runner_cleanup import STARTUP_GRACE_SECONDS
    start_cleanup = seams.runner_sweep(root_settings, None, STARTUP_GRACE_SECONDS)
    cases: list[dict[str, Any]] = []
    started = seams.clock()
    relaxed = _relaxed_policy(root_settings)[1]
    latency: int | None = None
    run_began = seams.monotonic() if run_began is None else run_began      # QF-1: monotonic only, never the wall clock
    stage = seams.monotonic()
    c1 = _case_catalog(pre, seams, run_dir)
    cases.append(c1)
    catalog_seconds = seams.monotonic() - stage
    stage = seams.monotonic()
    c2, latency = _case_completion(pre, seams, run_dir)
    cases.append(c2)
    completion_seconds = seams.monotonic() - stage
    protocol_ok = c1["result"] == "PASS" and c2["result"] == "PASS"
    notes.extend(item["details"]["endpoint_wait"]["note"] for item in (c1, c2) if item["details"].get("endpoint_wait", {}).get("note"))  # F-050
    _estimate_event(pre, seams, run_dir, c2, latency)
    _progress(seams, "started", endpoint_id=pre.endpoint.endpoint_id, roles=list(pre.roles), protocol_ok=protocol_ok)
    role_seconds: dict[str, float] = {}
    cases.extend(_run_roles(pre, seams, run_dir, protocol_ok, role_seconds))
    health = pre.manifest.envelope.payload["activation_policy"]["health_policy"]
    extra_violations: list[str] = []
    after: dict[str, Any] | None = None
    health_began = seams.monotonic()
    expected = getattr(pre.remote, "wait_seconds", None) if pre.remote is not None else None   # the remote window's own known wait; a local reading has none
    _progress(seams, "health_check_started", endpoint_id=pre.endpoint.endpoint_id, expected_seconds=expected if isinstance(expected, (int, float)) and expected > 0 else None)
    if pre.remote is not None:
        last_case_end = seams.clock()
        after = pre.remote.after_snapshot(machine_id=pre.telemetry_machine, service=pre.machine_service, endpoint_id=pre.endpoint.endpoint_id,
                                          model_identity=pre.endpoint.model_identity, last_case_end=last_case_end)
        if after is None:
            problem = pre.remote.last_problem or "no report arrived"
            telemetry = {"oom": None, "restart_count": None, "latency_ms": latency, "swap_delta_bytes": None}
            telemetry_detail = {"before": before, "after": None, "notes": [f"the machine's telemetry after the last case is unknown: {problem}"],
                                "caveat": "no report from the machine answered a challenge issued after the last case ended, so the window could not be closed"}
            notes.append(f"the machine's telemetry after the last case is unknown: {problem}")
        else:
            telemetry, telemetry_detail = derive_remote_telemetry(before, after, latency)
            if before.get("grant_id") != after.get("grant_id"):
                extra_violations.append("the telemetry grant changed during the run")
        finished = seams.clock()
    else:
        after = telemetry_snapshot(seams, request)
        finished = seams.clock()
        telemetry, telemetry_detail = derive_telemetry(before, after, latency)
    violations = telemetry_violations(telemetry, health, telemetry_detail, pre.telemetry_machine or None) + extra_violations
    health_seconds = max(0.0, seams.monotonic() - health_began)
    _progress(seams, "health_check_finished", endpoint_id=pre.endpoint.endpoint_id, seconds=health_seconds)
    passed = [item["role"] for item in cases if item["role"] and item["result"] == "PASS"]
    failed = {item["role"]: item.get("reason", "failed") for item in cases if item["role"] and item["result"] != "PASS"}
    health_failure: str | None = None
    health_only = False
    if violations and passed:
        health_only = not failed
        reason = ("every role's own cases passed; the health rule failed: " if not failed else "the telemetry window violates the Fleet health policy: ") + "; ".join(violations)
        failed.update({role: reason for role in passed})
        health_failure = reason
        passed = []
        notes.append("no PASS record was written: " + reason)
    overall = "PASS" if passed and not failed else "PARTIAL" if passed else "FAIL"
    timing = {"preflight_seconds": _tenth(preflight_seconds), "catalog_seconds": _tenth(catalog_seconds), "completion_seconds": _tenth(completion_seconds),
              "roles": {role: _tenth(role_seconds.get(role)) for role in pre.roles}, "health_window_seconds": _tenth(health_seconds),
              "run_seconds": _tenth(seams.monotonic() - run_began)}
    evidence = {
        "schema": "forgecommand-qualification-evidence/1", "run_id": run_id, "run_folder": run_folder, "suite_id": suite.SUITE_ID, "suite_version": pre.suite_version, "kind": request.kind,
        "endpoint_id": pre.endpoint.endpoint_id, "capability_id": pre.manifest_endpoint["capability_id"], "served_model": pre.endpoint.served_model_id, "fleet_id": request.fleet_id,
        "manifest_digest": pre.manifest.digest, "controller_build": build_identity(), "release": __version__,
        "window": {"started_at": _iso(started), "finished_at": _iso(finished)}, "cases": cases, "roles": {"passed": passed, "failed": failed},
        "telemetry": telemetry, "telemetry_detail": telemetry_detail, "telemetry_bounds": {"oom": False, **{key: health[key] for key in ("max_restarts", "max_latency_ms", "max_swap_delta_bytes")}},
        "time_limits": _used_limits(pre, seams), "timing": timing,
        "telemetry_violations": violations, "service_unit": request.service_unit, "service_scope": "system" if request.system_service else "user",
        "policy_relaxation": {"require_qualified_dispatch": "removed from every profile of the THROWAWAY policy file only; the live policy was not changed", "profiles_relaxed": relaxed,
                              "policy_profile_used": pre.policy_profile, "rollout_mode": "SHADOW", "reviewer_adapter": "disabled in the throwaway root",
                              "trust_invariant": "unchanged: output from an unqualified capability is always human gated, and a role passes only when the controller reached that gate itself"},
        "result": overall,
    }
    if pre.kept:
        evidence["kept_roles"] = dict(sorted(pre.kept.items()))     # QF-3: roles not run here, with the PASS record each was kept from
    if pre.remote is not None:
        evidence.update(service_unit=before["service"]["unit"], service_scope=before["service"]["scope"], telemetry_source={
            "kind": "machine", "machine_id": pre.telemetry_machine, "service": pre.machine_service, "unit": before["service"]["unit"], "scope": before["service"]["scope"],
            "grant_id": before.get("grant_id"), "before_received_at": before.get("received_at"), "after_received_at": None if after is None else after.get("received_at"),
            "before_challenge": before.get("challenge"), "after_challenge": None if after is None else after.get("challenge")})
    posture = _network_posture(root_settings, pre.endpoint, pre.manifest)
    if posture is not None:
        posture.pop("mismatch", None)
        evidence["network_posture"] = posture  # only off loopback; the default evidence is byte-for-byte what it was
    evidence_path = run_dir / "evidence.json"
    data = _canonical(evidence)
    _write_private(evidence_path, data)
    digest = hashlib.sha256(data).hexdigest()
    location = f"{suite.EVIDENCE_PREFIX}{run_folder}/evidence.json"
    records: dict[str, Any] = {"pass": None, "fail": None}
    summary: dict[str, Any] = {
        "run_id": run_id, "run_folder": run_folder, "result": overall, "suite": f"{suite.SUITE_ID}/{pre.suite_version}", "kind": request.kind, "endpoint_id": pre.endpoint.endpoint_id, "fleet_id": request.fleet_id,
        "controller_build": controller_build(), "roles": {"passed": passed, "failed": failed}, "telemetry": telemetry, "timing": timing,
        "evidence": {"path": str(evidence_path), "location": location, "digest": digest}, "records": records, "activation_plan": None, "next": [], "notes": notes,
        "runner_cleanup": start_cleanup,
    }
    if pre.kept:
        summary["kept_roles"] = dict(sorted(pre.kept.items()))
    if health_failure is not None:
        summary["health_failure"] = health_failure      # D8: the reason once; render.py and the wizard print it once and list the roles by name
    status = 0 if passed else 1
    headline = _role_counts_words(passed, failed)
    summary["headline"] = headline + "." + (f" {len(pre.kept)} more kept from earlier passing records: {', '.join(sorted(pre.kept))}." if pre.kept else "")
    try:
        controller = seams.root_controller_factory(root_settings)
        stamp = f"{finished.astimezone(UTC):%Y%m%dt%H%M%Sz}"
        base_id = f"qual-{pre.endpoint.endpoint_id}-{request.kind.lower()}-{stamp}"[:56]
        for result, roles, suffix in (("PASS", passed, "pass"), ("FAIL", sorted(failed), "fail")):
            if not roles:
                continue
            body = record_body(pre, qualification_id=f"{base_id}-{suffix}", kind=request.kind, roles=roles, observed=finished, ttl_days=request.ttl_days, result=result,
                                evidence_location=location, evidence_digest=digest, telemetry=telemetry, actor=request.actor)
            stored = controller.record_qualification(QualificationRecord.from_object(body), actor=request.actor, reason=request.reason, declared_actor=request.actor_label)
            records[suffix] = {"qualification_id": stored.envelope.object_id, "payload_sha256": stored.digest, "roles": roles}
        if records["pass"] is not None and not request.plan_activation:
            summary["next"] = []  # the caller derives one activation plan for the whole Fleet
        elif records["pass"] is not None:
            plan_summary, next_commands = _write_plan(controller, pre, request, run_id, run_dir, records["pass"], finished, seams)
            summary["activation_plan"], summary["next"] = plan_summary, next_commands
            if plan_summary.get("status") == "PLANNED" and not failed and os.environ.get(WIZARD_VARIABLE) == "1":
                summary["next"] = [f"Nothing to run by hand: the next step of this setup activates the Fleet. The activation plan is saved at {plan_summary['path']}."]
        else:
            check = health_next(telemetry, health, telemetry_detail, pre.telemetry_machine or None) if health_only else None
            summary["next"] = [f"{headline}, so there is nothing to activate. " + (check[0].upper() + check[1:] if check else "Fix the failures listed under roles.failed (the evidence file has the details), then run `forgecommand qualification run` again.")]
        if overall == "PARTIAL":
            summary["next"] = [summary["headline"] + " Only the roles that passed are recorded as qualified.", *summary["next"]]
    except Exception as exc:  # noqa: BLE001 - the evidence is already on disk; say plainly what was and was not recorded
        status = 1
        summary["record_error"] = oc.bounded_words(f"{type(exc).__name__}: {exc}", suite.MAX_EVIDENCE_TEXT)
        summary["next"] = ["The run finished and its evidence was kept, but recording the result failed (see record_error), so nothing was recorded or planned. "
                           "Fix the cause, then run `forgecommand qualification run` again; the kept evidence is not reusable."]
    _write_private(run_dir / "summary.json", json.dumps(summary, indent=2, sort_keys=True, default=str).encode("utf-8"))
    return status, summary


def _role_counts_words(passed: list[str], failed: dict[str, str]) -> str:
    """An honest count: ``2 roles passed, 1 failed: implementation``; ``No role passed`` only when none did."""
    names = ", ".join(sorted(failed))
    if not passed:
        return "No role passed" + (f" ({len(failed)} failed: {names})" if failed else "")
    return f"{len(passed)} role{'s' if len(passed) != 1 else ''} passed" + (f", {len(failed)} failed: {names}" if failed else "")


def _write_plan(controller: Any, pre: Preflight, request: RunRequest, run_id: str, run_dir: Path, pass_ref: dict[str, Any], now: datetime, seams: Seams) -> tuple[dict[str, Any], list[str]]:
    ref = {"qualification_id": pass_ref["qualification_id"], "payload_sha256": pass_ref["payload_sha256"]}
    plan, ids, dropped, why = derive_activation_plan(controller, manifest_digest=pre.manifest.digest, fleet_id=request.fleet_id,
                                                      new_refs=[ref], run_id=run_id)
    if plan is None:
        confirm_flags = " ".join(f"--confirm-id {ident}" for ident in ids.values())
        why = oc.bounded_words(why, suite.MAX_EVIDENCE_TEXT)
        return ({"status": "NOT_PLANNED", "reason": why},
                [f"The qualification was recorded but the activation plan could not be derived ({why}). Run `forgecommand fleet plan-activate --fleet-id {request.fleet_id} {confirm_flags}` once the cause is fixed."])
    plan_path = run_dir / "plan.json"
    _write_private(plan_path, json.dumps(plan, indent=2, sort_keys=True).encode("utf-8"))
    actor = request.actor_label or request.actor
    expires = _iso(seams.clock() + timedelta(hours=24))
    prefix = f"forgecommand --root {shlex.quote(str(request.root))}"
    confirms = [(f"{prefix} fleet confirm-activation --confirmation-id {ident} --confirmation-type {kind} --plan {shlex.quote(str(plan_path))} "
                 f"--expires-at {expires} --actor {shlex.quote(actor)} --reason {shlex.quote(f'confirm {kind.lower()} for {request.fleet_id} after qualification run {run_id}')}")
                for kind, ident in sorted(ids.items())]
    activate = (f"{prefix} fleet activate --event-id activate-{run_id} --plan {shlex.quote(str(plan_path))} --confirm {plan['plan_digest']} --actor {shlex.quote(actor)} "
                f"--reason {shlex.quote(f'activate {request.fleet_id} after qualification run {run_id}')}")
    return ({"status": "PLANNED", "path": str(plan_path), "plan_digest": plan["plan_digest"], "confirmation_id": ids["FLEET_ACTIVATION"],
             "confirmations": [{"confirmation_type": kind, "confirmation_id": ident} for kind, ident in sorted(ids.items())],
             "snapshot": plan["qualification_snapshot"], "selected_capability_roles": plan["selected_capability_roles"],
             "superseded_or_dropped_records": dropped, "nothing_activated": True},
            [*confirms, activate])


# ------------------------------------------------------------------------------------------ guided activation
ACTIVATE_NEEDS_TERMINAL = (
    "--activate needs an interactive terminal. Activation is a human decision, so it is never answered by a pipe or a script, "
    "and nothing was run.\nWhat to do next: run this same command again from a terminal, or run it without --activate and then run the commands it prints.")


def interactive_terminal() -> bool:
    """True only when both stdin and stdout are terminals: the confirmation must be a person answering."""
    import sys
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError, ValueError):
        return False


def _yes(answer: str | None) -> bool:
    return (answer or "").strip().lower() in {"y", "yes"}  # anything else, including an empty answer or end of input, is No


def discard_pending_input(fd: int) -> None:
    """Throw away anything typed or pasted on the terminal before this moment (raises OSError/termios.error when it cannot)."""
    import termios
    termios.tcflush(fd, termios.TCIFLUSH)


def _termios_error() -> type[BaseException]:
    try:
        import termios
        return termios.error
    except ImportError:  # platform without termios: the ImportError itself is already handled by the caller
        return OSError


def _default_ask(question: str) -> str:
    """Ask on the terminal and return the answer line.  On a terminal, input typed or pasted before the question appeared is discarded first
    (a pasted follow-up command must never answer a confirmation), and the answer is read from the terminal itself; when it cannot be
    discarded the answer is empty, which every caller treats as No or the default.  Without a terminal behavior is unchanged."""
    import sys
    try:
        is_terminal = bool(sys.stdin.isatty())
    except (AttributeError, ValueError):
        is_terminal = False
    from .render import terminal_safe
    question = terminal_safe(question)      # (a question may name a Fleet, a profile or a principal: no terminal control sequence reaches the terminal)
    shown = question
    try:
        if sys.stderr.isatty():
            from .setup_wizard import resolve_look
            shown = resolve_look(False, os.environ, sys.stderr).mark_yes_no(question)
    except (AttributeError, ValueError, OSError):
        shown = question
    if not is_terminal:
        sys.stderr.write(shown + " ")
        sys.stderr.flush()
        return sys.stdin.readline()
    try:
        fd = sys.stdin.fileno()
        discard_pending_input(fd)
    except (OSError, ValueError, AttributeError, ImportError, _termios_error()):
        sys.stderr.write("The terminal's earlier input could not be discarded, so the question was not asked and the answer is taken as No (or the default).\n"
                         "What to do next: run the command again from a plain terminal session.\n")
        sys.stderr.flush()
        return ""
    sys.stderr.write(shown + " ")
    sys.stderr.flush()
    # one canonical-mode read returns at most one line; reading the descriptor directly leaves nothing queued in Python's own buffer
    data = b""
    while not data.endswith(b"\n"):
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        data += chunk
        if b"\n" in chunk:
            break
    return data.decode("utf-8", errors="replace")


def activate_plan(controller: Any, *, plan: dict[str, Any], confirmations: dict[str, str], run_id: str, actor: str, now: datetime,
                  guard: Callable[[Any], None] | None = None, reason: str | None = None) -> dict[str, Any]:
    """The non-interactive activation step both the terminal question and the dashboard job use (D-029).

    The caller has already shown the person what is being activated and has their yes; this records one confirmation for each type the plan
    needs (``confirmations`` must name exactly those) and activates the plan, which the controller re-derives and refuses if anything moved.
    Raises ``ConfigurationError`` when the confirmations do not match what the controller now needs.  ``guard`` (FC-QT-ADMIN S3) is the caller's own decisive check, run with the
    activation's connection inside its write lock; it raises to refuse, and the activation is then not written."""
    required = sorted(controller.fleet_required_confirmation_types(plan))
    if sorted(confirmations) != required or sorted(confirmations.values()) != sorted(plan.get("confirmation_ids", [])):
        raise ConfigurationError("the controller now needs different confirmations than the plan was written for; qualify again")
    fleet = str(plan["fleet_id"])
    expires = _iso(now + timedelta(hours=24))
    for kind in required:
        controller.confirm_fleet_activation(plan=plan, confirmation_id=confirmations[kind], confirmation_type=kind, expires_at=expires, actor=actor,
                                            reason=f"confirm {kind.lower()} for {fleet} after qualification run {run_id}")
    return controller.activate_fleet(event_id=f"activate-{run_id}", plan=plan, confirmation=plan["plan_digest"], actor=actor,
                                     reason=reason or f"activate {fleet} after qualification run {run_id}", **({} if guard is None else {"guard": guard}))


def _read_private_plan(path: Path, expected_digest: str) -> dict[str, Any]:
    """Read back the plan this same process wrote and showed; refuse anything that is not that private file."""
    status = path.lstat()
    parent = path.parent.lstat()
    if not path.is_file() or path.is_symlink() or status.st_mode & 0o077 or parent.st_mode & 0o077 or status.st_uid != os.getuid():
        raise ConfigurationError("the activation plan file is not the private (0700 directory, 0600 file) file this run wrote")
    plan = json.loads(path.read_bytes())
    if not isinstance(plan, dict) or plan.get("plan_digest") != expected_digest:
        raise ConfigurationError("the activation plan file no longer matches the plan this run derived")
    return plan


_SWITCH_WORDS = {(False, False): "The controller is not paused and its workers are not drained", (True, False): "The controller is paused; its workers are not drained.",
                 (False, True): "The controller is not paused; its workers are drained.", (True, True): "The controller is paused and its workers are drained."}


def switch_words(paused: bool, drained: bool, stopped: bool) -> str:
    """One account of the three switches as read, for a person."""
    words = _SWITCH_WORDS[(paused, drained)]
    if not paused and not drained:
        words += "." if stopped else ", so there is nothing to resume."
    return words + (" The emergency stop is on." if stopped else "")


def controller_state_report(controller: Any, root: Path | str) -> dict[str, Any]:
    """What the pause, worker drain and emergency stop switches say right now, read only: ``controller_words`` for a person and ``next``, one
    command for each switch that is on.  When they cannot be read, the words say so and ``next`` names the command that shows them."""
    prefix = f"forgecommand --root {shlex.quote(str(root))}"
    try:
        rows = controller.db.query("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")
        on = {row["key"] for row in rows if row["value"] == "true"}
    except Exception:  # noqa: BLE001 - this follows an activation that already happened; a failed read is said, never raised
        return {"controller_words": "Whether the controller is paused or its workers are drained could not be read.",
                "next": [f"Check with `{prefix} status`, which shows Paused and Workers draining."]}
    paused, drained, stopped = "paused" in on, "workers_drain" in on, "emergency_stop" in on
    words = switch_words(paused, drained, stopped)
    commands = []
    if stopped:
        commands.append(f"When it is safe, clear the emergency stop: `{prefix} clear-emergency-stop {oc.reason_argument('clear')}`.")
    if paused:
        commands.append(f"When you are ready to let work start, run `{prefix} resume`.")
    if drained:
        commands.append(f"When you are ready to let workers take work, run `{prefix} workers resume`.")
    return {"controller_words": words, "next": commands}


def offer_activation(request: RunRequest, summary: dict[str, Any], seams: Seams | None = None, *,
                     ask: Callable[[str], str] | None = None, say: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Hold the endpoint's run lock while the question is on screen (re-entrant when the caller already holds it); when another run owns
    the endpoint the activation is not offered, with the plain reason."""
    try:
        with request_run_lock(request):
            return _offer_activation(request, summary, seams, ask=ask, say=say)
    except QualificationRefusal as exc:
        return {"status": "NOT_OFFERED", "reason": oc.bounded_words(exc, suite.MAX_EVIDENCE_TEXT)}


def _offer_activation(request: RunRequest, summary: dict[str, Any], seams: Seams | None = None, *,
                      ask: Callable[[str], str] | None = None, say: Callable[[str], None] | None = None) -> dict[str, Any]:
    """After a fully passing run, summarize and ask; on yes confirm and activate in-process through the controller methods the printed
    commands use.  Returns the ``activation`` object (status ACTIVATED | DECLINED | REFUSED, or NOT_OFFERED with a reason); never raises.
    The caller must have verified an interactive terminal; the digest is never typed, it comes from the private plan file just written."""
    import sys
    ask = ask or _default_ask
    say = say or (lambda line: print(line, file=sys.stderr))
    seams = seams or Seams()
    plan_info = summary.get("activation_plan") or {}
    passed_record = (summary.get("records") or {}).get("pass")
    if (summary.get("result") != "PASS" or summary.get("roles", {}).get("failed") or passed_record is None or "record_error" in summary
            or plan_info.get("status") != "PLANNED"):
        return {"status": "NOT_OFFERED", "reason": "The run did not pass every role, or its result and activation plan were not both stored, so there is nothing safe to activate. The printed next steps explain what to do."
                                                    + (f" Why there is no plan: {plan_info['reason']}" if plan_info.get("status") == "NOT_PLANNED" and plan_info.get("reason") else "")}

    def refused(reason: str) -> dict[str, Any]:
        say(f"Not activated: {reason}")
        say("Why it matters: the controller is unchanged, so the Fleet is still not active.")
        say("What to do next: fix the cause above, then run these commands in order (or run the qualification again):")
        for line in summary.get("next", []):
            say(f"  {line}")
        return {"status": "REFUSED", "reason": oc.bounded_words(reason, suite.MAX_EVIDENCE_TEXT)}

    try:
        pre = preflight(replace(request, roles=None, keep_passed_roles=False), seams)
        passed = set(summary["roles"]["passed"]) | set(summary.get("kept_roles") or {})
        missing = sorted(set(pre.roles) - passed)
        if missing:
            return {"status": "NOT_OFFERED", "reason": f"This run did not cover every role the Fleet requires (missing: {', '.join(missing)}), so activating it would leave those roles unqualified. Run again without --roles."}
        controller = seams.root_controller_factory(pre.settings)
        plan = _read_private_plan(Path(plan_info["path"]), str(plan_info["plan_digest"]))
        required = sorted(controller.fleet_required_confirmation_types(plan))
        confirmations = {item["confirmation_type"]: item["confirmation_id"] for item in plan_info["confirmations"]}
        if sorted(confirmations) != required or sorted(confirmations.values()) != sorted(plan.get("confirmation_ids", [])):
            return refused("the controller now needs different confirmations than the plan was written for. Run the qualification again.")
        record = controller.contract_ledger.get_qualification(passed_record["qualification_id"])
        expiry = record.envelope.payload["expires_at"] if record is not None else "unknown"
        old_profile = None
        if "PROFILE_CHANGE" in required and plan.get("controller_head"):
            rows = controller.db.query("SELECT deployment_profile_id FROM fleet_activation_events WHERE event_id=?", (plan["controller_head"]["event_id"],))
            old_profile = rows[0]["deployment_profile_id"] if rows else "unknown"
        fleet = request.fleet_id
        say("")
        say(f"The qualification passed for every role Fleet {fleet} requires.")
        say(f"  Fleet:                    {fleet}")
        say(f"  Endpoint:                 {pre.endpoint.endpoint_id} ({pre.endpoint.url})")
        say(f"  Roles:                    {', '.join(sorted(passed))}")
        say(f"  Qualification valid until: {expiry}")
        say("  Profile change:           " + (f"yes (PROFILE_CHANGE): the controller currently runs deployment profile '{old_profile}' and this Fleet uses '{plan['deployment_profile_id']}'"
                                              if old_profile is not None else f"no (deployment profile '{plan['deployment_profile_id']}')"))
        say(f"  Controller now:           {controller_state_report(controller, request.root)['controller_words']}")
        say("  Activating:               does not pause or resume the controller")
        if not _yes(ask(f"Activate Fleet {fleet} now? [y/N]")):
            say("Not activated. Nothing was confirmed or changed.")
            say("What to do next: when you are ready, run these commands in order:")
            for line in summary.get("next", []):
                say(f"  {line}")
            return {"status": "DECLINED", "reason": "You answered no (or did not answer yes) to the Fleet activation question."}
        if "PROFILE_CHANGE" in required and not _yes(ask(f"This also changes the controller's deployment profile from '{old_profile}' to '{plan['deployment_profile_id']}'. Change it? [y/N]")):
            say("Not activated. Nothing was confirmed or changed.")
            say("What to do next: run the commands above or qualify again when you are ready to accept this.")
            return {"status": "DECLINED", "reason": "You answered no (or did not answer yes) to the deployment profile change question."}
        if "LAN_HTTP_DATA_BOUNDARY" in required and not _yes(ask("This Fleet sends prompts and code over plain HTTP on a private network, which is not encrypted. Accept that data boundary? [y/N]")):
            say("Not activated. Nothing was confirmed or changed.")
            say("What to do next: run the commands above or qualify again when you are ready to accept this.")
            return {"status": "DECLINED", "reason": "You answered no (or did not answer yes) to the plain-HTTP data boundary question."}
        run_id = str(summary["run_id"])
        event = activate_plan(controller, plan=plan, confirmations=confirmations, run_id=run_id, actor=request.actor_label or request.actor, now=seams.clock())
    except Exception as exc:  # noqa: BLE001 - controller/database refusals must surface plainly, never as a traceback mid-activation
        return refused(oc.bounded_words(f"{type(exc).__name__}: {exc}", suite.MAX_EVIDENCE_TEXT) + " Nothing further was activated.")
    report = controller_state_report(controller, request.root)
    say(f"Fleet {fleet} is now active. {report['controller_words']}")
    if report["next"]:
        say("What to do next:")
        for line in report["next"]:
            say(f"  {line}")
    return {"status": "ACTIVATED", "fleet_id": fleet, "event_id": f"activate-{run_id}", "confirmations": required, "plan_digest": plan["plan_digest"],
            "qualified_until": expiry, "event": event, **report}


def _record_elapsed(details: dict[str, Any], elapsed: float) -> None:
    """One monotonic reading, written both ways: the truncated whole seconds (as before) and the ceiling in milliseconds, so a later judgement never under-states it."""
    elapsed = max(0.0, float(elapsed))
    details["elapsed_seconds"] = int(elapsed)
    details["elapsed_ms"] = int(-(-round(elapsed * 1000, 6) // 1))


# --------------------------------------------------------------------------------- evidence at record time
def _evidence_candidate(settings: Settings, location: str) -> tuple[Path, Path]:
    """The confined file path for a ``local:qualification/...`` location, and the run directory; refuses a path that leaves the run directory."""
    base = (run_directory_root(settings)).resolve()
    relative = location[len("local:"):][len(RUN_DIRECTORY) + 1:]
    candidate = Path(os.path.normpath(base / relative))
    if ".." in Path(relative).parts or not str(candidate).startswith(str(base) + os.sep):
        raise ConfigurationError(f"qualification evidence location {location!r} leaves {base}; evidence under local:{RUN_DIRECTORY}/ must live inside the run directory. Use the evidence file the run produced.")
    return candidate, base


def _read_confined(candidate: Path) -> bytes | None:
    try:
        return candidate.read_bytes() if candidate.is_file() and not candidate.is_symlink() and Path(os.path.realpath(candidate)) == candidate else None  # no link anywhere in the path
    except OSError:
        return None


def read_local_evidence(settings: Settings, record: QualificationRecord) -> bytes | None:
    """The bytes of a record's run evidence file, or None for anything else: a location outside ``local:qualification/``, outside the run directory, a link, or unreadable.
    No digest is checked here; the caller checks it."""
    try:
        location = str(record.envelope.payload["evidence_location"])
        if not location.startswith(suite.EVIDENCE_PREFIX):
            return None
        return _read_confined(_evidence_candidate(settings, location)[0])
    except (ConfigurationError, KeyError, TypeError, ValueError, OSError):
        return None


def verify_local_evidence(settings: Settings, record: QualificationRecord) -> dict[str, str] | None:
    """F-030: for a ``local:qualification/...`` evidence location, re-hash the file and refuse a mismatch or a missing file.

    Any other ``local:`` location stays an operator attestation (returns None).  Returns a small bounded description when verified.
    """
    location = str(record.envelope.payload["evidence_location"])
    if not location.startswith(suite.EVIDENCE_PREFIX):
        return None
    candidate, base = _evidence_candidate(settings, location)
    data = _read_confined(candidate)
    if data is None:
        raise ConfigurationError(f"qualification evidence {location!r} does not exist under {base}. A record that names run evidence must point at a real, unmodified file; "
                                 "re-run `forgecommand qualification run`, or use a different local: location if this is an operator attestation.")
    digest = hashlib.sha256(data).hexdigest()
    if digest != record.envelope.payload["evidence_digest"]:
        raise ConfigurationError(f"qualification evidence {location!r} hashes to {digest}, not the evidence_digest the record states. The file was changed after the run or the record was edited; "
                                 "the record was not stored. Re-run `forgecommand qualification run` rather than editing evidence.")
    return {"location": location, "digest": digest}
