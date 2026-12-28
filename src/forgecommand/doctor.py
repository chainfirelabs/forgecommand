from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import operator_commands as oc, time_words
from .config import Settings
from .controller import Controller
from .database import CURRENT_SCHEMA_VERSION, read_only_connection, utc_now
from .errors import ConfigurationError
from .gitops import GitCoordinator
from .operator_state import doctor_item, rollup
from .policy_store import PolicyStoreError, policy_engine
from .repositories import RepositoryRegistry
from .scope import scope_narrowing_warnings
from .runtime.herdr import HerdrRuntime
from .runtime.omp import PANE_LAUNCH_FILES_FIX, missing_launch_items, pane_launch_files_problem
from .network import endpoint_healthy, netbird_available


DOCTOR_SCHEMA_VERSION = "1.0"
# The one CLI exit-code table (cli.py): 0 ok, 1 refused/unhealthy, 2 usage, 3 internal, 4 confirmation required.
# Any non-healthy report is "unhealthy" (1); the report's `status` field still says DEGRADED or BLOCKED.
DATABASE_MISSING_FIX = "No database exists at this root yet. Start the controller once (`forgecommand serve`, or the controller service you set up) to create it; if this is not the root you meant, pass --root."
EXIT_CODES = {"HEALTHY": 0, "DEGRADED": 1, "BLOCKED": 1, "INTERNAL_ERROR": 3}


@dataclass(frozen=True)
class Diagnostic:
    check_id: str
    status: str
    reason: str
    remediation: str | None = None
    evidence: dict[str, Any] | None = None

    def to_object(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "status": self.status,
            "reason": self.reason,
            "remediation": self.remediation,
            "timestamp": utc_now(),
            "evidence": self.evidence or {},
        }


def _check(
    check_id: str,
    operation: Callable[[], Diagnostic],
) -> Diagnostic:
    try:
        return operation()
    except Exception as exc:
        return Diagnostic(
            check_id, "INTERNAL_ERROR", f"check failed: {type(exc).__name__}",
            "Sensitive exception details are omitted here. Read the controller log with `journalctl --user -u forgecommand-workstation.service` (when it runs as the installed user service; "
            "in a container, `docker compose logs forgecommand` or `kubectl logs` for its pod; otherwise the terminal that runs `forgecommand serve`), and write a redacted diagnostic bundle to share with `forgecommand diagnose bundle --out diagnose-bundle.json`.",
        )


class _ReadOnlyDatabase:
    """The few database calls the doctor makes, over read-only connections that can never migrate or write."""

    def __init__(self, path: Path):
        self.path = path

    def query(self, sql: str, parameters: tuple = ()) -> list[Any]:
        with read_only_connection(self.path, expected_schema_version=None, verify_integrity=False) as connection:
            return list(connection.execute(sql, parameters))

    def integrity_check(self) -> str:
        result = str(self.query("PRAGMA integrity_check")[0][0])
        if result != "ok":
            raise ConfigurationError(f"SQLite integrity check failed: {result}")
        return result


class ReadOnlyDoctorContext:
    """Stands in for a Controller: configuration is loaded from files, the database is opened read-only.

    Constructing it never migrates, creates, or writes anything (F-025).  Live probes
    (the worker runtime, inference, network) still run: they observe, they do not change controller state.
    """

    def __init__(self, root: str | Path):
        self.settings = Settings.from_root(root)
        self.registry = RepositoryRegistry(self.settings.registry)
        self.policy_problem: str | None = None
        try:
            self.policy = policy_engine(self.settings)   # the controller's current version of the policies (Stage 17b.3a), not the file
        except PolicyStoreError as exc:    # an unreadable database is what doctor is for: report it, never fall back to the file
            self.policy, self.policy_problem = None, str(exc)
        self.git = GitCoordinator()
        self.herdr = HerdrRuntime(self.settings.herdr_session) if self.settings.legacy_pane_runtime_enabled else None   # the optional pane-based runtime (D-030)
        self.db = _ReadOnlyDatabase(Path(self.settings.database).expanduser().resolve())
        self.db_problem: str | None = None
        self.storage_problem: str | None = None
        self.storage_filesystem: str | None = None
        from . import config_seed
        try:
            config_seed.check_storage(self.settings.root, write_probe=False)      # read only: one statfs and one shared lock that is released
        except config_seed.UnsupportedStorage as exc:
            self.storage_problem = exc.describe(self.settings.root, packaged=False)
            self.storage_filesystem = exc.filesystem or exc.primitive
        if not self.db.path.is_file():
            self.db_problem = f"no controller database exists at {self.db.path}; doctor never creates one"
        else:
            try:
                observed = int(self.db.query("PRAGMA user_version")[0][0])
            except Exception as exc:  # unreadable file: report, do not guess
                self.db_problem = f"the controller database could not be read read-only ({type(exc).__name__})"
            else:
                if observed != CURRENT_SCHEMA_VERSION:
                    self.db_problem = f"the controller database is schema {observed} but this release expects {CURRENT_SCHEMA_VERSION}; doctor never upgrades it"

    def _metadata_flag(self, key: str) -> bool:
        return Controller._metadata_flag(self, key)

    def gc_candidates(self) -> dict[str, list[str]]:
        return Controller.gc_candidates(self)


def run_doctor_read_only(root: str | Path) -> dict[str, Any]:
    return run_doctor(ReadOnlyDoctorContext(root))


STORAGE_FIX = ("Put the controller's state folder on a local disk with ext4, XFS or Btrfs, and run the installer again with FORGECOMMAND_ROOT set to a folder there. "
               "To remove this install instead, run `forgecommand setup reset --plan`; it works on this storage.")
_GIB = 1_073_741_824


def _proc_number(path: Path, key: str) -> int | None:
    """One integer from a /proc file ("MemAvailable:   123 kB" or "compact_stall 7"); None when absent or unreadable."""
    try:
        with open(path, "rb") as handle:
            lines = handle.read(262144).decode("ascii", "replace").splitlines()
        for raw in lines:
            parts = raw.replace(":", " ").split()
            if len(parts) >= 2 and parts[0] == key:
                value = int(parts[1])
                return value * 1024 if len(parts) > 2 and parts[2].lower() == "kb" else value
    except (OSError, ValueError):
        return None
    return None


def _gpu_mapped_bytes(drm: Path) -> int | None:
    """Host memory the GPU driver reports as mapped for the GPU (``mem_info_gtt_used`` on each card); None when no driver reports it.

    A model server that pins its weights this way keeps them from being given back, yet the kernel's MemAvailable still counts the
    file-cache pages behind them as reclaimable.  The figure is a measure, not a promise: some of it may already be outside MemAvailable,
    so subtracting it can only understate the headroom (the safe direction)."""
    total, seen = 0, False
    try:
        cards = sorted(path for path in drm.glob("card[0-9]*") if path.is_dir())
    except OSError:
        return None
    for card in cards:
        try:
            value = int((card / "device" / "mem_info_gtt_used").read_bytes()[:64].decode("ascii").strip())
        except (OSError, ValueError):
            continue
        if value >= 0:
            total, seen = total + value, True
    return total if seen else None


def host_facts(root: str | Path, *, proc: str | Path = "/proc", drm: str | Path | None = None) -> dict[str, Any]:
    """Read-only host facts for the Status page (Stage 16c): free space of the state volume, host memory, and the runner directories.

    Nothing is changed and no file path is returned.  A fact that cannot be read is ``None`` with state ``UNKNOWN`` (never healthy);
    the thresholds are the doctor's (less than 1 GiB free disk) plus less than 1 GiB or 10 percent of host memory of real headroom.
    Headroom is MemAvailable minus the memory the GPU driver reports as mapped for the GPU, because a model server that pins its weights
    that way is counted as "available" by the kernel while none of it can be given back (F-057); ``headroom_note`` says so plainly when
    a server holds a noticeable amount.  ``available_bytes`` stays as the kernel reports it.
    The kernel's memory-compaction stall counter is shown when it exists: stalls starved the model server once (F-044)."""
    disk: dict[str, Any] = {"state": "UNKNOWN", "free_bytes": None, "total_bytes": None}
    try:
        usage = shutil.disk_usage(root)
        disk = {"state": "DEGRADED" if usage.free < _GIB else "HEALTHY", "free_bytes": usage.free, "total_bytes": usage.total}
    except OSError:
        pass
    base = Path(proc)
    drm_root = Path(drm) if drm is not None else (Path("/sys/class/drm") if str(proc) == "/proc" else base / "drm")
    available, total = _proc_number(base / "meminfo", "MemAvailable"), _proc_number(base / "meminfo", "MemTotal")
    mapped = _gpu_mapped_bytes(drm_root)
    headroom = None if available is None else max(0, available - (mapped or 0))
    memory: dict[str, Any] = {"state": "UNKNOWN", "available_bytes": available, "total_bytes": total,
                              "gpu_mapped_bytes": mapped, "headroom_bytes": headroom, "headroom_note": None}
    if headroom is not None and total:
        memory["state"] = "DEGRADED" if headroom < _GIB or headroom * 10 < total else "HEALTHY"
    if mapped is not None and mapped >= _GIB:
        memory["headroom_note"] = (f"A model server or other GPU program is holding about {mapped / _GIB:.1f} GiB of host memory mapped for the GPU. "
                                   "The kernel still counts part of that as available, so trust the headroom figure, not the available one.")
    stalls = _proc_number(base / "vmstat", "compact_stall")
    try:
        from .runner_cleanup import runner_usage
        from .config import Settings
        usage_view = runner_usage(Settings.from_root(root))
        runners: dict[str, Any] = {"state": "DEGRADED" if usage_view.degraded else "HEALTHY", **{key: value for key, value in usage_view.to_object().items() if key != "namespaces"}}
    except Exception:  # noqa: BLE001 - an unreadable runner directory is unknown, never healthy
        runners = {"state": "UNKNOWN", "bytes": None, "directory_count": None, "no_live_runner_count": None, "dead_count": None, "live_count": None, "unproven_count": None}
    return {"disk": disk, "memory": memory, "compaction_stalls_since_boot": stalls, "runner_directories": runners}


def swappiness_diagnostic(proc: str | Path = "/proc") -> Diagnostic:
    """The host's ``vm.swappiness``, as information only (R4-6): it never degrades or blocks the report.

    A high value lets the kernel swap a model server's memory out under pressure, which shows up as slow or stalled answers; the
    value is reported so a slow machine can be explained, not judged.  A missing or unreadable file is said plainly, still as
    information."""
    try:
        value = int((Path(proc) / "sys" / "vm" / "swappiness").read_bytes()[:32].decode("ascii").strip())
    except (OSError, ValueError, UnicodeDecodeError):
        return Diagnostic("host.swappiness", "HEALTHY", "information only: the host's vm.swappiness could not be read",
                          None, {"information_only": True, "swappiness": None})
    return Diagnostic("host.swappiness", "HEALTHY",
                      f"information only: the host's vm.swappiness is {value} (higher values let the kernel swap memory out sooner)",
                      None, {"information_only": True, "swappiness": value})


def api_listener_diagnostic(controller: Any, problem: str | None) -> Diagnostic:
    """Stage 15: informational facts about the token-authenticated listener (no token, hash, or secret)."""
    from .intents import OperatorTokens, api_listener_status, sign_in_methods
    listener = api_listener_status(controller.settings.database.parent)
    evidence: dict[str, Any] = {"enabled": listener["enabled"], "address": listener["address"], "allowed_origins": listener["allowed_origins"],
                                "active_read_tokens": None, "nearest_read_expiry": None}
    if not listener["enabled"]:
        if listener["stale"]:
            return Diagnostic("api.listener", "HEALTHY", "the authenticated listener is not running (an old record from a stopped controller was ignored)", None, evidence)
        return Diagnostic("api.listener", "HEALTHY", "the authenticated listener is not enabled", None, evidence)
    if listener.get("tls_problem"):
        return Diagnostic("api.listener", "DEGRADED", f"the authenticated listener at {listener['address']} is not serving, and nothing is served over plain HTTP in its place: {listener['tls_problem']}",
                          "Put the web-tls folder back from the old state directory (folder 0700, keys 0600), or remove web-tls/leaf.pem so a new certificate is issued, then restart the controller.",
                          evidence | {"tls": True, "tls_problem": listener["tls_problem"]})
    if listener.get("waiting_for_token"):
        return Diagnostic("api.listener", "DEGRADED",
                          f"the authenticated listener is enabled at {listener['address']} but is not listening yet: {oc.NO_SIGN_IN_FACT}",
                          f"Create an account and give it a way to sign in: {oc.account_create_command()}, then {oc.account_setup_code_command()}; or issue an access token: {oc.token_issue_command()}",
                          evidence | {"waiting_for_token": True})
    if problem:
        return Diagnostic("api.listener", "DEGRADED", f"the authenticated listener is enabled at {listener['address']}, but its tokens cannot be counted: {problem}",
                          "Fix the database first.", evidence)
    summary = OperatorTokens(controller.db).read_summary()
    evidence.update(active_read_tokens=summary["active_read_tokens"], nearest_read_expiry=summary["nearest_read_expiry"])
    origins = ", ".join(listener["allowed_origins"]) or "none (same-origin only)"
    if summary["active_read_tokens"] == 0 and sign_in_methods(controller.db).non_token:
        return Diagnostic("api.listener", "HEALTHY",
                          f"the authenticated listener is enabled at {listener['address']} (allowed origins: {origins}); no access token can read, but people can sign in on the page "
                          "(an account with a password or setup code, or a sign-in provider)", None, evidence)
    if summary["active_read_tokens"] == 0:
        return Diagnostic("api.listener", "DEGRADED",
                          f"the authenticated listener is enabled at {listener['address']} (allowed origins: {origins}) but no active token can read, so every request is refused",
                          f"Issue a reader token: {oc.token_issue_command()}", evidence)
    return Diagnostic("api.listener", "HEALTHY",
                      f"the authenticated listener is enabled at {listener['address']} (allowed origins: {origins}); {summary['active_read_tokens']} active read token(s), "
                      f"the first expires {_utc_minutes(summary['nearest_read_expiry'])}", None, evidence)


NO_MODEL_NEXT_STEP = oc.NO_MODEL_NEXT_STEP
FRESH_INSTALL_STEPS = ("Register a repository (example: forgecommand repo add ~/work/my-project; the folder must be a Git checkout), add a model (see the inference.primary check), "
                       "and issue a token for the dashboard (example: forgecommand token issue --principal alex --kind human --scope read --expires-in 30d).")


@dataclass(frozen=True)
class AgentToolReport:
    """FC-48e2: what the active Fleet's qualified agent tools and the configured agent tool source say, shared by `agent-tool status` and doctor."""
    fleet_present: bool
    fleet_note: str | None
    active: list[dict[str, Any]]
    diagnostic: Diagnostic
    source_version: str | None = None


def _candidate_passed(connection: Any, sha256: str) -> bool:
    """Whether a recorded qualification passed with the agent tool whose digest is ``sha256`` and has not expired.  Read-only; unreadable evidence is no."""
    now = datetime.now(timezone.utc)
    try:
        for row in connection.execute("SELECT payload_json FROM qualification_records"):
            payload = json.loads(str(row[0]))
            tool = payload.get("agent_tool")
            if payload.get("result") != "PASS" or not isinstance(tool, dict) or tool.get("sha256") != sha256:
                continue
            if datetime.fromisoformat(str(payload["expires_at"]).replace("Z", "+00:00")) > now:
                return True
    except Exception:  # noqa: BLE001 - unreadable evidence never says "qualified"
        return False
    return False


def agent_tool_report(connection: Any, settings: Any) -> AgentToolReport:
    """The one gathering of agent tool state: usable records of the active Fleet, their stored copies, and the configured source as a candidate.  Read-only."""
    from .doctor_prerequisites import agent_tool_state
    from .qualification_gate import (CONTROLLER_MACHINE, dispatch_capability_id, endpoint_machine, load_active_fleet, record_dispatch_grade, record_from_connection,
                                     runtime_adapter_of)
    from .build_identity import controller_build
    from .runtime.acp import agent_tool_identity
    from .runtime.agent_tool_store import AgentToolStore
    fleet, reason = load_active_fleet(connection)
    tools: dict[str, dict[str, str]] = {}
    machines: dict[str, set[str]] = {}   # FC-48f5: sha -> the machines whose usable records name it
    if fleet is not None:
        now = datetime.now(timezone.utc)
        for qualification_id, digest in fleet.snapshot.items():
            record = record_from_connection(connection, qualification_id, digest)
            if record is None:
                continue
            endpoint_id = str(record.envelope.payload["endpoint_id"])
            machine = endpoint_machine(settings, endpoint_id)
            adapter = runtime_adapter_of(dispatch_capability_id(settings, endpoint_id))
            # The stored copy is deliberately not judged here: a broken copy is shown below with its problem; every other dispatch refusal means the record is not counted.
            refusal = record_dispatch_grade(connection, record, fleet.manifest, now, controller_build=controller_build(), runtime_adapter=adapter,
                                           store_lookup=lambda _sha: None,
                                           on_worker=machine != CONTROLLER_MACHINE)
            if refusal is not None:
                continue
            tool = record.envelope.payload.get("agent_tool")
            if isinstance(tool, dict) and tool.get("sha256"):
                tools[str(tool["sha256"])] = {key: str(tool.get(key, "")) for key in ("adapter_id", "version", "sha256")}
                machines.setdefault(str(tool["sha256"]), set()).add(machine)
    store = AgentToolStore(settings.root)
    source_sha: str | None = None
    source_error: str | None = None
    source_version: str | None = None
    try:
        source_version, source_sha = agent_tool_identity(Path(settings.omp_executable))
    except Exception as exc:  # noqa: BLE001 - an unreadable source is reported, never treated as qualified
        source_error = f"{type(exc).__name__}: {str(exc)[:200]}"
    active: list[dict[str, Any]] = []
    worker_held: dict[str, list[str]] = {}
    for sha, tool in sorted(tools.items()):
        held_by = sorted(machines.get(sha, set()))
        if CONTROLLER_MACHINE not in held_by:
            # Only worker machines hold this tool: its bytes are theirs, so the controller's store is not asked about it.
            worker_held[sha] = held_by
            note = f"held by worker {', '.join(held_by)}; this controller does not judge a copy it does not hold"
            active.append({**tool, "short_sha256": sha[:12], "held_by": held_by, "copy_intact": None, "copy_problem": None, "note": note})
            continue
        try:
            store.lookup(sha)
            active.append({**tool, "short_sha256": sha[:12], "held_by": held_by, "copy_intact": True, "copy_problem": None})
        except Exception as exc:  # noqa: BLE001 - the store's own refusal is the reason shown
            active.append({**tool, "short_sha256": sha[:12], "held_by": held_by, "copy_intact": False, "copy_problem": str(exc)[:600]})
    controller_tools = [tool for sha, tool in tools.items() if sha not in worker_held]
    diagnostic = agent_tool_state(source_sha, controller_tools, store.lookup, source_error=source_error, worker_held=worker_held,
                                  passed_candidate=source_sha is not None and source_sha not in tools and _candidate_passed(connection, source_sha))
    return AgentToolReport(fleet is not None, reason if fleet is None else None, active, diagnostic, source_version)


def agent_tool_view(connection: Any, settings: Any, previous: Any = None) -> dict[str, Any]:
    """FC-48g1: the agent tool state the Admin card shows: active (the qualified tools), candidate (the configured source, available and not qualified) and previous.

    ``previous`` is the previous activation (``FleetLifecycle.previous_activation``) or the plain refusal text explaining why there is none.  The previous entries
    are evidence only: the tools its qualification records name, read as stored.  Read-only; any failure is an ``error`` in words and never a healthy answer.
    """
    from .qualification_gate import record_from_connection
    rollback = "forgecommand agent-tool rollback --plan"
    try:
        report = agent_tool_report(connection, settings)
        diagnostic = report.diagnostic
        evidence = diagnostic.evidence or {}
        sha = evidence.get("source_sha256")
        candidate: dict[str, Any] = {"status": diagnostic.status, "summary": diagnostic.reason, "next_step": diagnostic.remediation,
                                     "sha256": sha, "short_sha256": sha[:12] if sha else None, "version": report.source_version}
        entries: list[dict[str, str]] = []
        note: str | None = None
        if isinstance(previous, dict):
            seen: set[str] = set()
            for ref in previous.get("qualification_snapshot", []):
                record = record_from_connection(connection, str(ref["qualification_id"]), str(ref["payload_sha256"]))
                tool = None if record is None else record.envelope.payload.get("agent_tool")
                if isinstance(tool, dict) and tool.get("sha256") and str(tool["sha256"]) not in seen:
                    seen.add(str(tool["sha256"]))
                    entries.append({"short_sha256": str(tool["sha256"])[:12], "version": str(tool.get("version", "")), "adapter_id": str(tool.get("adapter_id", ""))})
            if not entries:
                note = "The previous activation names no agent tool, so there is nothing to show."
        else:
            note = str(previous) if previous else "There is no earlier activation to roll back to."
        return {"fleet_present": report.fleet_present, "fleet_note": report.fleet_note, "active": report.active, "candidate": candidate, "previous": entries,
                "previous_note": note, "rollback_command": rollback}
    except Exception as exc:  # noqa: BLE001 - unknown state is never reported as healthy
        return {"error": f"The agent tool state could not be read ({type(exc).__name__}), so nothing is claimed about it. Check the controller database and the agent tool file named in config/controller.json.",
                "fleet_present": False, "fleet_note": None, "active": [], "candidate": None, "previous": [], "previous_note": None, "rollback_command": rollback}


def _agent_tool_check(controller: Any, problem: str | None) -> Diagnostic:
    check_id = "agent_tool.candidate"
    if problem:
        return Diagnostic(check_id, "DEGRADED", "agent tool check skipped: " + problem, "Fix the database first; the agent tool state is read from it.", {"checked": False})
    try:
        with read_only_connection(Path(controller.settings.database), expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return agent_tool_report(connection, controller.settings).diagnostic
    except Exception as exc:  # noqa: BLE001 - unknown state is never HEALTHY
        return Diagnostic(check_id, "DEGRADED", f"agent tool check skipped: the state could not be read ({type(exc).__name__}), so nothing is claimed about it.",
                          "Check the controller database and the agent tool file named in config/controller.json, then run doctor again.", {"checked": False})


def planner_check(controller: Any, problem: str | None) -> Diagnostic | None:
    """A BLOCKED finding when no planner is assigned although the active Fleet holds a qualified planner role (the same check `status` uses); None otherwise."""
    if problem:
        return None
    from .agent_routing import planner_unassigned_words
    from .qualification_gate import planner_unassigned
    try:
        with read_only_connection(Path(controller.settings.database), expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            endpoints = planner_unassigned(connection, controller.settings)
    except Exception:  # noqa: BLE001 - an unreadable answer adds no finding; the database and agent tool checks report unreadable state
        return None
    if not endpoints:
        return None
    reason, command = planner_unassigned_words(endpoints)
    return Diagnostic("jobs.planner", "BLOCKED", reason, f"Run `{command}`, then `forgecommand jobs assign planner local-one`.", {"endpoints": endpoints})


def local_unit_checks(settings: Any, unit_reader: Callable[[str, bool], dict[str, Any]] | None = None) -> list[Diagnostic]:
    """11m2c1: one finding per configured endpoint whose telemetry source is a local unit with no container, read-only.  A unit that is a container client is BLOCKED
    (a qualification would fail its health rule); one that cannot be read is DEGRADED (unknown, never healthy); a readable plain unit is HEALTHY."""
    from .qualification_run import check_local_unit_sources
    try:
        findings = check_local_unit_sources(settings, [endpoint.endpoint_id for endpoint in settings.inference_endpoints], reader=unit_reader)
    except Exception as exc:  # noqa: BLE001 - unknown is never healthy
        return [Diagnostic("telemetry.local_units", "DEGRADED", f"the local model servers' units could not be checked ({type(exc).__name__}), so nothing is claimed about them",
                           "Run `forgecommand doctor` again; check that systemd is available on this machine.", {"checked": False})]
    checks: list[Diagnostic] = []
    for finding in findings:
        check_id = f"telemetry.local_unit.{finding.endpoint_id}"
        evidence = {"endpoint_id": finding.endpoint_id, "unit": finding.unit}
        if finding.status == "container_client":
            checks.append(Diagnostic(check_id, "BLOCKED", f"{finding.endpoint_id!r} is recorded as running from unit {finding.unit!r} with no container, but that unit only starts a container client (a foreground `docker run`)",
                                     f"Run `{finding.fix_command}` (it finds the container and asks you to confirm it); until then a qualification fails its health rule after every case has run.", evidence))
        elif finding.status == "unknown":
            checks.append(Diagnostic(check_id, "DEGRADED", f"unknown: unit {finding.unit!r} for {finding.endpoint_id!r} could not be read, so nothing is claimed about whether it runs a container ({finding.detail})",
                                     "Check that systemd is available and the unit exists (`systemctl status UNIT`), then run doctor again.", evidence))
        else:
            checks.append(Diagnostic(check_id, "HEALTHY", f"unit {finding.unit!r} for {finding.endpoint_id!r} runs the model server itself", None, evidence))
    return checks


def catalog_programs_diagnostic(policy_body: Any) -> Diagnostic:
    """DEGRADED, naming each stored catalog check whose program fails inspection now, with the fix (P8-04 b1a-1b; the words are the run-time refusal's).

    Scope (Sol repair S6): this inspects the programs on this controller host, so it speaks only for checks the controller runs itself; a check that runs on Kubernetes or an environment node
    is inspected where it runs and is not covered here."""
    from . import check_program_rules
    problems = check_program_rules.catalog_problems(policy_body)
    scope = " This checks the programs on this controller host only: checks that run on Kubernetes or on an environment node are inspected where they run, so this result does not cover them."
    if not problems:
        return Diagnostic("policy.check_programs", "HEALTHY", "every program in the check catalog is owned by root under /usr on this controller host (checks the controller runs itself)." + scope, None, {"refused": []})
    return Diagnostic(
        "policy.check_programs", "DEGRADED",
        f"{len(problems)} catalog check(s) will not run on this controller host, so full verification that needs them there fails closed: " + " ".join(words for _id, words in problems) + scope,
        "Set each listed check again with a program under /usr that root owns, or remove it, using the commands above; then run doctor again.",
        {"refused": [check_id for check_id, _words in problems]})


RETIRED_FLAG_NOTE = 'The profile "{profile}" still sets model_review_high. That setting no longer does anything. You can remove it.'


def retired_flag_diagnostics(policy_body: Any) -> list[Diagnostic]:
    """One informational note per policy or operating profile that still sets the retired review flag, under either name. HEALTHY, so it changes no result."""
    from .legacy_translation import neutral_flags
    from .profiles import CATALOG_KEY, RETIRED_REQUIREMENT_FLAGS
    if not isinstance(policy_body, dict):
        return []
    found: list[str] = []
    for profile_id, body in sorted((policy_body.get("profiles") or {}).items()):
        if isinstance(body, dict) and RETIRED_REQUIREMENT_FLAGS & set(neutral_flags(body)[0]):
            found.append(str(profile_id))
    for profile_id, entry in sorted((policy_body.get(CATALOG_KEY) or {}).items()):
        requirements = entry.get("requirements") if isinstance(entry, dict) else None
        if isinstance(requirements, dict) and RETIRED_REQUIREMENT_FLAGS & set(neutral_flags(requirements)[0]) and str(profile_id) not in found:
            found.append(str(profile_id))
    return [Diagnostic("policy.retired_flag", "HEALTHY", RETIRED_FLAG_NOTE.format(profile=name[:60]), None, {"profile": name[:60]}) for name in found]


def run_doctor(controller: Any, unit_reader: Callable[[str, bool], dict[str, Any]] | None = None) -> dict[str, Any]:
    checks: list[Diagnostic] = []
    problem = getattr(controller, "db_problem", None)
    storage_problem = getattr(controller, "storage_problem", None)
    if storage_problem:
        # An install on storage the controller cannot use: say so first, with the one action that helps; the repairs below (upgrade, create a folder) cannot work there.
        checks.append(Diagnostic(
            "storage.filesystem", "BLOCKED", storage_problem.removeprefix("forgecommand: ").removesuffix(" Nothing was changed."), STORAGE_FIX,
            {"filesystem": getattr(controller, "storage_filesystem", None), "read_only": True}))
    checks.append(_check("configuration.loaded", lambda: Diagnostic(
        "configuration.loaded", "HEALTHY", "controller configuration and registries loaded",
        evidence={
            "rollout_mode": controller.settings.rollout_mode,
            "repository_count": len(controller.registry.repositories),
            "policy_version": controller.policy.version if controller.policy is not None else "unknown",
        },
    )))
    policy_problem = getattr(controller, "policy_problem", None)
    if policy_problem:
        checks.append(Diagnostic("policy.readable", "BLOCKED", policy_problem, "Run `forgecommand upgrade plan` to see whether the database needs an upgrade, and `forgecommand diagnose bundle --out diagnose-bundle.json` to record what is wrong. "
        "If the database is damaged, restore a verified backup into a new root: `forgecommand restore plan --from BACKUP_PATH --into NEW_ROOT` (it prints a digest; `restore apply` takes it with --confirm).", {"read_only": True}))
    database_missing = bool(problem) and str(problem).startswith("no controller database exists")
    if problem:
        checks.append(Diagnostic("database.integrity", "BLOCKED", problem, DATABASE_MISSING_FIX if database_missing else
                                 "Run `forgecommand upgrade plan` (read-only; it prints a plan digest; `forgecommand upgrade apply` takes it with --confirm and backs up first).", {"read_only": True}))
    else:
        checks.append(_check("database.integrity", lambda: Diagnostic(
            "database.integrity", "HEALTHY", "SQLite integrity check passed",
            evidence={"result": controller.db.integrity_check()},
        )))

    def migration() -> Diagnostic:
        if problem:
            return Diagnostic("database.migration", "BLOCKED", problem, DATABASE_MISSING_FIX if database_missing else
                              "Run `forgecommand upgrade plan` (read-only; it prints a plan digest; `forgecommand upgrade apply` takes it with --confirm and backs up first).", {"expected_version": CURRENT_SCHEMA_VERSION, "read_only": True})
        version = int(controller.db.query("PRAGMA user_version")[0][0])
        status = "HEALTHY" if version == CURRENT_SCHEMA_VERSION else "BLOCKED"
        return Diagnostic(
            "database.migration", status,
            f"database schema version is {version}",
            None if status == "HEALTHY" else "Run `forgecommand upgrade plan` (read-only; it prints a plan digest; `forgecommand upgrade apply` takes it with --confirm and backs up first).",
            {"expected_version": CURRENT_SCHEMA_VERSION, "observed_version": version},
        )
    checks.append(_check("database.migration", migration))

    if not controller.registry.repositories:
        checks.append(Diagnostic("repositories.none", "HEALTHY", "No repository is registered yet. Nothing can be asked for until one is.", FRESH_INSTALL_STEPS, {"repository_count": 0}))
    for repository_id, repository in sorted(controller.registry.repositories.items()):
        def repository_check(repository_id=repository_id, repository=repository) -> Diagnostic:
            from .repositories import local_default_branch_problem
            problem = local_default_branch_problem(repository.local_checkout, repository.default_branch)
            if problem is not None:
                return Diagnostic(
                    f"repository.{repository_id}", "BLOCKED",
                    (f"registered checkout has no local branch {repository.default_branch!r}" if not controller.git.branch_exists(repository.local_checkout, repository.default_branch)
                     else f"another ref in the registered checkout has the name of its default branch {repository.default_branch!r}"), problem,
                    {"repository_id": repository_id, "local_checkout": str(repository.local_checkout),
                     "default_branch": repository.default_branch},
                )
            sha = controller.git.resolve_branch(repository.local_checkout, repository.default_branch)
            return Diagnostic(
                f"repository.{repository_id}", "HEALTHY", "repository and default ref are readable",
                evidence={
                    "repository_id": repository_id,
                    "local_checkout": str(repository.local_checkout),
                    "default_branch": repository.default_branch,
                    "head_sha": sha,
                },
            )
        checks.append(_check(f"repository.{repository_id}", repository_check))

    for name, path in (
        ("runtime.results", controller.settings.results_dir),
        ("runtime.worktrees", controller.settings.worktrees_dir),
        ("runtime.integration", controller.settings.integration_dir),
        ("runtime.database", controller.settings.database.parent),
    ):
        def path_check(name=name, path=path) -> Diagnostic:
            existing = path if path.exists() else path.parent
            writable = existing.exists() and os.access(existing, os.R_OK | os.W_OK | os.X_OK)
            return Diagnostic(
                name, "HEALTHY" if writable else "BLOCKED",
                "runtime path is accessible" if writable else "runtime path is not accessible",
                None if writable else f"Create {path} and grant the controller read/write access.",
                {"path": str(path)},
            )
        checks.append(_check(name, path_check))

    def scope_semantics_check() -> Diagnostic:
        """FR-30: scopes are path-segment aware now; report unfinished tasks whose scope meant more under the old rules."""
        if problem:
            return Diagnostic("scope.semantics", "HEALTHY", "no database to inspect; scope semantics were not checked", None, {"checked": False})
        import json as _json
        terminal = ("ACCEPTED", "FAILED", "CANCELED", "READY_FOR_MANUAL_PUBLICATION")
        rows = controller.db.query(
            f"SELECT task_id,repository_id,allowed_write_scope_json FROM tasks WHERE state NOT IN ({','.join('?' for _ in terminal)}) "
            "ORDER BY task_id LIMIT 500", terminal)
        tracked_by_repository: dict[str, tuple[str, ...] | None] = {}
        findings: list[dict[str, Any]] = []
        for row in rows:
            try:
                scopes = [item for item in _json.loads(row["allowed_write_scope_json"]) if isinstance(item, str)]
            except (TypeError, ValueError):
                continue
            repository_id = str(row["repository_id"])
            if repository_id not in tracked_by_repository:
                try:
                    repository = controller.registry.get(repository_id)
                    tracked_by_repository[repository_id] = controller.git.tracked_files(repository.local_checkout)
                except Exception:
                    tracked_by_repository[repository_id] = None
            for warning in scope_narrowing_warnings(scopes, tracked_by_repository[repository_id]):
                findings.append({"task_id": str(row["task_id"]), "repository_id": repository_id, **warning})
        exact = [item for item in findings if item["kind"] in {"NARROWED", "REFUSED_SHAPE"}]
        if exact:
            return Diagnostic("scope.semantics", "DEGRADED",
                              f"{len(exact)} unfinished task scope(s) now reach fewer files than before. A '*' stops at '/', and '..', absolute and backslash paths are refused.",
                              "Re-create the task with '**' (for example 'src/**') where subdirectories were intended; see the warning for each scope.",
                              {"warnings": findings[:50], "warning_count": len(findings)})
        return Diagnostic("scope.semantics", "HEALTHY", "Every unfinished task can still reach its files." if not findings else
                          "unfinished task scopes use '*'; repository files could not be listed to prove none lost reach (advisory)",
                          None, {"warnings": findings[:50], "warning_count": len(findings)})
    checks.append(_check("scope.semantics", scope_semantics_check))

    def disk_check() -> Diagnostic:
        usage = shutil.disk_usage(controller.settings.root)
        degraded = usage.free < 1_073_741_824
        return Diagnostic(
            "filesystem.disk_space", "DEGRADED" if degraded else "HEALTHY",
            "less than 1 GiB free" if degraded else "disk space is available",
            "Free disk space before dispatching workers." if degraded else None,
            {"free_bytes": usage.free, "total_bytes": usage.total},
        )
    checks.append(_check("filesystem.disk_space", disk_check))

    def runner_directories_check() -> Diagnostic:
        from .runner_cleanup import CLEAN_COMMAND, DOCTOR_BYTES_LIMIT, DOCTOR_LEFTOVER_LIMIT, runner_usage
        usage = runner_usage(controller.settings)
        leftovers = usage.dead + usage.unknown
        size = f"{usage.bytes / 1048576:.1f} MiB"
        summary = f"{usage.directories} worker runner directories use {size} ({usage.live} with a live worker, {leftovers} without)"
        # Other controllers' directories in the shared runtime directory stay in the evidence (F-084), not in this line: this controller cannot act on them, and `runners clean` removes only its own.
        if not usage.degraded:
            return Diagnostic("runtime.runner_directories", "HEALTHY", summary, None, usage.to_object())
        why = []
        if usage.bytes > DOCTOR_BYTES_LIMIT:
            why.append(f"more than {DOCTOR_BYTES_LIMIT // 1073741824} GiB")
        if leftovers > DOCTOR_LEFTOVER_LIMIT:
            why.append(f"more than {DOCTOR_LEFTOVER_LIMIT} leftovers")
        return Diagnostic(
            "runtime.runner_directories", "DEGRADED",
            f"{summary}: {' and '.join(why)}. These directories live in memory-backed storage, so leftovers take memory away from the model server and workers.",
            f"Run `{CLEAN_COMMAND}` (add --dry-run to preview). It removes only directories whose worker is proven gone and says what it kept and why; "
            "`forgecommand recover` does the same when the controller starts.",
            usage.to_object(),
        )
    checks.append(_check("runtime.runner_directories", runner_directories_check))

    def herdr_check() -> Diagnostic:
        health = controller.herdr.health()
        if not health.get("healthy"):
            return Diagnostic(
                "runtime.herdr", "BLOCKED", "named Herdr session is unavailable",
                "Start or restore the configured named Herdr session.",
                {"session": controller.settings.herdr_session},
            )
        snapshot = controller.herdr.snapshot()
        return Diagnostic(
            "runtime.herdr", "HEALTHY", "Herdr protocol is compatible",
            evidence={
                "session": controller.settings.herdr_session,
                "version": snapshot.version,
                "protocol": snapshot.protocol,
            },
        )
    if getattr(controller, "herdr", None) is not None:   # the pane-based runtime is optional and off by default: nothing is asked of it, or said about it, unless it is enabled
        checks.append(_check("runtime.herdr", herdr_check))

        def pane_launch_files_check() -> Diagnostic:
            # R21-PANE-NEUTRAL: the same list and test the pane dispatch uses; every missing item is named
            settings = controller.settings
            missing = missing_launch_items(Path(settings.omp_configuration_root), settings.legacy_pane_launch_files)
            if missing:
                return Diagnostic("runtime.pane_launch_files", "BLOCKED", pane_launch_files_problem(missing), PANE_LAUNCH_FILES_FIX, {"missing": missing})
            return Diagnostic("runtime.pane_launch_files", "HEALTHY", "every launch file the pane-based runtime lists is present")
        checks.append(_check("runtime.pane_launch_files", pane_launch_files_check))

    configured_omp = Path(controller.settings.omp_executable).expanduser()
    omp_path = (
        str(configured_omp)
        if configured_omp.is_file() and os.access(configured_omp, os.X_OK)
        else shutil.which(controller.settings.omp_executable)
    )
    checks.append(Diagnostic(
        "runtime.omp", "HEALTHY" if omp_path else "BLOCKED",
        "the agent tool's program is available" if omp_path else "the agent tool's program is unavailable",
        None if omp_path else "Install the agent tool, or give its program's full path with `forgecommand setup wizard`.",
        {"available": bool(omp_path), "configured_path": controller.settings.omp_executable},
    ))
    checks.append(_agent_tool_check(controller, problem))
    if (planner := planner_check(controller, problem)) is not None:
        checks.append(planner)
    checks.extend(local_unit_checks(controller.settings, unit_reader))
    primary_configured = getattr(controller.settings, "inference_primary_configured", True)
    primary = primary_configured and endpoint_healthy(
        controller.settings.inference_primary_url,
        expected_model_id=controller.settings.inference_primary_served_model_id,
        **controller.settings.network_policy_options(),
    )
    # The utility model is an optional extra: off unless it is turned on and given an address, and an unset one is not a problem.
    utility_wanted = bool(controller.settings.inference_utility_enabled and controller.settings.inference_utility_url)
    utility = (
        endpoint_healthy(controller.settings.inference_utility_url, **controller.settings.network_policy_options())
        if utility_wanted else None
    )
    utility_half_set = bool(controller.settings.inference_utility_enabled and not controller.settings.inference_utility_url)
    checks.extend((
        Diagnostic(
            "inference.primary", "HEALTHY" if primary else "DEGRADED" if not primary_configured else "BLOCKED",
            "primary inference endpoint is healthy" if primary else "No model is configured yet" if not primary_configured else "primary inference endpoint is unavailable",
            None if primary else NO_MODEL_NEXT_STEP if not primary_configured else "Restore the configured primary inference endpoint.",
            {"configured": False} if not primary_configured else {
                "healthy": primary,
                "configured_slots": controller.settings.inference_slots,
                "endpoint_id": controller.settings.inference_primary_endpoint_id,
                "harness": controller.settings.inference_primary_harness,
                "model_identity": controller.settings.inference_primary_model_identity,
                "expected_served_model_id": (
                    controller.settings.inference_primary_served_model_id
                ),
                "model_roles": list(controller.settings.inference_primary_model_roles),
                "context_capacity": controller.settings.inference_primary_context_capacity,
            },
        ),
        Diagnostic(
            "inference.utility",
            "HEALTHY" if utility is not False and not utility_half_set else "DEGRADED",
            (
                "the utility model is enabled but no address is set"
                if utility_half_set else
                "no utility model is configured (optional)"
                if utility is None and not controller.settings.inference_utility_url else
                "utility inference endpoint is disabled"
                if utility is None else
                "utility inference endpoint is healthy"
                if utility else
                "utility inference endpoint is unavailable"
            ),
            (
                "Run: forgecommand setup setting inference_utility_url --set URL with the utility model server's address, or forgecommand setup setting inference_utility_enabled --set false."
                if utility_half_set else
                "Restore the utility endpoint or explicitly disable it."
                if utility is False else None
            ),
            {"enabled": controller.settings.inference_utility_enabled, "healthy": utility, "configured": bool(controller.settings.inference_utility_url)},
        ),
    ))

    def trust_material(names: list[str]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
        """The out-of-date or unusable certificates behind these https endpoints, and those that renew soon, each as {endpoint, certificate, state}."""
        from urllib.parse import urlsplit
        policy = controller.settings.inference_network_policy
        wanted: list[tuple[str, str]] = []
        for endpoint in controller.settings.inference_endpoints:
            parts = urlsplit(endpoint.url)
            entry = None if policy is None or endpoint.endpoint_id not in names else policy.tls_entry(parts.hostname or "", parts.port)
            if entry is None:
                continue
            if entry.mode == "pinned":
                digest = entry.pin_sha256 or entry.ca_pem_sha256
                wanted += [(endpoint.endpoint_id, f"pin:{digest}")] if digest else []
            else:
                wanted += [(endpoint.endpoint_id, f"inference-client:{entry.machine_id}"), (endpoint.endpoint_id, "machine-ca")]
        if not wanted:
            return [], []
        try:
            from .certificates_cli import list_certificates
            rows = {row["id"]: row for row in list_certificates(controller.settings)["certificates"]}
        except Exception:      # a trust folder that cannot be listed is a finding, never a doctor crash
            return [{"endpoint": name, "certificate": "inference-trust", "state": "UNREADABLE"} for name in dict.fromkeys(name for name, _ in wanted)], []
        problems: list[dict[str, str]] = []
        soon: list[dict[str, str]] = []
        for name, identifier in wanted:
            row = rows.get(identifier)
            # A pin file that is absent is a problem (the endpoint cannot be verified); a machine certificate not issued yet is not (machine mode refuses to connect until it is).
            state = "MISSING" if row is None and identifier.startswith("pin:") else None if row is None else row["state"]
            found = {"endpoint": name, "certificate": identifier, "state": state}
            if state in {"MISSING", "EXPIRED", "UNREADABLE"}:
                problems.append(found)
            elif state == "RENEW SOON":
                soon.append(found)
        return problems, soon

    def trust_fix(problems: list[dict[str, str]]) -> str:
        steps = []
        for identifier in dict.fromkeys(row["certificate"] for row in problems):
            if identifier.startswith("pin:"):
                steps.append(f"for {identifier}: forgecommand certificates replace {identifier} --plan with one of --fingerprint (the sha256 shown on the server), --pem or --ca-pem (a file), "
                             "or --discover --accept-first-use (a plan changes nothing until you confirm it)")
            elif identifier.startswith("inference-client:"):
                steps.append(f"for {identifier}: forgecommand certificates renew {identifier} --plan (a plan changes nothing until you confirm it)")
            elif identifier == "machine-ca":
                steps.append("for machine-ca: check this machine's clock first; replacing the machine authority is not available yet")
            else:
                steps.append("restore the trust files under inference-trust/ in the controller's state folder, then run doctor again")
        return "Fix it, then run doctor again: " + "; ".join(steps) + "."

    def network_policy_check() -> Diagnostic:
        from urllib.parse import urlsplit
        from .inference_policy import is_loopback_host
        policy = controller.settings.inference_network_policy
        if policy is None:
            # No declared policy: loopback only. A settings object that nonetheless holds a refused or off-loopback server must still name it.
            refused = {name: reason for name, reason in reversed(controller.settings.disabled_endpoints)}
            for e in controller.settings.inference_endpoints:
                if not is_loopback_host(urlsplit(e.url).hostname):
                    refused.setdefault(e.endpoint_id, f"inference endpoint URL {e.endpoint_id} must be loopback HTTP")
            names = sorted(refused)
            rows = [{"name": name, "reason": refused[name]} for name in names]
            evidence = {"policy": None, "off_loopback_endpoints": [], "disabled_endpoints": rows, "disabled_endpoint_names": names}
            if names:
                return Diagnostic(
                    "inference.network_policy", "DEGRADED",
                    "model endpoint(s) disabled, nothing is sent to them: no inference_network_policy is declared, so only loopback is reachable; " + "; ".join(f"{n} ({refused[n]})" for n in names),
                    "Move the server to this host (loopback), or allow it with `forgecommand setup endpoint add ENDPOINT_ID --url ADDRESS --private-target ADDRESS` (the plan names the plain-HTTP statement or certificate pin it needs).", evidence,
                )
            return Diagnostic(
                "inference.network_policy", "HEALTHY",
                "inference traffic is limited to loopback: no inference_network_policy is declared, so no model server outside this host is reachable",
                None, evidence,
            )
        endpoints = controller.settings.inference_endpoints
        off_loopback = sorted(e.endpoint_id for e in endpoints if not is_loopback_host(urlsplit(e.url).hostname))

        def secure(endpoint: Any) -> bool:
            parts = urlsplit(endpoint.url)
            return parts.scheme == "https" and policy.tls_entry(parts.hostname or "", parts.port) is not None
        https_named = [name for name in off_loopback if secure(next(e for e in endpoints if e.endpoint_id == name))]
        insecure = [name for name in off_loopback if name not in https_named]
        # R3b: an https endpoint is verified only while the certificate this controller trusts for it is usable (read-only: the listing issues, renews and writes nothing).
        trust_problems, trust_renew_soon = trust_material(https_named)
        problem_endpoints = {row["endpoint"] for row in trust_problems}
        verified = [name for name in https_named if name not in problem_endpoints]
        # h05b1 records a primary URL and its pool endpoint under two names when they are the same URL; name one row per URL.
        url_of = {e.endpoint_id: e.url for e in endpoints}
        url_of.update({"inference_primary_url": controller.settings.inference_primary_url, "inference_utility_url": controller.settings.inference_utility_url})
        seen: set[str] = set()
        disabled: list[tuple[str, str]] = []
        for name, reason in controller.settings.disabled_endpoints:
            key = url_of.get(name) or reason
            if key in seen:
                continue
            seen.add(key)
            disabled.append((name, reason))
        evidence = {"policy": policy.to_body(), "off_loopback_endpoints": off_loopback, "verified_tls_endpoints": verified, "insecure_endpoints": insecure,
                    "disabled_endpoints": [{"name": name, "reason": reason} for name, reason in disabled],
                    "disabled_endpoint_names": sorted({name for name, _ in controller.settings.disabled_endpoints}),
                    "trust_problems": trust_problems, "trust_renew_soon": trust_renew_soon}
        if disabled:
            name = disabled[0][0] if len(disabled) == 1 else "ENDPOINT_ID"
            fix = (f"Either accept plain HTTP knowingly with `forgecommand setup endpoint add {name} --url ADDRESS --private-target ADDRESS "
                   "--plain-http-statement \"<a sentence saying you accept unencrypted traffic to this server>\"` (the traffic is unencrypted and the server is unauthenticated), "
                   f"or move the server to https:// and pin its certificate with `forgecommand setup endpoint add {name} --url https://ADDRESS:PORT/v1 --fingerprint SHA256` (or --pem, --ca-pem).")
            return Diagnostic(
                "inference.network_policy", "DEGRADED",
                "model endpoint(s) disabled, nothing is sent to them: " + "; ".join(f"{name} ({reason})" for name, reason in disabled) + ". " + policy.describe(),
                fix, evidence,
            )
        if insecure:
            return Diagnostic(
                "inference.network_policy", "DEGRADED",
                f"endpoint(s) {', '.join(insecure)} leave loopback over plain HTTP under insecure_network, so prompts and code cross the network unencrypted and the server is unauthenticated. " + policy.describe(),
                "Prefer https:// with a tls entry for the server's exact address and port; otherwise use a private link you trust (a WireGuard or cluster-internal network), "
                "declare only the exact model-server addresses, and remove inference_network_policy when every endpoint is local again.",
                evidence,
            )
        if trust_problems:
            say = "; ".join(f"{row['endpoint']}: {row['certificate']} is {'missing' if row['state'] == 'MISSING' else 'unreadable' if row['state'] == 'UNREADABLE' else 'expired'}"
                            if row["certificate"] != "inference-trust" else f"{row['endpoint']}: the trust files could not be read" for row in trust_problems)
            return Diagnostic(
                "inference.network_policy", "DEGRADED",
                f"endpoint(s) {', '.join(sorted({row['endpoint'] for row in trust_problems}))} use https://, but the certificate this controller trusts for them cannot be used ({say}), "
                "so the server's certificate cannot be verified and prompts and code are not safely protected. " + policy.describe(),
                trust_fix(trust_problems), evidence,
            )
        if verified:
            soon = f" Renew soon: {', '.join(sorted({row['certificate'] for row in trust_renew_soon}))}." if trust_renew_soon else ""
            return Diagnostic("inference.network_policy", "HEALTHY", f"endpoint(s) {', '.join(verified)} are off this host over https:// with the server's certificate verified.{soon} " + policy.describe(), None, evidence)
        return Diagnostic("inference.network_policy", "HEALTHY", "every configured endpoint is on loopback. " + policy.describe(), None, evidence)
    checks.append(_check("inference.network_policy", network_policy_check))

    # The job lists (planner, reviewer, approval recommender, answerer) are empty until an operator assigns them (D-038).  Say so, and which entries are not usable; informational, never a failure.
    try:
        from .connections import JOB_WORDS, JOBS, entries_of
        from .settings_store import SettingsStore
        record = SettingsStore(controller.db).current()
        empty = [JOB_WORDS[job].lower() for job in JOBS if not entries_of(record.assignments, job)] if record.readable else []
        if empty:
            checks.append(Diagnostic(
                "jobs.unassigned", "HEALTHY", f"No model is assigned to the {', '.join(empty)} job{'s' if len(empty) != 1 else ''}. Until one is, that work waits for a person (a request cannot be planned without a planner).",
                "Add a model connection and assign it: forgecommand models add, then (example: forgecommand jobs assign reviewer tool-one) (setup wizard guide, 'The jobs').", {"unassigned_jobs": empty},
            ))
    except Exception:  # noqa: BLE001 - informational only
        pass

    # The sign-in through an identity provider (FC-26), only when it is configured.  Read-only: the stored setting, the CA file's own checks and the newest provider sign-in time; the provider itself is not contacted.
    def sign_in_oidc_check() -> Diagnostic:
        from . import oidc as oidc_module
        from .settings_store import SettingsStore
        if problem:
            return Diagnostic("sign_in.oidc", "HEALTHY", "Sign-in through an identity provider was not checked because the database could not be read.", None, {"configured": None})

        class _Rows:        # the read-only database has no shared connection to reuse
            def __init__(self, database: Any) -> None:
                self._database = database

            def query(self, sql: str, parameters: tuple = (), *, connection: Any = None) -> list[Any]:
                return self._database.query(sql, parameters)
        record = SettingsStore(_Rows(controller.db)).current()
        config = record.oidc if record.readable else None
        if config is None:
            return Diagnostic("sign_in.oidc", "HEALTHY", "Sign-in through an identity provider is not set up (password and token sign-in are unaffected).", None, {"configured": False})
        rows = controller.db.query("SELECT MAX(last_sign_in_at) FROM oidc_identities WHERE issuer=?", (config["issuer"],))
        facts = oidc_module.doctor_facts(config, Path(controller.db.path).resolve().parent / oidc_module.OIDC_DIRECTORY, rows[0][0] if rows and rows[0][0] else None)
        last = facts["last_sign_in_at"]
        reason = (f"Sign-in through an identity provider at {facts['issuer_host']} is set up; certificate authority file: {facts['ca_file']}; the provider was not contacted; "
                  f"last provider sign-in: {last or 'none yet'}.")
        if facts["ca_problem"]:
            return Diagnostic("sign_in.oidc", "DEGRADED", reason + " " + facts["ca_problem"],
                              "Fix the certificate authority file (a regular file in the controller's oidc folder or under a system certificate folder, owned by root or the controller's user, not writable by others), "
                              "then run: forgecommand sign-in oidc test", facts)
        return Diagnostic("sign_in.oidc", "HEALTHY", reason, "To check the provider itself, run: forgecommand sign-in oidc test", facts)
    checks.append(_check("sign_in.oidc", sign_in_oidc_check))

    # A controller.json written before the tiers were renamed still works; say so in plain words (never a failure).
    legacy_tiers = sorted((endpoint.endpoint_id, endpoint.declared_tier) for endpoint in controller.settings.inference_endpoints if endpoint.declared_tier)
    if legacy_tiers:
        from .capabilities import normalize_tier
        from .setup_endpoint_add_roles import tier_command
        notes = "; ".join(f"endpoint {name}: tier '{old}' is the old name for '{normalize_tier(old)}'" for name, old in legacy_tiers)
        checks.append(Diagnostic(
            "config.tier_names", "HEALTHY",
            f"controller.json still uses old capability tier names, which keep working ({notes}). The tiers are basic, standard and advanced.",
            "Optional, nothing needs requalifying: " + "; ".join(tier_command(name, normalize_tier(old), str(controller.settings.root)) for name, old in legacy_tiers) + ".",
            {"endpoints": [{"endpoint_id": name, "declared_tier": old, "tier": normalize_tier(old)} for name, old in legacy_tiers]},
        ))

    netbird_required = sorted(
        item.repository_id for item in controller.registry.repositories.values()
        if item.network_requirement == "netbird"
    )
    if netbird_required:
        connected = netbird_available()
        checks.append(Diagnostic(
            "network.netbird", "HEALTHY" if connected else "BLOCKED",
            "required private network is available" if connected else "required private network is unavailable",
            None if connected else "Connect NetBird before dispatching affected repositories.",
            {"required_by": netbird_required, "connected": connected},
        ))

    def cluster_network_check() -> Diagnostic:
        if problem:
            return Diagnostic("inference.cluster_network", "DEGRADED", "cluster model-server connections cannot be checked: " + problem, "Fix the database first.", {})
        from . import certificates_cli as cc
        from .certificates_cli import certificate_row, cluster_tls_facts
        try:
            facts = cluster_tls_facts(controller.db)
        except Exception as exc:  # noqa: BLE001 - an unreadable cluster list is a finding, never a traceback
            return Diagnostic("inference.cluster_network", "DEGRADED", f"the cluster configurations could not be read ({type(exc).__name__}); their network settings were not checked", "Fix the database first.", {})
        moment = datetime.now(timezone.utc)
        findings: list[str] = []
        for cluster in facts:
            if cluster["plain"]:
                findings.append(f"cluster {cluster['cluster']} reaches its model server(s) {', '.join(cluster['plain'])} over plain http: prompts and code cross the cluster network unencrypted, and the server is unauthenticated")
            for pin in cluster["pins"]:
                row = certificate_row("cluster-pin", "", None, pin["pem"], None, moment)
                if row["state"] in {"RENEW SOON", "EXPIRED", "UNREADABLE"}:
                    findings.append(f"cluster {cluster['cluster']} (configuration version {cluster['version']}) pins certificate {pin['sha256'][:16]} which is {row['state']}")
        if not findings:
            return Diagnostic("inference.cluster_network", "HEALTHY", f"{len(facts)} cluster(s): every model-server endpoint is pinned over https with a certificate that is not near its end" if facts else "no cluster is added", None, {"clusters": len(facts)})
        steps = []
        if any(cluster["plain"] for cluster in facts):
            steps.append("pin each plain endpoint's certificate (for example forgecommand certificates cluster-pin CLUSTER_ID --endpoint ADDRESS:PORT --pem FILE --plan; it makes a new configuration version, and insecure_network becomes false once every endpoint has tls), then run forgecommand cluster check")
        if any("pins certificate" in item for item in findings):
            for name in sorted({item["cluster"] for item in facts for pin in item["pins"] if certificate_row("cluster-pin", "", None, pin["pem"], None, moment)["state"] in {"RENEW SOON", "EXPIRED", "UNREADABLE"}}):
                steps.append(cc.cluster_fix(name))
        return Diagnostic("inference.cluster_network", "DEGRADED", "; ".join(findings) + ".", "To fix it: " + "; and ".join(steps) + ".", {"clusters": len(facts)})
    checks.append(_check("inference.cluster_network", cluster_network_check))

    def switches_check() -> Diagnostic:
        if problem:
            return Diagnostic("controller.switches", "DEGRADED", "controller switches cannot be read: " + problem, "Fix the database first.", {})
        switches = {
            "paused": controller._metadata_flag("paused"),
            "workers_drain": controller._metadata_flag("workers_drain"),
            "emergency_stop": controller._metadata_flag("emergency_stop"),
        }
        active_switches = sorted(name for name, enabled in switches.items() if enabled)
        return Diagnostic(
            "controller.switches", "DEGRADED" if active_switches else "HEALTHY",
            "controller dispatch is intentionally restricted" if active_switches else "controller switches permit normal scheduling",
            "Review and explicitly clear intentional switches when appropriate." if active_switches else None,
            switches,
        )
    checks.append(_check("controller.switches", switches_check))

    def suite_version_check() -> Diagnostic | None:
        # F-075: an active Fleet on an older, still supported qualification suite is a plain note, never a warning; no check is listed when there is nothing to say
        if problem:
            return None
        from .qualification_gate import active_fleet_suite_note
        with read_only_connection(Path(controller.settings.database), expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            note = active_fleet_suite_note(connection)
        return None if note is None else Diagnostic("fleet.suite_version", "HEALTHY", "Note: " + note, None, {"note": True})
    try:
        suite_check = suite_version_check()
    except Exception:  # noqa: BLE001 - a note that cannot be read is simply not shown
        suite_check = None
    if suite_check is not None:
        checks.append(suite_check)
    def sandbox_check() -> Diagnostic:
        from . import verification
        state = verification.describe_check_path()
        path, detail, fallback = state["path"], state["sandbox"], state["job_fallback"]
        evidence = {"available": state["available"], "path": path, "detail": detail, "job_fallback": fallback}
        if path == verification.PATH_IN_PROCESS:
            return Diagnostic(
                "sandbox.controller_checks", "HEALTHY",
                f"controller-owned required checks can run in the {verification.SANDBOX_TOOL} sandbox (path: in-process sandbox)"
                + ("; the Kubernetes Job fallback is configured but unused" if fallback.get("configured") else ""),
                None, evidence)
        if path == verification.PATH_JOB:
            return Diagnostic(
                "sandbox.controller_checks", "HEALTHY",
                f"controller-owned required checks run as short-lived Kubernetes Jobs (path: Job fallback) because the in-process sandbox cannot start here: {detail}",
                "Checks need no action. The Job fallback copies the worktree without its Git metadata, so a check that runs Git commands needs the in-process sandbox (see the Kubernetes guide). "
                "The same limit stops the agent program starting in the pod, so implementation work cannot run here; to allow it, run the Kubernetes setup again and choose pod-profile at the check isolation question (it needs Kubernetes 1.33 or newer and the check profile on every node).",
                evidence)
        if fallback.get("configured"):
            reason = (f"controller-owned required checks are unavailable and will fail closed (path: unavailable): the in-process sandbox cannot start ({detail}) "
                      f"and the Job fallback is not usable: {fallback.get('detail')}")
            remediation = ("Fix the Job fallback: run forgecommand setup wizard in the pod; its check step hands you to forgecommand setup kubernetes on your machine, which "
                           "reapplies the check-isolation answer (job) so the controller's service account has the namespace-scoped Role for Jobs. If egress is restricted, allow the "
                           "Kubernetes API in networkPolicy.egress. Only for a release that setup did not make: helm upgrade <release> <chart> --reuse-values "
                           "--set verification.jobFallback.enabled=true. Then run doctor again; a task stopped with \"Checks could not run\" is then ready for Retry. Checks are never run without isolation.")
        else:
            reason = f"controller-owned required checks are unavailable and will fail closed (path: unavailable): {detail}"
            from .workstation_setup import container_mode, kubernetes_mode
            if kubernetes_mode():
                remediation = ("This is the Kubernetes install: the pod cannot change how checks run. On your own machine run forgecommand setup kubernetes and answer the check-isolation question "
                               "(pod-profile on a cluster that supports user-namespace pods, otherwise job); inside the pod, forgecommand setup wizard hands you to it. Only for a release that setup did not make: "
                               "helm upgrade <release> <chart> --reuse-values --set verification.jobFallback.enabled=true. ")
            elif container_mode():
                remediation = ("This is the Docker or Compose install: add the check-sandbox overlay with `sh deploy/compose/settings.sh plan --overlay check-sandbox`, then "
                               "`sh deploy/compose/settings.sh apply --confirm <digest from the plan> --overlay check-sandbox`, then `docker compose up -d` (the seccomp and AppArmor profiles are in deploy/security; "
                               "docs/guides/install-container.md, Let the checks run their sandbox). ")
            else:
                remediation = (f"This is a host install: install {verification.SANDBOX_TOOL} and util-linux if they are missing, and allow unprivileged user namespaces for {verification.SANDBOX_TOOL} (on Ubuntu hosts that restrict them, "
                               "add an AppArmor profile for /usr/bin/bwrap, with the steps in docs/guides/install.md, Allow the check sandbox on Ubuntu; on Fedora check that `sysctl user.max_user_namespaces` is above 0). ")
            remediation += ("Then run doctor again. Until then a task whose checks cannot run stops as BLOCKED (\"Checks could not run\"), never as a failed check; after the fix, choose Retry. "
                            "Checks are never run without the sandbox.")
        return Diagnostic("sandbox.controller_checks", "DEGRADED", reason, remediation, evidence)
    checks.append(_check("sandbox.controller_checks", sandbox_check))

    checks.append(_check("policy.check_programs", lambda: catalog_programs_diagnostic(getattr(controller, "policy_body", None))))
    checks.extend(retired_flag_diagnostics(getattr(controller, "policy_body", None)))

    def worker_network_check() -> Diagnostic:
        from .runtime.acp import RELAY_PYTHON
        from .runtime.inference_relay import __file__ as relay_script
        mode = controller.settings.omp_execution_network
        if mode == "host":
            return Diagnostic(
                "sandbox.worker_network", "DEGRADED",
                'workers share the host network (omp_execution.network is "host"), so a worker can reach the controller\'s own loopback API and anything else this machine can reach',
                'Remove omp_execution.network or set it to "isolated" so each worker can reach only its configured inference endpoint.',
                {"network": mode},
            )
        from .verification import SANDBOX_TOOL, probe_check_sandbox
        available, detail = probe_check_sandbox()
        relay_ready = Path(RELAY_PYTHON).is_file() and Path(relay_script).is_file()
        remediation = ('Run on a host that permits unprivileged user namespaces and has /usr/bin/python3, or, only if you accept that workers can '
                       'reach the host network, set omp_execution.network to "host".')
        if not available:
            return Diagnostic(
                "sandbox.worker_network", "DEGRADED",
                f"workers cannot start because {SANDBOX_TOOL} cannot create a private network namespace here ({detail}); they will not fall back to the host network",
                remediation, {"network": mode, "sandbox_available": False, "relay_ready": relay_ready, "detail": detail, "probe": None},
            )
        if not relay_ready:
            return Diagnostic(
                "sandbox.worker_network", "DEGRADED",
                f"workers cannot start because the inference relay needs {RELAY_PYTHON} and its script; they will not fall back to the host network",
                remediation, {"network": mode, "sandbox_available": True, "relay_ready": False, "detail": detail, "probe": None},
            )
        # A real, bounded check: a throwaway sandbox with the production network settings, a local test listener reached only through the
        # relay, and a second loopback port that must stay unreachable.  It touches no controller port and leaves no process behind.
        from .network_probe import probe_worker_network
        probe = probe_worker_network()
        evidence = {"network": mode, "sandbox_available": True, "relay_ready": True, "detail": detail,
                    "probe": {"verified": probe.verified, "detail": probe.detail, "seconds": probe.seconds, **probe.evidence}}
        if probe.verified:
            message = (f"verified just now ({probe.seconds:g} s): a throwaway worker sandbox with the production network settings reached its local test "
                       "listener only through the inference relay and could not reach a second loopback port")
            return Diagnostic("sandbox.worker_network", "HEALTHY", message, None, evidence)
        return Diagnostic(
            "sandbox.worker_network", "DEGRADED",
            f"the worker network boundary could not be verified: {probe.detail}; until it is, treat worker isolation as unproven",
            remediation, evidence,
        )
    checks.append(_check("sandbox.worker_network", worker_network_check))
    checks.append(_check("api.listener", lambda: api_listener_diagnostic(controller, problem)))
    checks.append(_check("host.swappiness", swappiness_diagnostic))
    backup_parent = controller.settings.runtime_dir / "backups"
    backup_access = os.access(backup_parent if backup_parent.exists() else backup_parent.parent, os.W_OK | os.X_OK)
    checks.append(Diagnostic(
        "backup.readiness", "HEALTHY" if backup_access else "BLOCKED",
        "backup destination is writable" if backup_access else "backup destination is not writable",
        None if backup_access else "Create a controller-owned writable backup directory.",
        {"destination": str(backup_parent)},
    ))
    schedule = _backup_schedule_check(controller.settings.root)
    if schedule is not None:
        checks.append(schedule)
    if problem:
        checks.append(Diagnostic("gc.candidates", "DEGRADED", "garbage-collection scan skipped: " + problem, "Fix the database first.", {}))
    else:
        checks.append(_check("gc.candidates", lambda: Diagnostic(
            "gc.candidates", "HEALTHY", "non-destructive garbage-collection scan completed",
            evidence={"candidate_counts": {key: len(value) for key, value in controller.gc_candidates().items()}},
        )))

    if storage_problem:
        # Nothing below can be repaired while the state is on that storage: point each blocked line at the one thing that helps instead of at a command that cannot work there.
        checks = [item if item.check_id == "storage.filesystem" or item.status != "BLOCKED" else
                  Diagnostic(item.check_id, item.status, item.reason, "Fix the storage first (see storage.filesystem above); this cannot be repaired on that storage.", item.evidence)
                  for item in checks]
    priority = {"HEALTHY": 0, "DEGRADED": 1, "BLOCKED": 2, "INTERNAL_ERROR": 3}
    overall = max((item.status for item in checks), key=lambda item: priority[item])
    items = [doctor_item(item.check_id, item.status, item.reason, item.remediation) for item in checks]
    return {
        "schema_version": DOCTOR_SCHEMA_VERSION,
        "status": overall,
        "exit_code": EXIT_CODES[overall],
        "timestamp": utc_now(),
        "checks": [item.to_object() for item in checks],
        "operator": {**rollup(items), "items": [item for item in items if item["state"] != "HEALTHY"]},
    }


def _backup_schedule_check(root: Any) -> Diagnostic | None:
    """``backup.schedule`` (USE-11): present only when this root has a backup schedule; degraded, with the cause, when it is not making backups."""
    from . import backup_schedule
    try:
        found = backup_schedule.schedule_diagnostic(Path(root))
    except Exception as exc:  # noqa: BLE001 - a schedule that cannot be read is a plain line, never a failed doctor
        return Diagnostic("backup.schedule", "DEGRADED", f"the backup schedule could not be read ({type(exc).__name__})",
                          "Run `forgecommand backup schedule list` to see why.", {})
    if found is None:
        return None
    status, reason, remediation = found
    return Diagnostic("backup.schedule", status, reason, remediation, {})


def _utc_minutes(value: Any) -> str:
    return time_words.words(value, exact=True)


def format_doctor(report: dict[str, Any]) -> str:
    lines = [f"ForgeCommand readiness: {report['status']}"]
    for check in report["checks"]:
        lines.append(f"[{check['status']}] {check['check_id']}: {check['reason']}")
        if check.get("remediation"):
            lines.append(f"  Remediation: {check['remediation']}")
    return "\n".join(lines)
