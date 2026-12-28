"""``forgecommand doctor --prerequisites`` (FC-41.1c): is this machine ready to install ForgeCommand?

Read-only and standalone: it needs no state root and no ``controller.json``, builds no controller, opens no database, writes nothing and
uses no network.  It reports in the shape of the ordinary doctor report (one ``Diagnostic`` per check), and every check that does not pass
says what failed, why it matters and the exact fix for the platforms the documentation supports.
"""
from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from .database import utc_now
from .doctor import DOCTOR_SCHEMA_VERSION, EXIT_CODES, Diagnostic

MINIMUM_PYTHON = (3, 12)      # the pyproject requires-python floor; tests/test_setup_wizard_prerequisites.py keeps the two equal
CHECK_IDS = ("prerequisites.python", "prerequisites.git", "prerequisites.sandbox", "prerequisites.agent_program")
_GIT_TIMEOUT_SECONDS = 10
_APT_DNF = "On Debian or Ubuntu run `sudo apt install {apt}`; on Fedora run `sudo dnf install {dnf}`."


_VERSION_NUMBER = re.compile(r"\d+(?:\.\d+)+")


def _number(text: str | None) -> str:
    """The first dotted version number in ``text``, else "unknown" (a version that cannot be read never changes a status)."""
    match = _VERSION_NUMBER.search(text or "")
    return match.group(0) if match else "unknown"


def read_sqlite_version() -> str:
    return sqlite3.sqlite_version


def read_bwrap_version() -> str:
    """``bwrap --version`` from the one program the check sandbox runs; OSError or a subprocess error means the version is unknown."""
    from .verification import BWRAP_EXECUTABLE
    completed = subprocess.run([BWRAP_EXECUTABLE, "--version"], capture_output=True, text=True, timeout=_GIT_TIMEOUT_SECONDS, check=False,
                               stdin=subprocess.DEVNULL, env={"PATH": "", "LC_ALL": "C"})
    return completed.stdout if completed.returncode == 0 else ""


def _bwrap_found(reader: Callable[[], str] | None) -> str:
    try:
        return _number((reader or read_bwrap_version)())
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _python(version: tuple[int, int, int], sqlite_version: str | None = None) -> Diagnostic:
    found = ".".join(str(part) for part in version)
    needed = ".".join(str(part) for part in MINIMUM_PYTHON)
    sqlite_found = _number(sqlite_version)
    evidence = {"found": found, "needed": needed, "sqlite_version": sqlite_found}
    if version[:2] >= MINIMUM_PYTHON:
        return Diagnostic("prerequisites.python", "HEALTHY",
                          f"Python {found} is new enough (ForgeCommand needs {needed} or newer); it uses SQLite {sqlite_found}.", None, evidence)
    return Diagnostic(
        "prerequisites.python", "BLOCKED",
        f"Python {found} is too old: ForgeCommand needs {needed} or newer, and would not start or would fail part-way on this one.",
        "Install a newer Python and run ForgeCommand with it. " + _APT_DNF.format(apt=f"python{needed}", dnf=f"python{needed}")
        + " Then run `forgecommand doctor --prerequisites` again.", evidence)


def _git(path_value: str | None) -> Diagnostic:
    fix = ("Install Git, make sure it is on your PATH, then run `forgecommand doctor --prerequisites` again. "
           + _APT_DNF.format(apt="git", dnf="git"))
    found = shutil.which("git", path=path_value)
    if found is None:
        return Diagnostic("prerequisites.git", "BLOCKED",
                          "Git was not found on PATH. ForgeCommand keeps your source history in Git and cannot manage work without it.", fix, {"found": False})
    try:
        completed = subprocess.run([found, "--version"], capture_output=True, text=True, timeout=_GIT_TIMEOUT_SECONDS, check=False,
                                   stdin=subprocess.DEVNULL, env={"PATH": path_value or "", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as exc:
        return Diagnostic("prerequisites.git", "BLOCKED",
                          f"Git was found at {found} but could not be run ({type(exc).__name__}), so ForgeCommand could not use it.", fix, {"found": True, "runs": False})
    version = " ".join(completed.stdout.split())[:80]
    if completed.returncode != 0 or not version:
        return Diagnostic("prerequisites.git", "BLOCKED",
                          f"Git was found at {found} but `git --version` failed, so ForgeCommand could not use it.", fix, {"found": True, "runs": False})
    return Diagnostic("prerequisites.git", "HEALTHY", f"Git is available ({version}).", None, {"found": True, "runs": True, "version": _number(version)})


def _container_sandbox_fix(env: Mapping[str, str]) -> str:
    """FC-41.3a2b (D7): in the controller image the sandbox is widened from the host, never by installing anything here."""
    from .workstation_setup import host_compose_command
    return ("This is the ForgeCommand container, which cannot change its own sandbox settings. On the machine that runs Docker, in the folder that holds deploy/compose, "
            f"turn the check-sandbox overlay on with `sh deploy/compose/settings.sh plan --overlay check-sandbox`, then `sh deploy/compose/settings.sh apply --confirm <digest from the plan> --overlay check-sandbox`, "
            f"then start it with `{host_compose_command(env)} up -d`. Docker's default AppArmor profile blocks the sandbox, so first load the "
            "profile on that machine as the container guide says (docs/guides/install-container.md, Let the checks run their sandbox). Then run "
            "`forgecommand doctor --prerequisites` again.")


def _kubernetes_sandbox(env: Mapping[str, str] | None, bwrap_version: Callable[[], str] | None = None) -> Diagnostic:
    """FC-41.4 (D7, r1-S1): in the Kubernetes install the pod only verifies the check-execution mode it was given; it never changes it.

    ``describe_check_path`` is the controller's own answer: ``in-process-sandbox`` (the pod's sandbox profile lets bubblewrap start) or ``job-fallback`` (it cannot, and the chart's
    Job fallback is configured with every permission it needs) are usable; ``unavailable`` (no profile applied and no usable Job fallback, or a fallback missing permissions) is not.
    The fix is a change made from the person's machine, never inside the pod.
    """
    from .verification import PATH_IN_PROCESS, PATH_JOB, describe_check_path
    from .workstation_setup import host_resume_command
    found = describe_check_path()
    path, detail = str(found.get("path")), str(found.get("sandbox"))
    fallback = found.get("job_fallback")
    evidence = {"available": bool(found.get("available")), "path": path, "detail": detail, "job_fallback": fallback}
    if path == PATH_IN_PROCESS:
        evidence["sandbox_program_version"] = _bwrap_found(bwrap_version)
        return Diagnostic("prerequisites.sandbox", "HEALTHY", "The check sandbox works in this pod: it can create the isolation each check needs, so checks run in the pod itself "
                          f"(sandbox program {evidence['sandbox_program_version']}).", None, evidence)
    if path == PATH_JOB:
        return Diagnostic("prerequisites.sandbox", "HEALTHY", "Checks run as separate short-lived Jobs: the pod cannot start the check sandbox itself, and the install's Job fallback has every permission it needs. "
                          "The agent program cannot start in this pod for the same reason; the agent-program step says more.", None, evidence)
    reason = ("Checks cannot run in this pod, so ForgeCommand's required checks would be refused rather than run without isolation. The pod's own sandbox does not start "
              f"({detail}) and the Job fallback is not usable ({str(fallback.get('detail')) if isinstance(fallback, dict) else 'not configured'}).")
    fix = ("How checks run is chosen when the install is set up on your machine: either the pod's sandbox profile, or separate Jobs with their own limited permissions. "
           f"Neither works here, so change that choice there: {host_resume_command(env)}. The pod does not change it.")
    return Diagnostic("prerequisites.sandbox", "BLOCKED", reason, fix, evidence)


def _sandbox(env: Mapping[str, str] | None = None, bwrap_version: Callable[[], str] | None = None) -> Diagnostic:
    from .workstation_setup import kubernetes_mode
    if kubernetes_mode(env):
        return _kubernetes_sandbox(env, bwrap_version)
    from .verification import probe_check_sandbox
    available, detail = probe_check_sandbox()
    evidence = {"available": available, "detail": detail}
    from .runtime.acp import RELAY_PYTHON
    if available and not Path(RELAY_PYTHON).is_file():
        # The worker sandbox runs this fixed system program for its inference relay; a Python found elsewhere on PATH does not stand in for it.
        evidence["system_python"] = False
        return Diagnostic("prerequisites.sandbox", "BLOCKED",
                          f"The check sandbox works, but workers cannot start without the system Python at {RELAY_PYTHON}, which their sandbox runs; the Python ForgeCommand itself runs with is not used for this.",
                          "Install the system Python. " + _APT_DNF.format(apt="python3", dnf="python3") + " Then run `forgecommand doctor --prerequisites` again.", evidence)
    if available:
        evidence["sandbox_program_version"] = _bwrap_found(bwrap_version)
        return Diagnostic("prerequisites.sandbox", "HEALTHY",
                          f"The check sandbox works: bubblewrap {evidence['sandbox_program_version']} is installed and can create user namespaces.", None, evidence)
    reason = ("The check sandbox does not work here, so ForgeCommand's required checks would be refused rather than run without isolation: "
              + detail + ".")
    from .workstation_setup import container_mode
    if container_mode(env):
        fix = _container_sandbox_fix(os.environ if env is None else env)
    elif "not installed" in detail:
        fix = "Install bubblewrap and its helper tools. " + _APT_DNF.format(apt="bubblewrap util-linux", dnf="bubblewrap util-linux")
    else:
        fix = ("Allow unprivileged user namespaces for bubblewrap. On Ubuntu 24.04 or later, which restricts them, save the AppArmor profile for /usr/bin/bwrap given in "
               "docs/guides/install.md (Allow the check sandbox on Ubuntu) as /etc/apparmor.d/bwrap, then load it with `sudo apparmor_parser -r /etc/apparmor.d/bwrap`. "
               "On Fedora check that `sysctl user.max_user_namespaces` is above 0. Then run `forgecommand doctor --prerequisites` again.")
    return Diagnostic("prerequisites.sandbox", "BLOCKED", reason, fix, evidence)


def agent_tool_state(source_sha256: str | None, qualified: Iterable[Mapping[str, str]], lookup: Callable[[str], Any], *, source_error: str | None = None,
                     worker_held: Mapping[str, list[str]] | None = None, passed_candidate: bool = False) -> Diagnostic:
    """FC-48e1: where the configured agent tool stands against the tools the active Fleet's usable records name.

    ``qualified`` is those records' ``agent_tool`` triples (adapter_id, version, sha256), ``lookup`` the store's lookup (raises when a stored copy is not intact).
    ``worker_held`` (FC-48f5) maps the sha of a tool only worker machines hold to those machines: it counts as usable without a store lookup, since the controller
    holds no copy to judge, and ``qualified`` then carries only the tools the controller itself is asked about.
    A source matching a qualified tool is HEALTHY; any other source is a candidate ("available, not qualified"), DEGRADED while a qualified stored copy is
    intact and BLOCKED when none is.  ``passed_candidate`` (FUN-14): a passing, unexpired qualification names the source's digest but no active Fleet does, so the
    next step is the Fleet's activation, not another qualification.  A candidate never runs work.  An unreadable source is reported and never HEALTHY."""
    tools = {str(item["sha256"]): dict(item) for item in qualified}
    held = {str(sha): sorted(machines) for sha, machines in (worker_held or {}).items()}
    for sha in held:
        tools.pop(sha, None)
    intact: list[str] = []
    for sha in sorted(tools):
        try:
            lookup(sha)
            intact.append(sha)
        except Exception:  # noqa: BLE001 - a copy that cannot be shown intact is not intact
            continue
    evidence: dict[str, Any] = {"source_sha256": source_sha256, "qualified": [tools[sha] for sha in sorted(tools)], "intact": intact}
    if held:
        evidence["held_on_workers"] = held
    where = ", ".join(sorted({machine for machines in held.values() for machine in machines}))
    check_id = "agent_tool.candidate"
    # FC-48s1: with an active Fleet that names a qualified tool, the candidate is qualified through the agent-tool requalify job, which copies the
    # configured tool first; `qualification run` is only the step when no Fleet names a qualified tool yet (it qualifies and activates a Fleet).
    qualify = ("Qualify the agent tool: run `forgecommand agent-tool qualify`. It copies the configured tool and requalifies the active Fleet with it; "
               "nothing is switched until a person says yes: `forgecommand agent-tool activate JOB_ID` at a terminal, or 'Activate' on the dashboard's Fleet requalification notice.")
    first_fleet = ("Qualify the agent tool: run `forgecommand qualification run`, then activate the Fleet it names. "
                   "If a Fleet is already active, run `forgecommand agent-tool qualify` instead.")
    if source_sha256 is None:
        reason = (f"The configured agent tool could not be read ({source_error or 'unknown reason'}), so its state is unknown. It is not used until it can be read and qualified.")
        return Diagnostic(check_id, "BLOCKED" if not (intact or held) else "DEGRADED", reason, "Check that the agent tool file named in config/controller.json exists and can be read by you.", evidence)
    if source_sha256 in tools:
        return Diagnostic(check_id, "HEALTHY", f"The configured agent tool ({source_sha256[:12]}) is a qualified tool ({tools[source_sha256].get('version', 'version unknown')}).", None, evidence)
    if held and source_sha256 in held:
        return Diagnostic(check_id, "HEALTHY", f"The configured agent tool ({source_sha256[:12]}) is a qualified tool held by {', '.join(held[source_sha256])}.", None, evidence)
    if passed_candidate:
        # FUN-14: the candidate passed its qualification; only the Fleet that carries the pass is still to be activated, so `agent-tool qualify` is not the next step.
        status = "DEGRADED" if intact or held else "BLOCKED"
        running = ("Work keeps running on the qualified stored copy" if intact else f"Work runs on the qualified tool held by {where}" if held else "No qualified stored copy is intact, so no agent work can run")
        return Diagnostic(check_id, status, f"The configured agent tool ({source_sha256[:12]}) is qualified, not active yet: a passing qualification exists for it, but no active Fleet names it. "
                          f"{running}; the candidate never runs work until its Fleet is activated.",
                          "Activate the Fleet that holds the pass: run `forgecommand fleet confirm-activation` (with the plan from `forgecommand fleet plan-activate`), then `forgecommand fleet activate`.", evidence)
    if not tools and not held:
        return Diagnostic(check_id, "BLOCKED", f"The configured agent tool ({source_sha256[:12]}) is available, not qualified, and no active Fleet names a qualified agent tool. It never runs work until it is qualified.", first_fleet, evidence)
    if not intact and held:
        return Diagnostic(check_id, "DEGRADED", f"The configured agent tool ({source_sha256[:12]}) is available, not qualified. Work runs on the qualified tool held by {where}; the candidate never runs work.", qualify, evidence)
    if intact:
        return Diagnostic(check_id, "DEGRADED", f"The configured agent tool ({source_sha256[:12]}) is available, not qualified. Work keeps running on the qualified stored copy; the candidate never runs work.", qualify, evidence)
    return Diagnostic(check_id, "BLOCKED", f"The configured agent tool ({source_sha256[:12]}) is available, not qualified, and no qualified stored copy is intact, so no agent work can run. A candidate never runs work.", qualify, evidence)


def _container_program() -> str:
    from .runtime.omp import CONTAINER_IMAGE_AGENT_PROGRAM
    return CONTAINER_IMAGE_AGENT_PROGRAM


def _kubernetes_agent_fix(name_or_path: str) -> str:
    """FC-41.4: the same fact as ``_container_agent_fix`` for the pod, the program reaches the pod from the person's machine through the setup's agent-program step, or through an image the install uses."""
    return (f"The ForgeCommand image ships no agent program. Either the program is copied in from your own machine by `forgecommand setup kubernetes --resume` (the agent-program step "
            f"there reads one self-contained program file, shows its size and SHA-256, and copies it only after you say yes), or the install can run an image built FROM the ForgeCommand "
            f"image that carries one at {_container_program()}. "
            f"Once the pod has one, run `forgecommand doctor --prerequisites --agent-program {name_or_path}` again.")


def _container_agent_fix(name_or_path: str) -> str:
    """FC-41.3a2b (D7, r1-S7): the product image ships no agent program, so the person brings a self-contained one in one of two ways."""
    return (f"The ForgeCommand container ships no agent program. Bring one that is a single self-contained file, in one of two ways. (a) On the machine that runs Docker, "
            f"run `sh deploy/compose/settings.sh plan --overlay agent --agent-program /absolute/path/to/program`, where the value is the absolute path of a regular file (not a folder or a link to one), then "
            f"`sh deploy/compose/settings.sh apply --confirm <digest from the plan> --overlay agent --agent-program /absolute/path/to/program`, then `docker compose up -d`. The agent overlay mounts it read-only at {_container_program()}. Read-only stops the container changing the file, not the host replacing it, "
            "and the program runs as the controller's user with the controller's data volume visible to it. "
            "(b) Build your own image FROM the ForgeCommand image that copies the program to that path, as deploy/docker/Dockerfile.worker does. "
            f"Then run `forgecommand doctor --prerequisites --agent-program {name_or_path}` again.")


AGENT_SANDBOX_REASON = ("This pod cannot start the agent program. The agent runs inside a sandbox that needs Linux user namespaces, and this pod is not allowed to create them. "
                        "Checks still run, as separate Jobs, but implementation work and agent qualification cannot run in this install. Nothing inside the pod can change this; "
                        "to allow it, run the Kubernetes setup again and choose pod-profile at the check isolation question (it needs Kubernetes 1.33 or newer and the check profile on every node).")


AGENT_PROGRAM_MISSING_REASON = "The agent program was not found or cannot be run. Workers cannot start without it."


def find_agent_program(name_or_path: str, path_value: str | None) -> str | None:
    """The path of the agent program when it exists and can be run, else None (the one lookup the doctor and the controller's local-capability check share)."""
    if "/" in name_or_path:
        candidate = Path(name_or_path).expanduser()
        return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None
    return shutil.which(name_or_path, path=path_value)


def local_agent_blocker(name_or_path: str, *, env: Mapping[str, str] | None = None) -> str | None:
    """Why this controller cannot start the agent itself, in plain words, or None when it can.

    Uses the same facts as the doctor's agent-program check: the program lookup, and on Kubernetes the controller's own sandbox probe.
    """
    if find_agent_program(name_or_path, (env or os.environ).get("PATH")) is None:
        return AGENT_PROGRAM_MISSING_REASON
    from .workstation_setup import kubernetes_mode
    if kubernetes_mode(env):
        from . import verification
        if not verification.probe_check_sandbox()[0]:
            return AGENT_SANDBOX_REASON
    return None


def _agent_program(name_or_path: str | None, path_value: str | None, read_version: Callable[[Path], str] | None = None,
                   env: Mapping[str, str] | None = None) -> Diagnostic:
    if not name_or_path:
        return Diagnostic(
            "prerequisites.agent_program", "DEGRADED",
            "Not checked: no agent program given. Workers need an agent command-line tool, and this check cannot say it is ready until it knows which one.",
            "Run `forgecommand doctor --prerequisites --agent-program NAME_OR_PATH` with the command or full path of the agent command-line tool you will use.",
            {"checked": False})
    fix = (f"Install the agent command-line tool, or give its full path with `--agent-program /full/path`, and make sure the file can be run "
           f"by you. Then run `forgecommand doctor --prerequisites --agent-program {name_or_path}` again.")
    from .workstation_setup import container_mode, kubernetes_mode
    if kubernetes_mode(env):
        fix = _kubernetes_agent_fix(name_or_path)
    elif container_mode(env):
        fix = _container_agent_fix(name_or_path)
    found = find_agent_program(name_or_path, path_value)
    if found is None:
        return Diagnostic("prerequisites.agent_program", "BLOCKED",
                          "The agent program was not found or cannot be run. Workers cannot start without it.", fix, {"checked": True, "found": False})
    if kubernetes_mode(env):
        from . import verification
        available, sandbox_detail = verification.probe_check_sandbox()
        if not available:
            return Diagnostic("prerequisites.agent_program", "BLOCKED", AGENT_SANDBOX_REASON, fix,
                              {"checked": True, "found": True, "agent_sandbox": False, "detail": sandbox_detail})
    from .runtime.acp import installed_omp_version
    try:
        observed = (read_version or installed_omp_version)(Path(os.path.abspath(found)))
    except Exception:  # noqa: BLE001 - a version that cannot be read is never treated as readable
        return Diagnostic("prerequisites.agent_program", "BLOCKED",
                          "The agent program was found but its version could not be read (it did not run or did not answer), so ForgeCommand cannot identify it. "
                          "An unreadable program cannot be qualified, so workers cannot use it. Check that it runs by itself, or give another file with `--agent-program /full/path`, then choose retry.",
                          fix, {"checked": True, "found": True, "version_readable": False})
    return Diagnostic("prerequisites.agent_program", "HEALTHY",
                      f"The agent program was found and can be run; it reports {observed}. ForgeCommand will qualify this tool before it runs work.", None,
                      {"checked": True, "found": True, "version_readable": True, "version": observed})


def run_prerequisites(agent_program: str | None = None, *, env: Mapping[str, str] | None = None,
                      version: tuple[int, int, int] | None = None, agent_version: Callable[[Path], str] | None = None,
                      sqlite_version: str | None = None, bwrap_version: Callable[[], str] | None = None) -> dict[str, Any]:
    """The prerequisites report, in the ordinary doctor report's shape.  ``env``, ``version``, ``agent_version`` (reads the agent tool's version),
    ``sqlite_version`` and ``bwrap_version`` (reads the sandbox program's version) exist for tests; a version that cannot be read is shown as "unknown" and never changes a status."""
    path_value = (os.environ if env is None else env).get("PATH")
    current = version or (sys.version_info.major, sys.version_info.minor, sys.version_info.micro)
    operations: list[tuple[str, Callable[[], Diagnostic]]] = [
        ("prerequisites.python", lambda: _python(current, read_sqlite_version() if sqlite_version is None else sqlite_version)),
        ("prerequisites.git", lambda: _git(path_value)),
        ("prerequisites.sandbox", lambda: _sandbox(env, bwrap_version)),
        ("prerequisites.agent_program", lambda: _agent_program(agent_program, path_value, agent_version, env)),
    ]
    checks: list[Diagnostic] = []
    for check_id, operation in operations:
        try:
            checks.append(operation())
        except Exception as exc:  # noqa: BLE001 - a check that breaks is a failed check, never a passing one
            checks.append(Diagnostic(check_id, "BLOCKED", f"The check could not run ({type(exc).__name__}), so this was not confirmed.",
                                     "Run `forgecommand doctor --prerequisites` again; if it repeats, report it.", {}))
    priority = {"HEALTHY": 0, "DEGRADED": 1, "BLOCKED": 2, "INTERNAL_ERROR": 3}
    overall = max((item.status for item in checks), key=lambda item: priority[item])
    return {"schema_version": DOCTOR_SCHEMA_VERSION, "status": overall, "exit_code": EXIT_CODES[overall], "timestamp": utc_now(),
            "checks": [item.to_object() for item in checks]}
