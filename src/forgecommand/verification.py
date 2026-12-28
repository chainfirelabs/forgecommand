from __future__ import annotations

import os
import re
import shlex
import signal
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from . import check_program_rules
from .errors import PolicyBlocked


@dataclass(frozen=True)
class CheckResult:
    command: str
    passed: bool
    returncode: int
    output: str
    timed_out: bool = False
    # Set only where the controller's check sandbox itself could not run the check (never by reading output text): the check was not judged,
    # so the work was not judged either.  A real failing check, a program refusal and a missing executable leave it False.
    sandbox_unavailable: bool = False


@dataclass(frozen=True)
class CatalogCheck:
    """A check named by the policy's check catalog (P8-04 b1a-1b): its id and argv travel together so the program is inspected immediately before each spawn.

    The recorded and compared command everywhere is ``command_of(check)`` (``shlex.join(argv)``); a plain string is a task's own required check."""
    check_id: str
    argv: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "argv", tuple(self.argv))


def command_of(check: "str | CatalogCheck") -> str:
    return check if isinstance(check, str) else shlex.join(check.argv)


BWRAP_EXECUTABLE = "/usr/bin/bwrap"
SANDBOX_TOOL = "bubblewrap"                    # the check sandbox's package name, for words shown to people (doctor reads it from here)
PRLIMIT_EXECUTABLE = "/usr/bin/prlimit"
# FR-36: per-process resource ceilings inherited by everything the check starts.  A runaway check is bounded in heap size, file size,
# core dumps, and descriptors.  (A process-count ceiling needs a cgroup: RLIMIT_NPROC is counted per real user, so it would also
# throttle the controller's own account.)
CHECK_RESOURCE_LIMITS = ("--data=8589934592", "--fsize=1073741824", "--core=0", "--nofile=4096")
_CHECK_PROCESS_ENVIRONMENT = {"PATH": "/usr/bin:/bin"}
CheckArgvFactory = Callable[[str, Path], Sequence[str]]


def build_check_argv(command: str, worktree: Path) -> list[str]:
    """Return the bubblewrap argv for one controller check, or raise PolicyBlocked.

    Imported lazily so this module stays importable without the ACP runtime.
    """
    from .runtime.acp import BubblewrapCommand

    if not Path(BWRAP_EXECUTABLE).is_file():
        raise PolicyBlocked(
            f"bubblewrap is not installed at {BWRAP_EXECUTABLE}; controller checks run candidate code and are "
            "never executed outside a sandbox. Install bubblewrap, then re-run verification."
        )
    if not Path(PRLIMIT_EXECUTABLE).is_file():
        raise PolicyBlocked(
            f"prlimit is not installed at {PRLIMIT_EXECUTABLE}; controller checks run candidate code and are never executed without "
            "resource limits. Install util-linux, then re-run verification."
        )
    sandbox = list(BubblewrapCommand.for_controller_check(command=command, worktree=worktree, bwrap=BWRAP_EXECUTABLE).arguments)
    return [PRLIMIT_EXECUTABLE, *CHECK_RESOURCE_LIMITS, "--", *sandbox]


# Module-level seam so deterministic tests can supply an argv without namespaces.
# Production code must leave this as build_check_argv.
check_argv_factory: CheckArgvFactory = build_check_argv

_SANDBOX_FAILURE_HINT = (
    " [the sandbox could not start the check: bubblewrap needs unprivileged user namespaces; the check was not "
    "run outside the sandbox, so it is treated as failed. Fix the host sandbox support and re-run verification.]"
)


def probe_check_sandbox(timeout: int = 10) -> tuple[bool, str]:
    """Report whether controller checks could start in bubblewrap here, running only ``true`` inside it.

    Mirrors the namespaces and read-only layout of a real check but binds no
    worktree and no controller state.  Never raises; ``False`` means checks
    fail closed on this host (they are never run outside the sandbox).
    """
    if not Path(BWRAP_EXECUTABLE).is_file():
        return False, f"{SANDBOX_TOOL} is not installed at {BWRAP_EXECUTABLE}"
    if not Path(PRLIMIT_EXECUTABLE).is_file():
        return False, f"prlimit is not installed at {PRLIMIT_EXECUTABLE}, so checks cannot be resource-limited"
    argv = [
        PRLIMIT_EXECUTABLE, *CHECK_RESOURCE_LIMITS, "--", BWRAP_EXECUTABLE, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
        "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL", "--clearenv",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--", "/usr/bin/true",
    ]
    try:
        completed = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, env=dict(_CHECK_PROCESS_ENVIRONMENT), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{SANDBOX_TOOL} could not be started ({type(exc).__name__})"
    if completed.returncode != 0:
        detail = _cut_at_word(" ".join(completed.stderr.split()), 200)
        return False, f"{SANDBOX_TOOL} cannot create its sandbox here" + (f": {detail}" if detail else "")
    return True, f"{SANDBOX_TOOL} sandbox starts"


def _cut_at_word(text: str, limit: int) -> str:
    """``text`` as it is when it fits, else cut at the last whole word within ``limit`` characters and ended with an ellipsis (never in the middle of a word)."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    if not text[limit].isspace():
        cut = cut.rsplit(" ", 1)[0] if " " in cut else cut
    return cut.rstrip(" .,;:") + "\u2026"


def _unavailable(command: str, reason: str, *, sandbox: bool = False) -> CheckResult:
    return CheckResult(command, False, 126, f"controller check sandbox unavailable: {reason}"[-20000:], sandbox_unavailable=sandbox)


SANDBOX_UNAVAILABLE_HEADLINE = "Checks could not run: the check sandbox is unavailable on this controller"
SANDBOX_UNAVAILABLE_NEXT = "The work itself was not judged. Run `forgecommand doctor` and look at sandbox.controller_checks; after fixing it, choose Retry."


def sandbox_unavailable_detail(checks: Sequence[CheckResult]) -> str | None:
    """The short plain cause when any failed check could not run because the controller's check sandbox is unavailable, else ``None``."""
    for check in checks:
        if check.sandbox_unavailable and not check.passed:
            detail = check.output.split("controller check sandbox unavailable:", 1)[-1].strip()
            return _cut_at_word(" ".join(detail.split()), 240).rstrip(" .")
    return None


# Stage 15b (S2/S3): where controller-owned checks run.  The in-process bubblewrap sandbox is always preferred.  Only a
# chart-rendered configuration (check_jobs.CONFIG_ENV) adds the Kubernetes Job fallback, and it is used only when the
# in-process sandbox cannot start.  Neither path is ever "no sandbox".
PATH_IN_PROCESS = "in-process-sandbox"
PATH_JOB = "job-fallback"
PATH_UNAVAILABLE = "unavailable"


def describe_check_path() -> dict:
    """Which path controller checks take here, with the reason and what to do next (used by ``doctor``)."""
    from . import check_jobs

    available, detail = probe_check_sandbox()
    fallback: dict = {"configured": False, "ready": None, "detail": "not configured"}
    if available:
        try:
            configured = check_jobs.load_config() is not None
        except check_jobs.CheckJobError as exc:
            fallback = {"configured": True, "ready": None, "detail": str(exc)}
        else:
            fallback = {"configured": configured, "ready": None, "detail": "configured; unused while the in-process sandbox works" if configured else "not configured"}
        return {"path": PATH_IN_PROCESS, "available": True, "sandbox": detail, "job_fallback": fallback}
    try:
        config = check_jobs.load_config()
    except check_jobs.CheckJobError as exc:
        return {"path": PATH_UNAVAILABLE, "available": False, "sandbox": detail, "job_fallback": {"configured": True, "ready": False, "detail": str(exc)}}
    if config is None:
        return {"path": PATH_UNAVAILABLE, "available": False, "sandbox": detail, "job_fallback": fallback}
    try:
        check_jobs.require_pinned(config)
        api = check_jobs.new_api()
        missing = check_jobs.permission_gaps(api)
    except check_jobs.CheckJobError as exc:
        return {"path": PATH_UNAVAILABLE, "available": False, "sandbox": detail, "job_fallback": {"configured": True, "ready": False, "detail": str(exc)}}
    if missing:
        return {"path": PATH_UNAVAILABLE, "available": False, "sandbox": detail, "job_fallback": {
            "configured": True, "ready": False, "detail": "the service account is not allowed to: " + ", ".join(missing)}}
    return {"path": PATH_JOB, "available": True, "sandbox": detail, "job_fallback": {
        "configured": True, "ready": True, "detail": f"the Kubernetes API allows every Job permission the controller needs in namespace {api.namespace}"}}


def _job_backend():
    """The Job fallback configuration when checks must run as Jobs, ``None`` for the in-process sandbox.

    Raises CheckJobError when the fallback is configured but unusable (fail closed: the check is reported unavailable).
    """
    from . import check_jobs

    config = check_jobs.load_config()
    if config is None:
        return None
    available, _detail = probe_check_sandbox()
    if available:
        return None
    check_jobs.require_pinned(config)
    return config


class CheckStopped(Exception):
    """A controller-owned check job was told to stop (its task was cancelled); nothing it produced may be used."""


def _run_checks_as_jobs(config, worktree: Path, commands: "list[str | CatalogCheck]", timeout: int, stop: threading.Event | None = None) -> list[CheckResult]:
    from . import check_jobs

    results: list[CheckResult] = []
    api = check_jobs.new_api()
    for item in commands:
        command = command_of(item)
        # A catalog check also sends its argv; the runner inspects argv[0] in the pod and the controller accepts only a result carrying that inspection (P8-04 b1a-2a).
        argv = list(item.argv) if isinstance(item, CatalogCheck) else None
        if stop is not None and stop.is_set():
            raise CheckStopped("the checks were stopped")
        try:
            if stop is not None:
                outcome = check_jobs.run_check_job(config, api, command, worktree, timeout, argv=argv, sleep=_stoppable_sleep(stop))
            else:
                outcome = check_jobs.run_check_job(config, api, command, worktree, timeout, argv=argv)
        except (check_jobs.CheckJobError, OSError) as exc:
            results.append(_unavailable(command, f"the Kubernetes Job fallback could not run the check: {exc}", sandbox=True))
            break
        if outcome.refusal is not None and isinstance(item, CatalogCheck):
            results.append(_unavailable(command, check_program_rules.refusal_text(item.check_id, outcome.refusal)))
            break
        results.append(CheckResult(command, outcome.exit_code == 0, outcome.exit_code, outcome.output[-20000:], timed_out=outcome.timed_out))
        if outcome.exit_code != 0:
            break
    return results


def _stoppable_sleep(stop: threading.Event) -> Callable[[float], None]:
    """The Job poll's sleep, but a stop request raises ``CheckStopped`` so ``run_check_job``'s ``finally`` deletes the Kubernetes Job."""
    def sleep(seconds: float) -> None:
        if stop.wait(seconds):
            raise CheckStopped("the checks were stopped")
    return sleep


def _run_one_stoppable(argv: list[str], timeout: int, stop: threading.Event) -> subprocess.CompletedProcess:
    """``subprocess.run`` that also watches ``stop``: on a stop or a timeout the whole process group is killed (the sandbox's children included)."""
    process = subprocess.Popen(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(_CHECK_PROCESS_ENVIRONMENT),
                               stdin=subprocess.DEVNULL, start_new_session=True)
    deadline = timeout
    waited = 0.0
    while True:
        try:
            out, err = process.communicate(timeout=0.2)
            return subprocess.CompletedProcess(argv, process.returncode, out, err)
        except subprocess.TimeoutExpired:
            waited += 0.2
            if stop.is_set() or waited >= deadline:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    process.kill()
                process.communicate()
                if stop.is_set():
                    raise CheckStopped("the checks were stopped")
                raise subprocess.TimeoutExpired(argv, timeout)


def run_checks(
    worktree: Path, commands: "list[str | CatalogCheck]", timeout: int = 900, *, argv_factory: CheckArgvFactory | None = None,
    stop: threading.Event | None = None,
) -> list[CheckResult]:
    """Run required checks inside bubblewrap; any sandbox problem is a non-passing check.

    The worktree is bound read-only with no network, no HOME, no controller
    state, and a fixed environment allowlist.  The parent environment is never
    inherited, and there is no unsandboxed fallback.  Where the chart configured the
    Kubernetes Job fallback and the in-process sandbox cannot start, each check runs
    as an isolated Job instead (see ``check_jobs``); a check is still never run
    without isolation.
    """
    results: list[CheckResult] = []
    factory = argv_factory or check_argv_factory
    if argv_factory is None and factory is build_check_argv and commands:
        from .check_jobs import CheckJobError

        try:
            job_config = _job_backend()
        except CheckJobError as exc:
            return [_unavailable(command_of(commands[0]), str(exc), sandbox=True)]
        if job_config is not None:
            return _run_checks_as_jobs(job_config, worktree, commands, timeout, stop)
    for item in commands:
        command = command_of(item)
        to_run = command
        if isinstance(item, CatalogCheck):
            # P8-04 b1a-1b: the program is inspected now, immediately before this spawn; the shell text runs the resolved paths (R7-2), the recorded command stays shlex.join(argv).
            inspected = check_program_rules.resolve_and_inspect(item.argv[0])
            if isinstance(inspected, check_program_rules.Refused):
                results.append(_unavailable(command, check_program_rules.refusal_text(item.check_id, inspected.words)))
                break
            to_run = check_program_rules.exec_command(inspected, item.argv)
        try:
            argv = list(factory(to_run, worktree))
        except (PolicyBlocked, OSError, ValueError) as exc:
            results.append(_unavailable(command, str(exc), sandbox=True))
            break
        try:
            if stop is not None:
                completed = _run_one_stoppable(argv, timeout, stop)
            else:
                completed = subprocess.run(
                    argv, text=True, capture_output=True, timeout=timeout, env=dict(_CHECK_PROCESS_ENVIRONMENT),
                    stdin=subprocess.DEVNULL,
                )
        except FileNotFoundError as exc:
            results.append(_unavailable(command, f"required executable is missing ({exc.filename})"))
            break
        except subprocess.TimeoutExpired:
            # A check that ran out of time is a timeout, not a controller malfunction; the sandbox dies with its parent.
            results.append(CheckResult(command, False, 124, f"check exceeded its {timeout} second limit and was stopped"[-20000:], timed_out=True))
            break
        output = (completed.stdout + completed.stderr)[-20000:]
        if completed.returncode != 0 and completed.stderr.lstrip().startswith("bwrap:"):
            output = (output + _SANDBOX_FAILURE_HINT)[-20000:]
        # A "bwrap:" message is only a hint (the check's own stderr can say it): the sandbox counts as unavailable only when a fresh probe,
        # which runs nothing from the worktree, also fails.  Otherwise this is an ordinary failing check.
        sandbox_down = completed.returncode != 0 and completed.stderr.lstrip().startswith("bwrap:") and not probe_check_sandbox()[0]
        results.append(CheckResult(command, completed.returncode == 0, completed.returncode, output, sandbox_unavailable=sandbox_down))
        if completed.returncode != 0:
            break
    return results


def documentation_impact(changed_files: list[str], diff_text: str = "") -> str:
    if not changed_files:
        return "DOC_NONE"
    if all(path.startswith("docs/") or path.endswith(".md") for path in changed_files):
        return "DOC_NONE"
    material_patterns = (
        r"\b(cli|command|config|environment variable|api|deploy|security|migration)\b",
        r"(^|/)(config|api|cli|migrations?|deploy|security)(/|\.)",
    )
    haystack = " ".join(changed_files) + " " + diff_text[:20000]
    if any(re.search(pattern, haystack, re.IGNORECASE | re.MULTILINE) for pattern in material_patterns):
        return "DOC_UPDATE_EXISTING"
    return "DOC_NONE"


def verify_documentation_files(root: Path, changed_files: list[str]) -> list[str]:
    errors: list[str] = []
    link_pattern = re.compile(r"\[[^]]*\]\(([^)]+)\)")
    for relative in changed_files:
        path = (root / relative).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            errors.append(f"documentation path escapes worktree: {relative}")
            continue
        if not path.is_file():
            errors.append(f"documentation file is missing: {relative}")
            continue
        if path.suffix.lower() != ".md":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"documentation file is not UTF-8: {relative}")
            continue
        for target in link_pattern.findall(text):
            target = target.strip().split("#", 1)[0]
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            destination = (path.parent / target).resolve()
            try:
                destination.relative_to(root.resolve())
            except ValueError:
                errors.append(f"documentation link escapes worktree: {relative} -> {target}")
                continue
            if not destination.exists():
                errors.append(f"broken documentation link: {relative} -> {target}")
    return errors
