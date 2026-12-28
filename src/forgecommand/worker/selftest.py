"""What a worker reports about itself: its facts, its self-test and the model endpoints it serves (Stage 18a).

The self-test is the controller's own: the same sandbox probe and the same network probe the controller runs for its own workers (``verification.probe_check_sandbox`` and
``network_probe.probe_worker_network``), plus a check that the sandbox keeps the system folders read-only.  A machine that cannot provide the sandbox is refused when it enrolls,
with the reason; a report is evidence, never authority.
"""
from __future__ import annotations

import os
import platform
import shutil
import socket
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import __version__
from ..network import endpoint_healthy
from ..network_probe import probe_worker_network
from ..runtime.acp import RUNTIME_ADAPTER_ID, agent_tool_identity
from ..verification import BWRAP_EXECUTABLE, probe_check_sandbox
from ..worker_protocol import WORKER_FEATURES
from .folders_report import features_of
from .config import WorkerConfig
from .model_identity import IdentityObserver, default_observer

_ARCHITECTURES = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}


def _check(ok: bool, detail: str) -> dict[str, Any]:
    return {"ok": bool(ok), "detail": " ".join(str(detail).split())[:200]}


def read_only_root_check() -> dict[str, Any]:
    """Inside the sandbox the system folders must be read-only: a write there has to fail."""
    if not Path(BWRAP_EXECUTABLE).is_file():
        return _check(False, "the sandbox program is not installed")
    import tempfile
    # A folder this user could write to is bound read-only: only a read-only mount makes writing to it fail with "Read-only file system" (a root-owned folder fails with
    # "Permission denied" whether or not it is mounted read-only, which would prove nothing).
    with tempfile.TemporaryDirectory(prefix="forgecommand-ro-probe-") as scratch:
        probe = [
            BWRAP_EXECUTABLE, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL",
            "--clearenv", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--ro-bind", scratch, "/probe", "--", "/usr/bin/touch", "/probe/forgecommand-probe",
        ]
        try:
            done = subprocess.run(probe, capture_output=True, timeout=10, stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})
        except (OSError, subprocess.SubprocessError) as exc:
            return _check(False, f"the check could not run ({type(exc).__name__})")
        if (Path(scratch) / "forgecommand-probe").exists():
            return _check(False, "a write to a read-only folder succeeded inside the sandbox")
    text = (done.stderr + done.stdout).decode("utf-8", "replace")
    if done.returncode != 0 and "Read-only file system" in text:
        return _check(True, "read-only folders are read-only inside the sandbox")
    if done.returncode == 0:
        return _check(False, "a write to a read-only folder succeeded inside the sandbox")
    return _check(False, "the check could not tell: " + " ".join(text.split())[:120])


def git_check() -> dict[str, Any]:
    found = shutil.which("git")
    if found is None:
        return _check(False, "git is not installed")
    try:
        done = subprocess.run([found, "--version"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL, text=True)
    except (OSError, subprocess.SubprocessError):
        return _check(False, "git could not be run")
    return _check(done.returncode == 0, done.stdout.strip() or "git did not answer")


_IDENTITY_CACHE: dict[tuple[Any, ...], tuple[str, str]] = {}


def _identity_of(executable: str) -> tuple[str, str]:
    """(version, sha256) of the agent program, hashed once per distinct file state: a program of ~100 MB is not re-read for every report.  Raises for anything unreadable."""
    path = Path(executable)
    if not path.is_absolute():
        raise ValueError("the configured agent program is not an absolute path")
    real = os.path.realpath(path)
    info = os.stat(real)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("the configured agent program is not an installed file")
    key = (real, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    cached = _IDENTITY_CACHE.get(key)
    if cached is None:
        cached = agent_tool_identity(path)
        _IDENTITY_CACHE.clear()      # one program per worker: keep only the current file state
        _IDENTITY_CACHE[key] = cached
    return cached


def agent_check(config: WorkerConfig) -> dict[str, Any]:
    if not config.agent_executable:
        return _check(False, "no agent program is configured; run `forgecommand-worker setup --resume`, which asks for its full path")
    path = Path(config.agent_executable)
    if not path.is_absolute() or not path.is_file():
        return _check(False, "the configured agent program is not an installed file")
    try:
        version, digest = _identity_of(config.agent_executable)
    except Exception as exc:  # noqa: BLE001 - the answer is the report
        return _check(False, str(exc) or "the agent program could not be read")
    return _check(True, f"the agent program is {version} (sha256 {digest[:12]})")


MODE_MODEL_HOST = "model-host"     # this machine only serves a model to ForgeCommand: it runs no agent, so the agent program is not needed
MODE_WORK_MACHINE = "work-machine"
CHECK_WORDS = {"sandbox": "the sandbox starts", "network": "an agent reaches only its declared model endpoints", "read_only_root": "the system folders are read-only for an agent",
               "git": "git works", "model_runtime": "the agent program is installed and readable"}
GATING_CHECKS = ("sandbox", "network", "read_only_root")


NOT_NEEDED = "not needed on a model host"


def not_needed(result: Any) -> bool:
    """True for a check a model host reported as not needed.  Such a result is *not a pass* (``ok`` is false, so no controller counts it toward a sandbox or an agent program) and is never a
    failure to a person: it only says the check does not apply because this machine runs no work."""
    return isinstance(result, dict) and result.get("ok") is False and result.get("detail") == NOT_NEEDED


def summary_lines(results: dict[str, Any], mode: str = MODE_WORK_MACHINE) -> tuple[list[str], list[str]]:
    """The plain lines of a self-test and the names of the gating checks that failed (an agent never runs without its sandbox; a model host runs no agent, so nothing gates it)."""
    lines = ["Self-test of this machine:"]
    for name, text in CHECK_WORDS.items():
        item = results.get(name) or {"ok": False, "detail": "not checked"}
        label = "ok     " if item["ok"] else ("not needed" if not_needed(item) else "FAILED ")
        lines.append(f"    {label} {text} - {item['detail']}")
    if mode == MODE_MODEL_HOST:
        return lines, []
    return lines, [name for name in GATING_CHECKS if not (results.get(name) or {}).get("ok")]


def run_self_test(config: WorkerConfig, *, quick: bool = False, mode: str = MODE_WORK_MACHINE) -> dict[str, Any]:
    """The self-test results the protocol carries.  ``quick`` skips the (slower) probes and is only for tests of the surrounding code.

    A model host runs no work, so the sandbox, network, read-only-root and agent checks do not apply to it.  What it cannot show is reported as ``ok: false`` with the detail
    "not needed on a model host" (the report's check shape has no third state): never a pass, so it can never count toward approving the machine for work, and never a failure that
    stops the person.  A check that really passed stays a pass (it is true evidence)."""
    results = _run_checks(config, quick)
    if mode == MODE_MODEL_HOST:
        for name in (*GATING_CHECKS, "model_runtime"):
            if name == "model_runtime" or not results[name]["ok"]:
                results[name] = _check(False, NOT_NEEDED)
    return results


def _run_checks(config: WorkerConfig, quick: bool) -> dict[str, Any]:
    if quick:
        return {"sandbox": _check(True, "skipped"), "network": _check(True, "skipped"), "read_only_root": _check(True, "skipped"), "git": git_check(), "model_runtime": agent_check(config)}
    available, detail = probe_check_sandbox()
    network = probe_worker_network() if available else None
    return {
        "sandbox": _check(available, detail),
        "network": _check(bool(network and network.verified), network.detail if network else "not checked because the sandbox does not start"),
        "read_only_root": read_only_root_check() if available else _check(False, "not checked because the sandbox does not start"),
        "git": git_check(),
        "model_runtime": agent_check(config),
    }


def _memory_mib() -> int:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            if line.startswith("MemTotal:"):
                return max(64, int(line.split()[1]) // 1024)
    except (OSError, ValueError, IndexError):
        pass
    return 64


def _gpu_count() -> int:
    try:
        return len([item for item in Path("/proc/driver/nvidia/gpus").iterdir()])
    except OSError:
        return 0


def _version_of(program: str, *args: str) -> str | None:
    found = shutil.which(program)
    if found is None:
        return None
    try:
        done = subprocess.run([found, *args], capture_output=True, timeout=10, stdin=subprocess.DEVNULL, text=True)
    except (OSError, subprocess.SubprocessError):
        return None
    for token in (done.stdout or done.stderr).split():
        if token[:1].isdigit():
            return "".join(char for char in token if char.isalnum() or char in "._+-")[:60] or None
    return None


PROC_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
PROC_VMSTAT = Path("/proc/vmstat")
PROC_MEMINFO = Path("/proc/meminfo")


def _vmstat_counter(path: Path, key: str) -> int:
    for line in path.read_text(encoding="ascii").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == key:
            return int(parts[1])
    raise ValueError(key)


def telemetry(*, boot_id_path: Path = PROC_BOOT_ID, vmstat_path: Path = PROC_VMSTAT, meminfo_path: Path = PROC_MEMINFO, page_size: Callable[[], int] | None = None) -> dict[str, Any]:
    """FC-46a: read-only numbers a controller can compare over time (restarts of the machine, memory kills, swap).  A number that cannot be read is left out and named, never guessed as 0."""
    out: dict[str, Any] = {}
    missing: list[str] = []

    def attempt(name: str, read: Callable[[], Any]) -> None:
        try:
            out[name] = read()
        except (OSError, ValueError, KeyError, IndexError, UnicodeError):
            missing.append(name)

    def boot_id() -> str:
        value = boot_id_path.read_text(encoding="ascii").strip()
        if not value or len(value) > 64 or not all(char.isalnum() or char == "-" for char in value):
            raise ValueError("boot_id")
        return value

    def swap_used() -> int:
        values = {}
        for line in meminfo_path.read_text(encoding="ascii").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("SwapTotal:", "SwapFree:"):
                values[parts[0]] = int(parts[1])
        used = (values["SwapTotal:"] - values["SwapFree:"]) * 1024
        if used < 0:
            raise ValueError("swap")
        return used

    def swap_out() -> int:
        size = (page_size or (lambda: os.sysconf("SC_PAGE_SIZE")))()
        return _vmstat_counter(vmstat_path, "pswpout") * size

    attempt("boot_id", boot_id)
    attempt("oom_kill", lambda: _vmstat_counter(vmstat_path, "oom_kill"))
    attempt("swap_used_bytes", swap_used)
    attempt("swap_out_bytes", swap_out)
    out["could_not_read"] = missing
    return out


def facts(challenge: str | None = None, config: WorkerConfig | None = None) -> dict[str, Any]:
    toolchains = []
    for name, program, args in (("python", "python3", ("--version",)), ("git", "git", ("--version",))):
        version = _version_of(program, *args)
        if version:
            toolchains.append({"name": name, "version": version})
    # FC-34.1: this worker honours an agent configuration a controller sends with a job.  It says so in the toolchains of its report (an existing field), which an older controller reads as one more
    # toolchain and ignores; a controller that has the feature sends a configuration only to a worker that says this.
    toolchains.append({"name": "agent-configuration", "version": "1"})
    sampled = telemetry()      # sampled now, after any challenge was stored, so the echo proves the sample is newer than the challenge
    if challenge:
        sampled["challenge"] = challenge
    report = {
        "os": "linux" if platform.system().lower() == "linux" else platform.system().lower() or "linux",
        "arch": _ARCHITECTURES.get(platform.machine().lower(), platform.machine().lower() or "x86_64"),
        "cpu_cores": max(1, os.cpu_count() or 1), "memory_mib": _memory_mib(), "gpu_count": _gpu_count(), "worker_version": __version__,
        "hostname_label": socket.gethostname()[:60], "toolchains": toolchains, "telemetry": sampled,
    }
    features = features_of(config, WORKER_FEATURES)      # (RC-F2: adds "folders" only when the gate in folders_report.py lets it, which no build does yet)
    if features:      # RC-P0: compatibility evidence only; sent only when there is something to say, because a controller from before RC-P0 refuses the member
        report["features"] = features
    executable = getattr(config, "agent_executable", None)
    if executable:
        try:
            version, digest = _identity_of(executable)
            report["agent_tool"] = {"adapter_id": RUNTIME_ADAPTER_ID, "version": version, "sha256": digest}
        except Exception:  # noqa: BLE001 - never guess: an unreadable program is simply not reported
            pass
    return report


def endpoint_reports(config: WorkerConfig, *, observer: IdentityObserver | None = None) -> list[dict[str, Any]]:
    from ..inference_policy import InferenceNetworkPolicy
    policy = InferenceNetworkPolicy.from_body(config.inference_network_policy) if config.inference_network_policy else None
    reports = []
    for item in config.endpoints:
        try:
            healthy = endpoint_healthy(item.url, expected_model_id=item.served_model_id, **({} if policy is None else {"policy": policy}))
        except Exception:  # noqa: BLE001 - an unhealthy answer is the report
            healthy = False
        report = {"name": item.name, "model_identity": item.model_identity, "served_model_id": item.served_model_id, "healthy": bool(healthy), "context_capacity": item.context_capacity}
        report["identity"] = (observer or default_observer()).observe(config, item)      # FC-43g: names and digests only; a controller before FC-43g refuses it, so upgrade the controller first
        reports.append(report)
    return reports


def build_report(config: WorkerConfig, *, self_test: dict[str, Any] | None = None, quick: bool = False, challenge: str | None = None) -> dict[str, Any]:
    return {"facts": facts(challenge, config), "self_test": self_test if self_test is not None else run_self_test(config, quick=quick), "endpoints": endpoint_reports(config)}
