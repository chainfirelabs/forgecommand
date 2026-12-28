"""The pod-only runtime path: an agent in a Kubernetes pod that cannot give it a user namespace (Stage 18b, D-045).  A LOWER TRUST LEVEL.

On a machine or in a cluster that can, an agent runs inside the worker's sandbox: its own user namespace, no network except one bridge to its model server, the system folders and
everything but its working copy read-only.  Some clusters cannot give a pod a user namespace, so the sandbox cannot start there.  D-045 allows such a cluster and says so everywhere:
this module is how the agent runs there.

What is **different** here, and only this:

* the agent program is started directly (no bubblewrap), with a small fixed environment and its working directory set to its read-only view of the files;
* the commands it asks to run (its listed checks, approved one at a time, exactly as before) are started directly, with the same fixed argument lists and the same output caps;
* the agent talks to its model server directly (there is no relay), and the **network policy of the cluster is its only network restriction**.

What is **not** different: the agent still reaches the working copy only through the supervisor's mediated, scope-checked, one-time-approved file operations; every command is still
approved one at a time; the result is still only evidence that the controller quarantines, re-creates, verifies and reviews.

**Not reachable by accident.**  A path that runs agents without the sandbox is built here only from a ``PodOnlyAttestation``, which can be made only by a process that the pod command marked
as a single-job pod, from a grant that says ``pod-only`` and a cluster setting that says the same.  That is a guard against taking this path by mistake from some other process; it is not
a proof against code that is already running as the worker.  The supervisor (a separate process) refuses to run an unsandboxed agent unless it is given the attestation's secret nonce in
its environment, and a regular worker (``forgecommand-worker run``) refuses any grant that says pod-only.

**What this level is not.**  The agent runs as the same user as the worker, in the same pod, with no sandbox between them.  The worker keeps its job key and certificate, its runner
token and its files under that user, and takes the usual same-user precautions (it is marked not dumpable, so its memory and ``/proc`` entries are closed to the agent), but nothing
here makes the agent unable to open files of the pod or start processes of its own.  So on a pod-only cluster everything the worker reports is as untrusted as the agent.  What still
holds is outside the pod: the pod's certificate is good for its one step and is revoked when the step ends; the network policy of the cluster is the pod's only network restriction; and
the result is only evidence that the controller quarantines, re-creates from a bundle, scope-checks, verifies and reviews.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import secrets
import signal
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from ..errors import PolicyBlocked
from .acp import ACP_AGENT_TOOLS, BubblewrapTerminalExecutor, CommandSpec, OMPACPLaunch
from .workspace_view import WorkspaceView

NONCE_ENVIRONMENT = "FORGECOMMAND_POD_ONLY_NONCE"
POD_MODE_ENVIRONMENT = "FORGECOMMAND_POD_MODE"
LOWER_TRUST_WORDS = "lower trust: no user namespace"
POD_ONLY_AGENT_TOOLS = ACP_AGENT_TOOLS   # the pod-only agent is launched with the same tools as the sandboxed one (FC-20.5a: named once)


class PodOnlyRefused(PolicyBlocked):
    """The pod-only runtime was asked for from somewhere it is not allowed, or for something that does not say pod-only."""


@dataclass(frozen=True)
class PodOnlyAttestation:
    """The one thing that unlocks the pod-only runtime.  Make it with ``issue``; it holds a nonce that exists only in this process (and the supervisor it starts)."""

    job_id: str
    nonce: str

    @property
    def nonce_sha256(self) -> str:
        return hashlib.sha256(self.nonce.encode("utf-8")).hexdigest()

    @classmethod
    def issue(cls, *, environ: Mapping[str, str], grant: Mapping[str, Any], expected: str) -> "PodOnlyAttestation":
        """Only a process the pod command marked as a single-job pod, whose cluster and grant both say pod-only, gets one (the mark keeps another process from taking this path by mistake)."""
        if environ.get(POD_MODE_ENVIRONMENT) != "1":
            raise PodOnlyRefused("The pod-only runtime is only for a single-job Kubernetes pod; this process is not one, so the agent was not run without its sandbox.")
        if expected != "pod-only" or grant.get("isolation") != "pod-only":
            raise PodOnlyRefused("This step was not approved for the pod-only runtime (its cluster or its grant does not say pod-only), so the agent was not run without its sandbox.")
        return cls(job_id=str(grant["job_id"]), nonce=secrets.token_hex(24))

    def supervisor_environment(self) -> dict[str, str]:
        return {NONCE_ENVIRONMENT: self.nonce}


def make_not_dumpable() -> bool:
    """Best effort, Linux only: mark this process not dumpable, so a process of the same user (the agent) cannot read its memory, its environment or its open files through ``/proc``.  True when
    the kernel accepted it.  (It is hardening, not a boundary: the agent still runs as the same user.)"""
    try:
        return ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) == 0     # PR_SET_DUMPABLE
    except Exception:  # noqa: BLE001
        return False


def _status_field(pid: int, field: str) -> str | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace").splitlines():
            if line.startswith(field + ":"):
                return line.split(":", 1)[1].split()[0]
    except OSError:
        return None
    return None


def stop_every_other_process() -> list[int]:
    """In a pod-only pod, "the agent is stopped" has to mean more than the agent's own process group: a program the agent started may have left its group (a daemon).  Before the work done so
    far is bundled, every other process of this user in the pod is ended, except this process and the ones it descends from.  Returns the processes that were signalled.  Linux only; called
    only from the pod command."""
    own, user = os.getpid(), str(os.getuid())
    if _status_field(1, "Uid") != user:
        # Only inside a pod is the first process this user's own (the worker, or the pod's init running as the same user). On an
        # ordinary machine process 1 belongs to the system, and ending "every other process of this user" there would end the
        # person's whole session: never do it outside a pod.
        return []
    keep = {own}
    walker = own
    for _ in range(64):                                        # (the processes this one descends from: its parent chain)
        parent = _status_field(walker, "PPid")
        if not parent or not parent.isdigit() or int(parent) <= 0 or int(parent) in keep:
            break
        keep.add(int(parent))
        walker = int(parent)
    signalled: list[int] = []
    for _round in range(3):
        found = False
        try:
            names = os.listdir("/proc")
        except OSError:
            return signalled
        for name in names:
            if not name.isdigit() or int(name) in keep:
                continue
            uid = _status_field(int(name), "Uid")
            if uid != user:
                continue
            try:
                os.kill(int(name), signal.SIGKILL)
                found = True
                if int(name) not in signalled:
                    signalled.append(int(name))
            except OSError:
                continue
        for pid in signalled:                                   # (an orphan the dead parent left is this process's child now: collect it)
            try:
                os.waitpid(pid, os.WNOHANG)
            except OSError:
                pass
        if not found:
            break
        time.sleep(0.2)
    return signalled


def supervisor_may_run_without_sandbox(configuration: Mapping[str, Any], environ: Mapping[str, str]) -> bool:
    """The supervisor's own check: an unsandboxed run needs the nonce the pod's attestation made, matching the digest in the configuration."""
    claimed = configuration.get("pod_only_nonce_sha256")
    nonce = environ.get(NONCE_ENVIRONMENT, "")
    return isinstance(claimed, str) and bool(nonce) and secrets.compare_digest(hashlib.sha256(nonce.encode("utf-8")).hexdigest(), claimed)


def build_launch(attestation: PodOnlyAttestation, *, job_id: str, omp_executable: Path, worktree: Path, configuration_root: Path, state_dir: Path, model_identity: str, runtime_limit: int,
                 read_scope: Iterable[str], write_scope: Iterable[str], workspace_view: Path) -> OMPACPLaunch:
    """The agent's launch, without the sandbox: the same arguments the sandbox would pass the program, started directly from its read-only view of the files."""
    if not isinstance(attestation, PodOnlyAttestation):
        raise PodOnlyRefused("The pod-only runtime needs a pod's attestation.")
    if attestation.job_id != job_id:
        raise PodOnlyRefused("This pod's attestation was made for a different step, so the agent was not run without its sandbox.")
    if not omp_executable.is_absolute() or not omp_executable.is_file() or runtime_limit < 1 or not model_identity:
        raise PodOnlyRefused("The pod-only runtime needs the installed agent program, a model and a time limit.")
    view = WorkspaceView.create(workspace_view, worktree=worktree, read_scope=read_scope, write_scope=write_scope)
    config = configuration_root.resolve()
    arguments = (
        "/usr/bin/env", "-C", str(view.root.resolve()), str(omp_executable.resolve()), "--config", str(config / "models.yml"), "--config", str(config / "base.yml"),
        "--model", model_identity, "--no-extensions", "--no-skills", "--no-rules", "--no-lsp", "--no-pty", "--tools", ",".join(POD_ONLY_AGENT_TOOLS),
        "--max-time", str(runtime_limit), "--approval-mode", "always-ask", "acp",
    )
    environment = {"HOME": str(state_dir.resolve()), "PI_CODING_AGENT_DIR": str(state_dir.resolve()), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    return OMPACPLaunch(arguments=arguments, environment=environment, inference_forward=None, workspace_view=str(view.root.resolve()))


@dataclass(frozen=True)
class DirectCommand:
    """A command already approved by the mediator, started directly (a fixed argument list, never a shell)."""

    arguments: tuple[str, ...]
    cwd: str
    writable_worktree: bool = False
    kind: str = "pod-only-direct"


def direct_command_builder(view: Path, worktree: Path):
    """The mediator's hook: turn an approved ``CommandSpec`` into a direct command run from the read-only view (a git inspection runs from the working copy, read-only by its fixed arguments)."""
    def build(spec: CommandSpec, _worktree: Path) -> DirectCommand:
        if spec.writable_worktree:
            raise PodOnlyRefused("worker terminal commands may not receive a writable worktree")
        if spec.kind == "skill-command":
            raise PodOnlyRefused("a pod-only command never runs an approved skill script (those run only in the networkless command sandbox)")
        if not os.path.isabs(spec.executable):
            raise PodOnlyRefused("a pod-only command needs an absolute program path")
        cwd = worktree if spec.kind == "git-inspect" else view
        return DirectCommand(arguments=(spec.executable, *spec.arguments), cwd=str(cwd.resolve()))
    return build


class DirectTerminalExecutor(BubblewrapTerminalExecutor):
    """Runs approved commands directly.  Everything else about a terminal (the caps, the time limit, the output digest, cancellation) is the sandboxed executor's own."""

    def _require_permitted(self, command: Any) -> None:
        if not isinstance(command, DirectCommand) or not command.arguments or not os.path.isabs(command.arguments[0]):
            raise PodOnlyRefused("a pod-only terminal runs only approved direct commands")

    @staticmethod
    def _process_environment(command: Any) -> dict[str, str]:
        return {"HOME": "/tmp", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONPYCACHEPREFIX": "/tmp/pycache", "PYTHONDONTWRITEBYTECODE": "1",
                "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
