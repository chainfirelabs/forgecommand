"""``forgecommand setup kubernetes``: the kind node step of the pod-profile answer (FC-41.4 UN1, slice 5a).

A pod that runs the controller's checks and implementation work (the chart's ``security.checkSandbox.profile``) needs two things on every node of a local kind cluster:
the check profile file under the kubelet's seccomp folder, and no mount under ``/sys/devices/virtual/dmi/id`` (kind mounts files there, which stops the container runtime
mounting sysfs for a pod with ``hostUsers: false``).  A node whose ``/sys`` is read-only stops that mount too, so it also needs ``/sys`` writable.  This step checks all
three on every node, and after the person's yes it puts the file there, unmounts what is mounted and remounts a read-only ``/sys`` read-write.

Rules it keeps: argument lists only, never a shell string; the commands are shown before they run; nothing is written to a node without the person's yes; a version, a
mount list or a file that cannot be read is a plain refusal, never a guess.  The unmount list is read from the node's own mount table, never hard-coded.
"""
from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Sequence
from pathlib import Path

from .setup_kubernetes import KUBERNETES_COMMAND, NODE_PROFILE_STEP, RESUME_COMMAND, Choices, Cluster, brief, kind_engine, kind_node_names
from .setup_wizard import FactResult, Step, StepContext, WizardError

NODE_PROFILE_DIR = "/var/lib/kubelet/seccomp/forgecommand"
NODE_PROFILE_PATH = NODE_PROFILE_DIR + "/check-sandbox.json"
PACKAGED_PROFILE = Path(__file__).resolve().parent / "data" / "forgecommand-check-sandbox.json"      # same bytes as deploy/security/seccomp/forgecommand-check-sandbox.json
DMI_FOLDER = "/sys/devices/virtual/dmi/id"
SYS_REMOUNT_OPTIONS = "remount,rw,nosuid,nodev,noexec"
KIND_NODE_PROFILE_STEP = "cluster-kind-node-profile"
MAX_PROFILE_BYTES = 1 << 20
_MOUNT_ESCAPE = re.compile(r"\\([0-7]{3})")


def profile_file() -> Path:
    """The check profile this package ships (``data/forgecommand-check-sandbox.json``, kept byte-identical to ``deploy/security/seccomp/`` by a test).  It comes with the
    installed program itself, so it does not depend on the chart being a folder or a packaged ``.tgz``.  A plain refusal when it is not a regular file."""
    found = PACKAGED_PROFILE
    if found.is_symlink() or not found.is_file():
        raise WizardError(f"The check profile file this program ships ({found}) was not found, so it cannot be put on the nodes and nothing was changed. "
                          f"Install ForgeCommand again from the bundle you trust, or choose job at the check isolation question (checks only), then run `{RESUME_COMMAND}`.")
    return found


def profile_digest(path: Path) -> str:
    """The sha256 (hex) of the profile file; a file that cannot be read, or is far larger than a profile, is a plain refusal."""
    try:
        data = path.read_bytes()
    except OSError:
        raise WizardError(f"The check profile file {path} could not be read, so nothing was changed. Check the file, then run `{RESUME_COMMAND}`.") from None
    if not data or len(data) > MAX_PROFILE_BYTES:
        raise WizardError(f"The check profile file {path} is empty or far larger than a profile, so it was not used and nothing was changed. Get the file again from the bundle you trust, then run `{RESUME_COMMAND}`.")
    return hashlib.sha256(data).hexdigest()


def dmi_mount_points(mountinfo: str) -> list[str]:
    """The mount points at or under the DMI folder, in the order the node's mount table lists them (a later line is mounted on top).  Escapes such as ``\\040`` are decoded.
    A line that is not a mount table line is ignored; the caller refuses a table with none at all."""
    found: list[str] = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        point = _MOUNT_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), fields[4])
        if point == DMI_FOLDER or point.startswith(DMI_FOLDER + "/"):
            found.append(point)
    return found


def sys_read_only(mountinfo: str) -> bool:
    """Whether the node's ``/sys`` is mounted read-only, from its mount table (the last ``/sys`` line is the one on top)."""
    options = None
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[4] == "/sys":
            options = fields[5].split(",")
    return options is not None and "ro" in options


class _Node:
    """What one node showed: whether it holds the profile file with the verified digest, the DMI mount points it still has, and whether its /sys is read-only."""

    def __init__(self, name: str, has_profile: bool, mounts: list[str], *, sys_read_only: bool = False) -> None:
        self.name, self.has_profile, self.mounts, self.sys_read_only = name, has_profile, mounts, sys_read_only

    @property
    def ready(self) -> bool:
        return self.has_profile and not self.mounts and not self.sys_read_only


def _engine(cluster: Cluster) -> str:
    engine = kind_engine(cluster)
    if engine not in ("docker", "podman"):
        raise WizardError(f"kind runs on {brief(engine)!r} here, and this setup can only reach the nodes through docker or podman, so nothing was changed. "
                          "Use a kind cluster on docker or podman, or choose job at the check isolation question (checks only), then run the setup again.")
    return engine


def _nodes(cluster: Cluster, kind: str) -> list[str]:
    nodes, err = kind_node_names(cluster, kind)
    if not nodes:
        raise WizardError(f"kind did not list the nodes of {kind!r} ({brief(err) or 'no nodes'}), so the check profile cannot be checked on them and nothing was changed. Check that the cluster is running, then choose retry.")
    return nodes


def _inspect(cluster: Cluster, engine: str, node: str, digest: str) -> _Node:
    code, mountinfo, err = cluster.run([engine, "exec", node, "cat", "/proc/1/mountinfo"])
    if code != 0 or not any(len(line.split()) >= 5 for line in mountinfo.splitlines()):
        raise WizardError(f"The mount list of the node {node} could not be read ({brief(err) or 'it was empty'}), so it is not known whether the node can run the check profile and nothing was changed. "
                          f"Check that {engine} runs and the cluster is up, then choose retry.")
    mounts = dmi_mount_points(mountinfo)
    code, out, _err = cluster.run([engine, "exec", node, "sha256sum", NODE_PROFILE_PATH])       # a missing file is a non-zero exit: not there yet
    found = re.match(r"([0-9a-f]{64})\s", out) if code == 0 else None
    return _Node(node, found is not None and found.group(1) == digest, mounts, sys_read_only=sys_read_only(mountinfo))


def _survey(cluster: Cluster, kind: str, digest: str) -> tuple[str, list[_Node]]:
    engine = _engine(cluster)
    return engine, [_inspect(cluster, engine, node, digest) for node in _nodes(cluster, kind)]


def _plan(engine: str, source: Path, nodes: Sequence[_Node]) -> list[list[str]]:
    """Every command the act runs, as argument lists: per node make the folder, copy the file, unmount each DMI mount point (the top-most mount first), then remount a
    read-only /sys read-write."""
    plan: list[list[str]] = []
    for node in nodes:
        plan.append([engine, "exec", node.name, "mkdir", "-p", NODE_PROFILE_DIR])
        plan.append([engine, "cp", str(source), f"{node.name}:{NODE_PROFILE_PATH}"])
        plan.extend([engine, "exec", node.name, "umount", point] for point in reversed(node.mounts))
        if node.sys_read_only:
            # With /sys read-only on the node, the kernel refuses a new sysfs for a pod with its own user namespace.
            plan.append([engine, "exec", node.name, "mount", "-o", SYS_REMOUNT_OPTIONS, "/sys"])
    return plan


def _show(context: StepContext, plan: Sequence[Sequence[str]]) -> None:
    context.say("This is exactly what will run on your machine:")
    context.say_commands(*(" ".join(shlex.quote(part) for part in argv) for argv in plan))


def kind_node_profile_step(cluster: Cluster, choices: Choices) -> Step:
    """The step for a ``kind-NAME`` context with the pod-profile answer; for any other context or answer it is already done."""

    def kind() -> str:
        return cluster.context[len("kind-"):] if cluster.context.startswith("kind-") and choices.sandbox == "pod-profile" else ""

    def check(context: StepContext) -> FactResult:
        name = kind()
        if not name:
            return FactResult(True, "The check profile is not put on nodes by this setup for this cluster and answer.")
        _engine_name, nodes = _survey(cluster, name, profile_digest(profile_file()))
        lacking = [node.name for node in nodes if not node.ready]
        if lacking:
            return FactResult(False, f"The check profile is not ready on: {', '.join(lacking)}.")
        return FactResult(True, f"The check profile is on every node of {name!r}, nothing is mounted over the DMI folder and /sys is writable.")

    def act(context: StepContext) -> None:
        name = kind()
        if not name:
            return
        source = profile_file()
        digest = profile_digest(source)
        engine, nodes = _survey(cluster, name, digest)
        todo = [node for node in nodes if not node.ready]
        if not todo:
            return
        plan = _plan(engine, source, todo)
        context.say(f"Pods that run checks and implementation work need the check profile on every node of the kind cluster {name!r} (sha256 {digest}), and nothing mounted over {DMI_FOLDER}. "
                    f"Nodes to change: {', '.join(node.name for node in todo)}.")
        context.say("kind mounts files over the DMI folder, which stops the container runtime mounting sysfs for a pod with its own user namespace; the unmount lasts until the node restarts "
                    "(run the setup again then). It also lets that node's containers see the host machine's real product identifier.")
        if any(node.sys_read_only for node in todo):
            context.say("/sys is read-only on some of these nodes, and the kernel will not mount a new sysfs for a pod with its own user namespace while it is, so the setup "
                        "remounts /sys read-write (still nosuid, nodev, noexec). This also lasts until the node restarts.")
        _show(context, plan)
        if not context.choice("kind_node_profile", "Put the check profile on these nodes and unmount those files now?", default=False):
            raise WizardError("You chose not to change the nodes, so nothing was written to them. Pods that run checks and implementation work will not start without it. "
                              f"Run `{RESUME_COMMAND}` and say yes when you are ready, or run `{KUBERNETES_COMMAND}` and choose job (checks only).")
        for argv in plan:
            code, _out, err = cluster.run(argv)
            if code != 0:
                raise WizardError(f"`{' '.join(argv[:4])} ...` failed ({brief(err)}). Some nodes may already hold the profile; running the setup again checks them and does only what is missing. "
                                  f"Check that {engine} runs and the cluster is up, then choose retry.")
        _engine_name, after = _survey(cluster, name, digest)
        lacking = [node.name for node in after if not node.ready]
        if lacking:
            raise WizardError(f"The commands ran, but the check profile is still not ready on: {', '.join(lacking)} (the file is missing, differs, or something is still mounted over {DMI_FOLDER}). "
                              "Nothing else was changed. Check the nodes with the commands shown above, then choose retry.")

    return Step(KIND_NODE_PROFILE_STEP,"Put the check profile on the kind nodes", "install and configure", check, act)


def node_install_command(source: Path) -> str:
    """The one command to run on each node of a real cluster (it makes the folder and sets the mode itself)."""
    return " ".join(shlex.quote(part) for part in ("sudo", "install", "-D", "-m", "0644", str(source), NODE_PROFILE_PATH))


def cluster_node_profile_step(cluster: Cluster, choices: Choices) -> Step:
    """The step for a context that is not a kind cluster with the pod-profile answer: it shows the file, its sha256 and the one command per node, then asks whether the nodes have it.
    This setup cannot reach the nodes of a real cluster, so it cannot verify the answer; the check is done only after the person's yes.  Any other context or answer is already done."""

    def applies() -> bool:
        return choices.sandbox == "pod-profile" and not cluster.context.startswith("kind-")

    def check(context: StepContext) -> FactResult:
        if not applies():
            return FactResult(True, "The check profile is not put on nodes by this setup for this cluster and answer.")
        if choices.nodes_have_profile:
            return FactResult(True, "You said the check profile is on every node. This setup cannot verify that on a real cluster.")
        return FactResult(False, "The check profile has not been confirmed on the nodes.")

    def act(context: StepContext) -> None:
        if not applies():
            return
        source = profile_file()
        digest = profile_digest(source)
        context.say(f"Pods that run checks and implementation work need the check profile file on every node of this cluster. This setup cannot reach your nodes, so you put it there. "
                    f"The file is {source} (sha256 {digest}). On each node run:")
        context.say_commands(node_install_command(source))
        context.say("Copy the file to the node first if you run that command there. The kubelet reads the profile from that folder when it starts a pod; it needs Kubernetes 1.33 or newer.")
        if not context.choice("nodes_have_profile", "Is the check profile on every node?", default=False):
            raise WizardError("The check profile is not on the nodes yet, so the pod that runs checks and implementation work would not start, and nothing was installed. "
                              f"Put the file on every node with the command shown above, then run `{RESUME_COMMAND}` and say yes; "
                              f"or run `{KUBERNETES_COMMAND}` and choose job (checks only).")
        choices.nodes_have_profile = True

    return Step(NODE_PROFILE_STEP, "Put the check profile on the cluster's nodes", "install and configure", check, act)
