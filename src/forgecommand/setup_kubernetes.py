"""``forgecommand setup kubernetes``: the host half of the Kubernetes setup (FC-41.4a3a; contract D1, D2, D4, D6 as amended by r1-S1, S7, S8).

It runs on the person's own machine and drives their ``kubectl`` and ``helm`` as argument lists (never a shell), as steps of the same wizard engine and look the other setup
paths use.  The steps: check the cluster context, ask the questions that shape the chart (where the model server runs, how checks are isolated), pin the image, make the
namespace, write ``values.yaml`` and show it, then install the release (or repair this wizard's own failed one).  FC-41.4a3c1: then it reads the one host action the pod
asked for (restart, reconfigure or import-repository) through a fixed read-only argv, shows the argv, asks yes, runs it, and attaches the person's terminal to the wizard in the pod.  FC-41.4a3c2: import-repository stops the controller, streams a git bundle of a clean local repository into a short-lived importer pod that holds the state volume, and always removes the pod and starts the controller again.

Rules it keeps:

* Every ``kubectl`` call carries ``--context`` (and ``--kubeconfig`` when one was named); every ``helm`` call carries ``--kube-context`` (and ``--kubeconfig``).  The person's kubeconfig
  is never written.  No context is a plain stop.
* ``values.yaml`` lives in the wizard's own state folder (0700, the file 0600), holds no secret and is shown before anything is installed.  Typed answers reach it only as checked
  values; nothing typed is ever put on a command line with ``--set``.
* ``helm install --wait --timeout``; never ``helm upgrade --install``, never ``--atomic``, never ``helm uninstall``.  A release this wizard did not stamp is refused, naming the upgrade
  path.  The wizard's own failed or pending release is repaired only by ``helm upgrade`` (without ``--wait``) of the same chart with the same shown ``values.yaml``, after a yes.
  A StatefulSet does not replace a pod that never became ready when only its template changes, so then, and only if the release's one pod (``<release>-0``, owned by the stamped
  StatefulSet) is not ready and runs another image than the template names, the wizard shows ``kubectl delete pod`` of exactly that pod and runs it after its own separate yes
  (the stored data is kept; a no stops, naming ``--resume``).  It then waits with ``kubectl rollout status``.  A claim, another pod and another release are never touched.
* Nothing is pushed and no registry login is made.  Another release, a claim or a namespace that already exists is never touched without the person's yes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any, BinaryIO, TextIO

from .kube_pod_spec import SANDBOX_PROFILE      # the profile file the chart documents; the person copies it to the nodes (the pod half only verifies it)
from .repositories import SUPPORTED_PROVIDERS
from .setup_wizard import (
    EXIT_EXCEPT_AGENT_TOOL,
    EXIT_NOT_COMPLETE,
    SCHEMA_VERSION,
    HOST_ACTIONS,
    Answers,
    CommandRunner,
    FactResult,
    Session,
    Step,
    StepContext,
    WizardError,
    clean,
    installed_launcher,
    load_answers,
    resolve_look,
    run_wizard,
    secure_state_root,
)

KUBERNETES_COMMAND = "forgecommand setup kubernetes"
RESUME_COMMAND = KUBERNETES_COMMAND + " --resume"
ROLLOUT_TIMEOUT = "10m"
ROLLED_BACK_KEY = "rolled_back_to"                      # in that record when it was made by a failed upgrade's rollback: the revision the release was rolled back to
REPAIR_RECORD = "repair-pending.json"                    # in the state folder: a repair upgrade was made and its pod has not been settled yet (a no, a failure or an interruption)
POD_CONTAINER = "forgecommand"
DEFAULT_RELEASE = "forgecommand"
DEFAULT_NAMESPACE = "forgecommand"
STAMP_ANNOTATION = "forgecommand-setup-wizard"       # on the pod template of the release's StatefulSet; the value is the stamp kept in the state folder
STAMP_RECORD = "release-stamp.json"
VALUES_NAME = "values.yaml"
CARRIED_NAME = "values.carried.yaml"                     # options set on the release with Helm, handed to one upgrade as a second -f file (never the saved values.yaml)
NAMESPACE_LABEL = "app.kubernetes.io/managed-by=forgecommand-setup"
HELM_TIMEOUT = "10m"
COMMAND_TIMEOUT_SECONDS = 900
IMPORT_TIMEOUT_SECONDS = 3600          # streaming a repository bundle into the importer may take a while
PLACEMENTS = ("none", "this-network", "elsewhere")
SANDBOXES = ("job", "pod-profile")
POD_PROFILE_MINIMUM = (1, 33)           # the first Kubernetes minor whose pods can set hostUsers false together with the check profile (UN1)
_DNS_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_DNS_SUBDOMAIN = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")        # a storage class or claim name (DNS-1123 subdomain)
_DEFAULT_CLASS_ANNOTATIONS = ("storageclass.kubernetes.io/is-default-class", "storageclass.beta.kubernetes.io/is-default-class")
_NAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?")        # the chart schema's pattern for a listener name
_IMAGE = re.compile(r"(?P<repository>[a-z0-9][a-z0-9._/:-]*[a-z0-9])@(?P<digest>sha256:[0-9a-f]{64})")
_LOCAL_IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?")
_REPOSITORY = re.compile(r"[a-z0-9][a-z0-9._/-]*")       # an image repository with no tag and no digest
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
DEFAULT_REPOSITORY = "forgecommand"
CHECKER_NAME = "install_check.py"                       # scripts/install_check.py: the one reader of an image archive's digest (install.sh uses it too)


# ----------------------------------------------------------------------------- the person's kubectl, helm and kind


@dataclass
class Cluster:
    """The pinned target.  ``context`` is empty until the first step has resolved it."""

    kubeconfig: str = ""
    context: str = ""
    env: Mapping[str, str] = field(default_factory=dict)
    interactive: Callable[[Sequence[str], Mapping[str, str]], int] | None = None     # the runner that gives the person's terminal to a child; None: the real one

    def kubectl(self, *args: str) -> list[str]:
        return ["kubectl", *(["--kubeconfig", self.kubeconfig] if self.kubeconfig else []), "--context", self.context, *args]

    def helm(self, *args: str) -> list[str]:
        return ["helm", *(["--kubeconfig", self.kubeconfig] if self.kubeconfig else []), "--kube-context", self.context, *args]

    def run(self, argv: Sequence[str]) -> tuple[int, str, str]:
        """One child as an argument list.  A missing program or a timeout is a plain refusal, never a guess."""
        if not self.env.get("PATH") or shutil.which(argv[0], path=self.env.get("PATH")) is None:
            raise WizardError(f"The program `{argv[0]}` was not found on this machine. The Kubernetes setup needs kubectl and helm (and kind and a container engine for a local kind cluster). "
                              f"Install {argv[0]}, then run `{KUBERNETES_COMMAND}` again.")
        try:
            done = subprocess.run(list(argv), capture_output=True, text=True, env=dict(self.env), timeout=COMMAND_TIMEOUT_SECONDS, check=False, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise WizardError(f"`{argv[0]}` did not finish in {COMMAND_TIMEOUT_SECONDS // 60} minutes, so it was stopped. Check the cluster is reachable, then run `{KUBERNETES_COMMAND}` again.") from None
        except OSError:
            raise WizardError(f"`{argv[0]}` could not be started. Check that it runs on its own, then run `{KUBERNETES_COMMAND}` again.") from None
        return done.returncode, done.stdout[:65536], done.stderr[:65536]

    def run_with_input(self, argv: Sequence[str], source: str | BinaryIO, timeout: int = IMPORT_TIMEOUT_SECONDS) -> tuple[int, str, str]:
        """Like ``run`` but the child's standard input is the file ``source`` (opened here, read by the child as far as it wants).  A child that exits without reading it all
        (the pod already holds this checkout) is not an error here: the file handle is simply closed and the exit code and output are judged by the caller.  ``source`` may also be
        an already-open binary handle, which is streamed as it is and left open for its owner to close."""
        if not self.env.get("PATH") or shutil.which(argv[0], path=self.env.get("PATH")) is None:
            raise WizardError(f"The program `{argv[0]}` was not found on this machine. Install it, then run `{RESUME_COMMAND}` again.")
        try:
            if isinstance(source, str):
                with open(source, "rb") as handle:
                    done = subprocess.run(list(argv), stdin=handle, capture_output=True, text=True, env=dict(self.env), timeout=timeout, check=False)
            else:
                done = subprocess.run(list(argv), stdin=source, capture_output=True, text=True, env=dict(self.env), timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            raise WizardError(f"`{argv[0]}` did not finish in {timeout // 60} minutes, so it was stopped. Run `{RESUME_COMMAND}` again.") from None
        except (OSError, BrokenPipeError):
            raise WizardError(f"`{argv[0]}` could not be started or its input could not be read. Run `{RESUME_COMMAND}` again.") from None
        return done.returncode, done.stdout[:65536], done.stderr[:65536]

    def attach(self, argv: Sequence[str]) -> int:
        """One child that keeps the person's terminal (inherited stdio); its exit code is returned as it is.  Not captured, not timed out: the person is typing into it."""
        if self.interactive is not None:
            return self.interactive(argv, self.env)
        if not self.env.get("PATH") or shutil.which(argv[0], path=self.env.get("PATH")) is None:
            raise WizardError(f"The program `{argv[0]}` was not found on this machine. Install it, then run `{RESUME_COMMAND}` again.")
        try:
            return subprocess.run(list(argv), env=dict(self.env), check=False).returncode
        except KeyboardInterrupt:
            return 130
        except OSError:
            raise WizardError(f"`{argv[0]}` could not be started. Check that it runs on its own, then run `{RESUME_COMMAND}` again.") from None


def _brief(text: str) -> str:
    return " ".join(clean(text).split())[:300]


brief = _brief      # for the sibling module that holds the kind node step


@dataclass
class Choices:
    """What the steps decided in this run; each step's fact check reads it, so a run that starts again asks again."""

    namespace: str = ""
    release: str = DEFAULT_RELEASE
    context_confirmed: bool = False
    namespace_ready: bool = False
    placement: str = ""
    worker_names: list[str] = field(default_factory=list)
    worker_node_port: int = 0              # the port on every node machines connect to; only for this-network (NodePort), else 0
    sandbox: str = ""
    image: dict[str, str] = field(default_factory=dict)
    values_ready: bool = False
    installed: bool = False
    chart: str = ""
    image_archive: str = ""        # a staged image archive (install.sh --kubernetes) and the digest it must record
    image_digest: str = ""
    image_repository: str = ""
    action_done: bool = False      # the pod's pending host action was carried out (or none was waiting) in this run
    attached_code: int | None = None       # the pod wizard's exit code when this run attached to it
    persistence_class: str = ""            # storage settings the stored values hold; each is kept only when non-empty
    projects_class: str = ""
    projects_claim: str = ""
    storage_checked: bool = False          # the storage class question was settled in this run
    adopted: bool = False                  # the shape and image were read back from the stored values of this setup's own deployed release
    nodes_have_profile: bool = False       # the person said the check profile is on every node of a cluster this setup cannot reach (FC-41.4 UN1 5b)
    listener_host_done: bool = False       # the listener behind an Ingress was given its public host name in this run (or needed none)


def _checker_script(env: Mapping[str, str]) -> Path | None:
    """``scripts/install_check.py`` of the installer that started this setup (FORGECOMMAND_INSTALLER) or of the source tree this package sits in; None when neither has one."""
    candidates: list[Path] = []
    installer = env.get("FORGECOMMAND_INSTALLER", "")
    if installer.startswith("/"):
        candidates.append(Path(installer).parent / "scripts" / CHECKER_NAME)
    candidates.append(Path(__file__).resolve().parents[2] / "scripts" / CHECKER_NAME)
    for found in candidates:
        if found.is_file() and not found.is_symlink():
            return found
    return None


def archive_index_digest(path: str, env: Mapping[str, str]) -> str:
    """The digest an image archive records for its one image, read by the installer's own checker (never reimplemented here).  Anything else is a plain refusal."""
    checker = _checker_script(env)
    if checker is None:
        raise WizardError("The checker that reads an image archive (scripts/install_check.py) was not found next to the installer or the source folder, so the image cannot be verified and nothing was loaded. "
                          "Run the setup from the whole ForgeCommand folder it came in (for a bundle, with `./install.sh --kubernetes --bundle \"<path-to-bundle>\" --expected-sha256 \"<digest>\"`), or push the image to your registry and give its reference at the image question.")
    try:
        done = subprocess.run([sys.executable, "-I", str(checker), "--image-index-digest", path], capture_output=True, text=True, timeout=300, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        raise WizardError("The image archive could not be read, so nothing was loaded. Check that the file is a complete image archive, then choose retry.") from None
    found = re.fullmatch(r"image_digest=(sha256:[0-9a-f]{64})", done.stdout.strip())
    if done.returncode != 0 or found is None:
        reason = _brief(done.stderr.removeprefix("ERROR: ")) or "it is not an image archive"
        raise WizardError(f"The image archive could not be verified ({reason}). Nothing was loaded or installed. Save the image again with a container engine that writes the OCI layout "
                          "(Docker 25 or newer with its containerd image store), or use an install bundle, then choose retry.")
    return found.group(1)


# ----------------------------------------------------------------------------- steps


def _context_step(cluster: Cluster, choices: Choices) -> Step:
    def discover() -> tuple[str, str]:
        if cluster.context:
            name = cluster.context
        else:
            code, out, _err = cluster.run(["kubectl", *(["--kubeconfig", cluster.kubeconfig] if cluster.kubeconfig else []), "config", "current-context"])
            name = out.strip() if code == 0 else ""
        if not name or len(name) > 253 or not name.isprintable():
            raise WizardError("kubectl has no current context, so there is no cluster to install into. Nothing was changed. "
                              f"Choose one with `kubectl config use-context NAME`, or run `{KUBERNETES_COMMAND} --context NAME`, then run it again.")
        probe = Cluster(cluster.kubeconfig, name, cluster.env)
        code, out, _err = cluster.run(probe.kubectl("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"))
        server = out.strip() if code == 0 else ""
        if not server:
            raise WizardError(f"The context {_brief(name)!r} does not name a cluster server, so it cannot be used. Nothing was changed. "
                              f"Choose a working context with `kubectl config use-context NAME`, then run `{KUBERNETES_COMMAND}` again.")
        return name, _brief(server)

    def check(context: StepContext) -> FactResult:
        return FactResult(choices.context_confirmed, "The cluster is confirmed." if choices.context_confirmed else "The cluster must be confirmed in this run.")

    def act(context: StepContext) -> None:
        name, server = discover()
        namespace = str(context.value("namespace", "The namespace to install into (lower-case letters, digits and dashes)", default=choices.namespace or DEFAULT_NAMESPACE))
        if not _DNS_LABEL.fullmatch(namespace):
            raise WizardError(f"{_brief(namespace)!r} is not a usable namespace name. Use lower-case letters, digits and dashes, for example forgecommand, then choose retry.")
        context.say(f"Context: {_brief(name)}")
        context.say(f"Cluster server: {server}")
        context.say(f"Namespace: {namespace}")
        if not context.confirm_plan("ForgeCommand will be installed into this cluster using your kubectl and helm. Your kubeconfig is not changed.", verb="use this cluster"):
            raise WizardError("You chose not to use this cluster, so nothing was changed. Choose another context with `kubectl config use-context NAME` and run the setup again.")
        cluster.context, choices.namespace, choices.context_confirmed = name, namespace, True
        choices.release = recorded_release(context.state_root, name, namespace)

    return Step("cluster-context", "Check the cluster", "prerequisites", check, act)


def _ask_shape(cluster: Cluster, context: StepContext, choices: Choices) -> None:
    """The two host pre-install questions (model placement, check isolation); used by the install and again by a reconfigure."""
    context.say("Where will the model server run? none = not yet (the controller will not listen for machines); this-network = a machine on this network; elsewhere = outside this network.")
    placement = str(context.value("model_placement", "Model server: none, this-network or elsewhere", default="none")).strip().lower()
    if placement not in PLACEMENTS:
        raise WizardError(f"{_brief(placement)!r} is not one of none, this-network or elsewhere. Choose one of those, then choose retry.")
    names: list[str] = []
    if placement != "none":
        raw = str(context.value("worker_names", "Names or addresses machines use to reach the controller, separated by commas (for example 10.0.0.20 or controller.example.test)"))
        names = [part.strip() for part in raw.split(",") if part.strip()]
        if not names or len(names) > 16 or len(set(names)) != len(names) or not all(_NAME.fullmatch(name) for name in names):
            raise WizardError("The names must be one to sixteen different host names or addresses, separated by commas, for example 10.0.0.20,controller.example.test. Nothing was changed; choose retry.")
    node_port = 0
    if placement == "this-network":
        raw_port = str(context.value("worker_node_port", "Port on every node that machines connect to (Kubernetes' usual range is 30000-32767)", default="30943")).strip()
        if not raw_port.isascii() or not raw_port.isdigit() or not 1 <= int(raw_port) <= 65535:
            raise WizardError(f"{_brief(raw_port)!r} is not a port number. Give a whole number from 1 to 65535 (Kubernetes' usual range is 30000-32767), then choose retry. Nothing was changed.")
        node_port = int(raw_port)
    context.say("How are the controller's checks isolated? pod-profile = checks and implementation work run inside the controller pod; it needs Kubernetes 1.33 or newer and the check "
                "profile on every node (the next steps offer to put it there on a local kind cluster). job = checks only, each in its own short-lived Kubernetes Job (adds a namespaced Role); "
                "this install then cannot run or qualify implementation work, and the setup inside the pod stops at the agent step.")
    sandbox = str(context.value("check_sandbox", "Check isolation: pod-profile or job", default="pod-profile")).strip().lower()
    if sandbox not in SANDBOXES:
        raise WizardError(f"{_brief(sandbox)!r} is not job or pod-profile. Choose one of those, then choose retry.")
    if sandbox == "pod-profile":
        require_pod_profile_version(cluster)
    choices.placement, choices.worker_names, choices.worker_node_port, choices.sandbox = placement, names, node_port, sandbox


def server_version(cluster: Cluster) -> tuple[int, int] | None:
    """The cluster server's (major, minor) from ``kubectl version -o json``; a minor such as ``33+`` reads as 33.  None when it cannot be read as exactly that (the caller fails closed)."""
    code, out, _err = cluster.run(cluster.kubectl("version", "-o", "json"))
    if code != 0:
        return None
    try:
        server = json.loads(out)["serverVersion"]
        major, minor = re.fullmatch(r"(\d{1,3})\+?", str(server["major"])), re.fullmatch(r"(\d{1,3})\+?", str(server["minor"]))
    except (ValueError, KeyError, TypeError):
        return None
    return (int(major.group(1)), int(minor.group(1))) if major and minor else None


def require_pod_profile_version(cluster: Cluster) -> None:
    """The pod-profile answer needs a server of ``POD_PROFILE_MINIMUM`` or newer; a lower or unreadable version is a plain refusal before anything is installed."""
    wanted = ".".join(str(part) for part in POD_PROFILE_MINIMUM)
    found = server_version(cluster)
    if found is None:
        raise WizardError(f"The Kubernetes version of this cluster could not be read, and pod-profile needs {wanted} or newer, so nothing was installed. Check that you can reach the cluster "
                          "(`kubectl version`), then choose retry, or choose job (checks only; implementation work cannot run in this install).")
    if found < POD_PROFILE_MINIMUM:
        raise WizardError(f"This cluster runs Kubernetes {found[0]}.{found[1]}, and pod-profile needs {wanted} or newer, so nothing was installed. "
                          f"Use a cluster at {wanted} or newer, or choose job: checks only as Kubernetes Jobs, and this install cannot run implementation work.")


def _stored_name(stored: dict[str, Any], section: str, key: str) -> str:
    """A storage name read back from the stored values: absent is empty; anything that is not a DNS-1123 name raises ValueError (the caller's plain refusal)."""
    block = stored.get(section)
    if block is None:
        return ""
    value = block[key] if key in block else ""
    if not isinstance(value, str) or (value and not _DNS_SUBDOMAIN.fullmatch(value)):
        raise ValueError(key)
    return value


def stored_shape(stored: dict[str, Any], namespace: str, release: str) -> Choices:
    """The shape (placement, names, sandbox, image, storage names) a values file holds, as Choices.  Anything this setup would not have written raises ValueError, KeyError, TypeError or
    AttributeError; the caller then compares ``build_values`` of the result with ``stored`` to be sure the file is exactly what this setup writes."""
    listener = stored["workerListener"]
    if listener.get("enabled") is False:
        placement, names, node_port = "none", [], 0
    else:
        placement = {"NodePort": "this-network", "LoadBalancer": "elsewhere"}[listener["service"]["type"]]
        names = list(listener["names"])
        node_port = listener["service"]["nodePort"] if placement == "this-network" else 0
        if placement == "this-network" and (type(node_port) is not int or not 1 <= node_port <= 65535):
            raise ValueError("nodePort")
    return Choices(namespace=namespace, release=release, placement=placement, worker_names=names, worker_node_port=node_port, sandbox="job" if "verification" in stored else "pod-profile",
                   image={key: str(value) for key, value in stored["image"].items()}, persistence_class=_stored_name(stored, "persistence", "storageClassName"),
                   projects_class=_stored_name(stored, "projects", "storageClassName"), projects_claim=_stored_name(stored, "projects", "existingClaim"))


def recorded_release(root: Path, context: str, namespace: str) -> str:
    """The release this setup manages in this context and namespace: the one its own record (release-stamp.json) names, so a restored release handed over to this setup is managed like
    the first; DEFAULT_RELEASE when there is no record for this context and namespace."""
    try:
        path = root / STAMP_RECORD
        if path.is_file() and not path.is_symlink():
            known = json.loads(path.read_text(encoding="utf-8"))
            if (isinstance(known, dict) and known.get("context") == context and known.get("namespace") == namespace and re.fullmatch(r"[0-9a-f]{32}", str(known.get("stamp", "")))
                    and isinstance(known.get("release"), str) and _DNS_LABEL.fullmatch(known["release"]) and len(known["release"]) <= 40):
                return known["release"]
    except (OSError, ValueError):
        pass
    return DEFAULT_RELEASE


def _adopt_stored_shape(cluster: Cluster, choices: Choices, root: Path) -> bool:
    """A rerun or ``--resume`` of this setup's own deployed release: the shape (placement, names, sandbox) and image are read back from the stored values.yaml, so nothing is asked again
    and the file is not rewritten; only a reconfigure changes the shape.  False when there is no stored file or no deployed, stamped release (then the questions are asked as on a fresh install).
    A stored file that is not exactly what this setup writes is a plain refusal, never a guess."""
    path = root / VALUES_NAME
    if path.is_symlink() or not path.is_file():
        return False
    stamp = _stamp(root, cluster, choices)
    facts = release_facts(cluster, choices, stamp)
    if facts.status != "deployed" or not facts.stamped:
        return False
    refusal = (f"The saved settings {path} could not be read back, so nothing was asked and nothing was changed. "
               f"Run `{RESUME_COMMAND}` again after restoring that file from your backup, or start over with `{KUBERNETES_COMMAND}` in a different --state-root.")
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
        candidate = stored_shape(stored, choices.namespace, choices.release)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise WizardError(refusal) from None
    if build_values(candidate, stamp) != stored:
        raise WizardError(refusal)
    choices.placement, choices.worker_names, choices.worker_node_port, choices.sandbox, choices.image, choices.values_ready = (
        candidate.placement, candidate.worker_names, candidate.worker_node_port, candidate.sandbox, candidate.image, True)
    choices.adopted = True
    choices.persistence_class, choices.projects_class, choices.projects_claim = candidate.persistence_class, candidate.projects_class, candidate.projects_claim
    return True


def _questions_step(cluster: Cluster, choices: Choices) -> Step:
    def check(context: StepContext) -> FactResult:
        if not (choices.placement and choices.sandbox) and _adopt_stored_shape(cluster, choices, context.state_root):
            return FactResult(True, "The install shape is read back from the saved settings of the deployed release; only a reconfigure changes it.")
        done = bool(choices.placement and choices.sandbox)
        return FactResult(done, "Both questions are answered." if done else "Two questions shape the install.")

    def act(context: StepContext) -> None:
        _ask_shape(cluster, context, choices)

    return Step("cluster-choices", "Choose the install shape", "install and configure", check, act)


def _repository_of(local: str) -> str:
    return local.rsplit(":", 1)[0] if ":" in local.rsplit("/", 1)[-1] else local


def _registry_name(repository: str) -> str:
    """The name a container runtime gives a repository written the short way (docker.io/library/NAME, docker.io/TEAM/NAME), as the nodes list it."""
    head, _slash, rest = repository.partition("/")
    if rest and ("." in head or head == "localhost"):
        return repository
    return f"docker.io/{repository}" if rest else f"docker.io/library/{repository}"


def kind_engine(cluster: Cluster) -> str:
    """The container engine kind runs on (KIND_EXPERIMENTAL_PROVIDER, else docker); the caller refuses one other than docker or podman."""
    return cluster.env.get("KIND_EXPERIMENTAL_PROVIDER", "") or "docker"


def kind_node_names(cluster: Cluster, kind: str) -> tuple[list[str], str]:
    """(the node names ``kind get nodes`` lists for the cluster, the error text).  The names are empty when kind failed, listed none or listed a name that is not a plain container name."""
    code, out, err = cluster.run(["kind", "get", "nodes", "--name", kind])
    nodes = out.split()
    if code != 0 or not nodes or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", node) for node in nodes):
        return [], err
    return nodes, err


def _name_digest_on_nodes(cluster: Cluster, kind: str, digest: str, repository: str) -> None:
    """``kind load image-archive`` leaves the image on each node under its tag only, so a pod that pins ``repository@digest`` (pullPolicy Never) is never found (FC-41.4b1: ErrImageNeverPull).
    Give the loaded image the digest name too, on every node, with the container engine kind runs on (docker, or podman when kind is told so).  Only an image whose own name is this
    repository and whose manifest digest is the verified one is named; anything else is a plain refusal before anything is installed."""
    provider = kind_engine(cluster)
    if provider not in ("docker", "podman"):
        raise WizardError(f"kind runs on {_brief(provider)!r} here, and this setup can only give the loaded image its digest name through docker or podman, so nothing was installed. "
                          "Use a kind cluster on docker or podman, or push the image to your own registry and give its reference at the image question.")
    nodes, err = kind_node_names(cluster, kind)
    if not nodes:
        raise WizardError(f"The image was loaded, but kind did not list the nodes of {kind!r} ({_brief(err) or 'no nodes'}), so it cannot be named by its digest and nothing was installed. Check that the cluster is running, then choose retry.")
    wanted = _registry_name(repository)
    for node in nodes:
        code, out, err = cluster.run([provider, "exec", node, "ctr", "--namespace=k8s.io", "images", "ls", "-q", f"target.digest=={digest}"])
        if code != 0:
            raise WizardError(f"The image was loaded, but {provider} could not ask the node {node} for it ({_brief(err)}), so it cannot be named by its digest and nothing was installed. Check that {provider} runs, then choose retry.")
        tagged = [line for line in out.split() if not line.startswith("sha256:") and line.rpartition(":")[0] == wanted]
        if len(tagged) != 1:
            raise WizardError(f"The node {node} holds the image archive, but not under the name {wanted}:TAG that the repository {repository!r} means, so the cluster could not run it by its digest and nothing was installed. "
                              f"Name the image {repository}:TAG when the bundle is built (or give the repository the archive carries with --image-reference), then run the setup again.")
        code, _out, err = cluster.run([provider, "exec", node, "ctr", "--namespace=k8s.io", "images", "tag", "--force", tagged[0], f"{wanted}@{digest}"])
        if code != 0:
            raise WizardError(f"The image was loaded, but {provider} could not name it by its digest on the node {node} ({_brief(err)}), so nothing was installed. Choose retry.")


def _load_archive_into_kind(cluster: Cluster, context: StepContext, choices: Choices, kind: str, archive: str, expected: str | None, repository: str) -> None:
    """Re-read the archive's own digest, refuse a mismatch before anything is loaded, load it with ``kind load image-archive`` and pin repository, digest and pullPolicy Never."""
    digest = archive_index_digest(archive, cluster.env)
    if expected is not None and digest != expected:
        raise WizardError(f"The image archive records the digest {digest}, not the {expected} that was given, so it was not loaded and nothing was installed. "
                          "It may have been changed or replaced since it was checked. Get the image archive again from the bundle you trust, then run the setup again.")
    context.say(f"Loading the image into the kind cluster {kind} (digest {digest}). Nothing is pushed anywhere.")
    code, _out, err = cluster.run(["kind", "load", "image-archive", archive, "--name", kind])
    if code != 0:
        raise WizardError(f"kind could not load the image ({_brief(err)}). Nothing was installed. Check that the cluster {kind!r} is running, then choose retry.")
    _name_digest_on_nodes(cluster, kind, digest, repository)
    choices.image = {"repository": repository, "digest": digest, "pullPolicy": "Never"}


def _parse_reference(reference: str) -> dict[str, str]:
    """A pushed image reference pinned by digest, split into the chart's registry, repository and digest; anything else is a plain refusal."""
    found = _IMAGE.fullmatch(reference)
    if found is None:
        raise WizardError("The image must end in @sha256: and its 64 hex digits, so the cluster runs exactly the build you chose (a tag can be moved). "
                          "Nothing was changed. Push the image to your registry yourself, copy its digest, and choose retry. This setup never pushes an image or signs in to a registry.")
    repository = found["repository"]
    head, _slash, rest = repository.partition("/")
    registry = head if rest and ("." in head or ":" in head or head == "localhost") else ""
    path = rest if registry else repository
    if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*", path):
        raise WizardError("The image name must be lower-case letters, digits and . _ / - with no tag in front of the digest. Nothing was changed; choose retry.")
    return {"registry": registry, "repository": path, "digest": found["digest"]}


def _image_step(cluster: Cluster, choices: Choices) -> Step:
    def check(context: StepContext) -> FactResult:
        return FactResult(bool(choices.image), "The image is pinned by digest." if choices.image else "The image must be named and pinned by digest.")

    def act(context: StepContext) -> None:
        kind = cluster.context[len("kind-"):] if cluster.context.startswith("kind-") else ""
        archive = choices.image_archive
        if archive:
            if kind and context.choice("load_into_kind", f"This is the kind cluster {kind!r}. Load the image archive {archive} into it?", default=False):
                _load_archive_into_kind(cluster, context, choices, kind, archive, choices.image_digest, choices.image_repository or DEFAULT_REPOSITORY)
                return
            context.say("This setup loads an image archive only into a local kind cluster. For any other cluster, push the archive's image to your own registry with your own tools "
                        f"(this setup never pushes or signs in), then give the pushed reference below; its digest should be {choices.image_digest}.")
        elif kind and context.choice("load_into_kind", f"This is the kind cluster {kind!r}. Load the image from this machine's container engine into it?", default=False):
            local = str(context.value("image_local", "Name of the local image to load (for example forgecommand:1.0)")).strip()
            if not _LOCAL_IMAGE.fullmatch(local):
                raise WizardError(f"{_brief(local)!r} is not a usable local image name. Give it like forgecommand:1.0, then choose retry.")
            # The image is saved to a private temporary file (a 0700 folder, the file 0600), read once for its digest and loaded from there, and always removed.
            work = Path(tempfile.mkdtemp(prefix="forgecommand-image-"))
            try:
                saved = work / "image.tar"
                os.close(os.open(saved, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
                code, _out, _err = cluster.run(["docker", "save", "--output", str(saved), local])
                if code != 0:
                    raise WizardError(f"The local image {_brief(local)!r} was not found, so its digest cannot be pinned. Build or load it into your container engine first, then choose retry.")
                _load_archive_into_kind(cluster, context, choices, kind, str(saved), None, _repository_of(local))
            finally:
                shutil.rmtree(work, ignore_errors=True)
            return
        reference = str(context.value("image", "The image you already pushed, pinned by digest (for example registry.example.test/forgecommand@sha256:<64 hex digits>)")).strip()
        choices.image = _parse_reference(reference)

    return Step("cluster-image", "Pin the image", "install and configure", check, act)


def _namespace_step(cluster: Cluster, choices: Choices) -> Step:
    def state() -> str:
        code, out, err = cluster.run(cluster.kubectl("get", "namespace", choices.namespace, "-o", "json"))
        if code == 0:
            try:
                labels = json.loads(out).get("metadata", {}).get("labels", {}) or {}
            except (ValueError, AttributeError):
                raise WizardError("kubectl's answer about the namespace could not be read, so it was not used. Nothing was changed. Choose retry.") from None
            key, _eq, value = NAMESPACE_LABEL.partition("=")
            return "ours" if labels.get(key) == value else "exists"
        if "not found" in err.lower() or "notfound" in err.lower():
            return "absent"
        raise WizardError(f"kubectl could not read the namespace ({_brief(err)}). Nothing was changed. Check you can reach the cluster, then choose retry.")

    def check(context: StepContext) -> FactResult:
        found = state()
        if found == "ours":
            return FactResult(True, f"The namespace {choices.namespace!r} was made by this setup.")
        if found == "exists" and choices.namespace_ready:
            return FactResult(True, f"The existing namespace {choices.namespace!r} is used, as you agreed.")
        return FactResult(False, f"The namespace {choices.namespace!r} does not exist yet." if found == "absent" else f"The namespace {choices.namespace!r} already exists and was not made by this setup.")

    def act(context: StepContext) -> None:
        found = state()
        if found == "absent":
            context.say(f"The namespace {choices.namespace!r} will be created and labeled {NAMESPACE_LABEL}.")
            if not context.confirm_plan("Create it?", verb="create the namespace"):
                raise WizardError("You chose not to create the namespace, so nothing was changed. Run the setup again when you are ready.")
            code, _out, err = cluster.run(cluster.kubectl("create", "namespace", choices.namespace))
            if code != 0:
                raise WizardError(f"The namespace could not be created ({_brief(err)}). Check that your account may create namespaces, then choose retry.")
            code, _out, err = cluster.run(cluster.kubectl("label", "namespace", choices.namespace, NAMESPACE_LABEL))
            if code != 0:
                raise WizardError(f"The namespace was created but could not be labeled ({_brief(err)}). Choose retry; the existing namespace is then used only after your yes.")
            choices.namespace_ready = True
        elif found == "exists":
            context.say(f"The namespace {choices.namespace!r} already exists and holds things this setup did not create. Only ForgeCommand's own objects will be added; nothing else is touched.")
            if not context.confirm_plan("Use the existing namespace?", verb="use it"):
                raise WizardError("You chose not to use the existing namespace, so nothing was changed. Choose another name with --namespace or at the question, then run the setup again.")
            choices.namespace_ready = True

    return Step("cluster-namespace", "Prepare the namespace", "install and configure", check, act)


def _write_private(root: Path, name: str, text: str) -> Path:
    """The state folder 0700 and the file 0600, replaced atomically; a symbolic link in the way is refused."""
    secure_state_root(root)
    target = root / name
    if target.is_symlink():
        raise WizardError(f"{target} is a symbolic link, so it was not written. Remove the link or choose another place with --state-root.")
    fd, temporary = tempfile.mkstemp(prefix=name + ".", dir=root)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(temporary, target)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise WizardError(f"{target} could not be written. Check that you can write in {root}, or choose another place with --state-root.") from None
    return target


def _stamp(root: Path, cluster: Cluster, choices: Choices) -> str:
    """The stamp kept in the state folder for this release, namespace and context; a new random one when none matches."""
    path = root / STAMP_RECORD
    try:
        if path.is_file() and not path.is_symlink():
            known = json.loads(path.read_text(encoding="utf-8"))
            if (isinstance(known, dict) and known.get("release") == choices.release and known.get("namespace") == choices.namespace
                    and known.get("context") == cluster.context and re.fullmatch(r"[0-9a-f]{32}", str(known.get("stamp", "")))):
                return str(known["stamp"])
    except (OSError, ValueError):
        pass
    stamp = secrets.token_hex(16)
    _write_private(root, STAMP_RECORD, json.dumps({"release": choices.release, "namespace": choices.namespace, "context": cluster.context, "stamp": stamp}, indent=2) + "\n")
    return stamp


def build_values(choices: Choices, stamp: str) -> dict[str, Any]:
    """The first ``values.yaml``: secure defaults (listener off, no cloud; SHADOW is the controller's own default) plus exactly the answers.  No secret, no free text beyond checked names."""
    image: dict[str, Any] = {key: value for key, value in choices.image.items() if value}
    values: dict[str, Any] = {"image": image, "listener": {"enabled": False}, "podAnnotations": {STAMP_ANNOTATION: stamp}}
    if choices.placement == "none":
        values["workerListener"] = {"enabled": False}
    else:
        service: dict[str, Any] = {"type": "NodePort" if choices.placement == "this-network" else "LoadBalancer"}
        if choices.placement == "this-network":
            service["nodePort"] = choices.worker_node_port
        values["workerListener"] = {"enabled": True, "names": list(choices.worker_names), "service": service}
    if choices.persistence_class:
        values["persistence"] = {"storageClassName": choices.persistence_class}
    projects = {key: value for key, value in (("storageClassName", choices.projects_class), ("existingClaim", choices.projects_claim)) if value}
    if projects:
        values["projects"] = projects
    if choices.sandbox == "job":
        values["verification"] = {"jobFallback": {"enabled": True}}
        values["networkPolicy"] = {"enabled": True}
    else:
        values["security"] = {"checkSandbox": {"profile": SANDBOX_PROFILE}}
    return values


def _storage_classes(cluster: Cluster) -> tuple[list[str], list[str]] | None:
    """(all class names, default class names) from the cluster; None when the cluster would not list them (forbidden, failed or unreadable)."""
    code, out, _err = cluster.run(cluster.kubectl("get", "storageclass", "-o", "json"))
    if code != 0:
        return None
    try:
        items = json.loads(out)["items"]
        names: list[str] = []
        defaults: list[str] = []
        for item in items:
            name = str(item["metadata"]["name"])
            names.append(name)
            annotations = item["metadata"].get("annotations") or {}
            if any(annotations.get(key) == "true" for key in _DEFAULT_CLASS_ANNOTATIONS):
                defaults.append(name)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return names, defaults


def _settle_storage(cluster: Cluster, choices: Choices, context: StepContext, *, existing_release: bool) -> None:
    """Before any install or upgrade: say which storage class the data volumes use, and ask for one when the cluster has no single default.  Nobody edits values.yaml.
    A deployed release never gets a new state-volume class (its volume claim template cannot change); only the projects volume's class is set."""
    if choices.storage_checked:
        return
    need_projects = not choices.projects_claim and not choices.projects_class
    need_state = not existing_release and not choices.persistence_class
    if not (need_projects or need_state):
        named = ", ".join(sorted({name for name in (choices.persistence_class, choices.projects_class) if name}))
        context.say(f"The data volumes use the storage class {named} from the saved settings." if named else "The data volumes use the storage classes in the saved settings.")
        choices.storage_checked = True
        return
    found = _storage_classes(cluster)
    chosen = ""
    if found is None:
        context.say("The cluster would not list its storage classes (your account may not be allowed to), so this setup cannot see which one is the default.")
        raw = str(context.value("storage_class", "Storage class name for the data volumes, or - for the cluster's default class", default="")).strip()
        chosen = "" if raw in ("", "-") else raw
        if chosen and not _DNS_SUBDOMAIN.fullmatch(chosen):
            raise WizardError(f"{_brief(chosen)!r} is not a usable storage class name (lower-case letters, digits, dashes and dots). Nothing was changed. "
                              "Ask whoever runs the cluster for the class name, or give - for the default class, then choose retry.")
        context.say(f"The data volumes use the storage class {chosen}." if chosen else "The data volumes use the cluster's default storage class, if it has one.")
    else:
        names, defaults = found
        if not names:
            raise WizardError("The cluster has no storage classes, so the data volumes could not be created and nothing was changed. "
                              "Someone who runs the cluster must add a storage class (and mark one as the default), then run this setup again.")
        if len(defaults) == 1:
            context.say(f"The data volumes use the cluster's default storage class {_brief(defaults[0])}.")
        else:
            why = "has more than one default storage class" if defaults else "has no default storage class"
            context.say(f"The cluster {why}, so the data volumes need one chosen here. The classes are: {', '.join(_brief(name) for name in names)}.")
            chosen = str(context.value("storage_class", "Storage class for the data volumes", default=names[0])).strip()
            if chosen not in names:
                raise WizardError(f"{_brief(chosen)!r} is not one of this cluster's storage classes ({', '.join(_brief(name) for name in names)}), so nothing was changed. "
                                  "Choose one from that list, then choose retry.")
            context.say(f"The data volumes use the storage class {chosen}.")
    if chosen:
        if need_projects:
            choices.projects_class = chosen
        if need_state:
            choices.persistence_class = chosen
    choices.storage_checked = True


def _values_text(root: Path, cluster: Cluster, choices: Choices, plan_digest: str = "", *, force_quiesce: bool = False) -> str:
    # JSON is the YAML subset Helm reads; the wizard writes the file from checked values, so nobody edits it.
    # ``plan_digest`` is for one upgrade only: it is in the file handed to Helm for that run and never in the saved values.yaml (``_adopt_stored_shape`` compares that file with ``build_values``).
    # ``force_quiesce`` is for one upgrade only too: set only when no controller answered to be paused (none was running), so the chart's upgrade step may go on without the pause it could not get.
    values = build_values(choices, _stamp(root, cluster, choices))
    if plan_digest:
        values["migration"] = {"planDigest": plan_digest, **({"forceQuiesce": True} if force_quiesce else {})}
    return json.dumps(values, indent=2) + "\n"


# ----------------------------------------------------------------------------- options set on the release with Helm (audit P4-08)

_LISTENER_KEY = "listener"          # not a wizard answer: the wizard writes only the secure default (off), so a person's own listener options are kept
_SHOWN_CONFLICTS = 10
_WIZARD_KEYS = frozenset({"image", "podAnnotations", "workerListener", "persistence", "projects", "verification", "networkPolicy", "security"})      # the top-level keys ``build_values`` writes


def _leaves(tree: Any, prefix: tuple[str, ...] = ()) -> dict[tuple[str, ...], Any]:
    """Every leaf of a values tree by its path; an empty mapping, a list and a scalar are each one leaf."""
    if isinstance(tree, dict) and tree:
        found: dict[tuple[str, ...], Any] = {}
        for key, value in tree.items():
            found.update(_leaves(value, (*prefix, str(key))))
        return found
    return {prefix: tree}


def _nested(leaves: Mapping[tuple[str, ...], Any]) -> dict[str, Any]:
    tree: dict[str, Any] = {}
    for path, value in leaves.items():
        node = tree
        for key in path[:-1]:
            node = node.setdefault(key, {})
        node[path[-1]] = value
    return tree


def _words_of(value: Any) -> str:
    return clean(value) if isinstance(value, str) else clean(json.dumps(value))


def _saved_values(root: Path) -> dict[str, Any]:
    """The saved values.yaml: what this setup last applied to the release.  Missing or unreadable is a plain refusal (the hand-set options cannot be told apart without it)."""
    path = root / VALUES_NAME
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("file")
        saved = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(saved, dict):
            raise ValueError("shape")
        return saved
    except (OSError, ValueError):
        raise WizardError(f"The saved settings {path} could not be read, so this setup cannot tell which options were set on the release with Helm. Nothing was changed. "
                          f"Restore that file from your backup, then run `{RESUME_COMMAND}` again.") from None


def _release_values(cluster: Cluster, choices: Choices) -> dict[str, Any]:
    """The values set on the release (``helm get values``), without the one-upgrade ``migration`` subtree.  An answer that cannot be read is a refusal, never 'nothing set'."""
    code, out, _err = cluster.run(cluster.helm("get", "values", choices.release, "--namespace", choices.namespace, "-o", "json"))
    try:
        live = json.loads(out) if code == 0 else None
    except ValueError:
        live = None
    if not isinstance(live, dict):
        raise WizardError("Helm's answer about the values set on the release could not be read, so this setup cannot tell whether options were set on it with Helm. Nothing was changed. "
                          f"Check you can reach the cluster and that `helm get values {choices.release} --namespace {choices.namespace}` answers, then run `{RESUME_COMMAND}` again.")
    live.pop("migration", None)
    return live


def hand_set_options(cluster: Cluster, choices: Choices, root: Path, *, strict: bool = True) -> list[tuple[tuple[str, ...], Any]]:
    """The options a person set on this setup's release with Helm, to be kept by the next upgrade; before anything is paused, stopped or upgraded.
    Baseline: the saved values.yaml.  A leaf in the release but not in the baseline is hand-set and is carried; so is any ``listener`` leaf (the wizard writes only the secure default there).
    Any other leaf that differs from the baseline, or a baseline leaf missing from the release, is a conflict: refused, naming each key and the command that puts the release back.
    ``strict=False`` is for the repair of a failed or pending release only: there the saved file was just re-made from this run's answers (a failed install is asked again), so it is no
    longer what the release last had; a differing wizard value is then this setup's own to re-apply (it is shown before the yes), and only options under a top-level key the wizard
    never writes (and the listener) are carried, so an earlier answer of the failed attempt is never mistaken for a hand-set option."""
    baseline = _leaves(_saved_values(root))
    live = _leaves(_release_values(cluster, choices))
    carried: list[tuple[tuple[str, ...], Any]] = []
    conflicts: list[str] = []
    for path in sorted(set(baseline) | set(live)):
        key = ".".join(path)
        if path not in baseline:
            if not strict and path[0] in _WIZARD_KEYS:
                continue
            carried.append((path, live[path]))
        elif path[0] == _LISTENER_KEY:
            if path in live and live[path] != baseline[path]:
                carried.append((path, live[path]))
        elif not strict:
            continue
        elif path not in live:
            conflicts.append(f"{key} (release: not set; this setup: {_words_of(baseline[path])})")
        elif live[path] != baseline[path]:
            conflicts.append(f"{key} (release: {_words_of(live[path])}; this setup: {_words_of(baseline[path])})")
    if conflicts:
        shown = "; ".join(conflicts[:_SHOWN_CONFLICTS]) + (f"; and {len(conflicts) - _SHOWN_CONFLICTS} more" if len(conflicts) > _SHOWN_CONFLICTS else "")
        put_back = " ".join(_quote(part) for part in cluster.helm("upgrade", choices.release, choices.chart, "--namespace", choices.namespace, "--reuse-values", "-f", str(root / VALUES_NAME)))
        raise WizardError(f"The release {choices.release!r} in {choices.namespace!r} has values that differ from the ones this setup last applied, set by hand with Helm: {shown}. "
                          "Nothing was paused, stopped or changed. This setup will not overwrite a value it chose without asking, and it will not guess which one you want. "
                          f"To put the release back to this setup's values while keeping the other options you set by hand, run `{put_back}`, then run `{RESUME_COMMAND}` again.")
    return carried


def say_carried(context: StepContext, carried: Sequence[tuple[tuple[str, ...], Any]]) -> None:
    if carried:
        listing = "; ".join(f"{'.'.join(path)} = {_words_of(value)}" for path, value in carried)
        context.say(f"These options were set on the release with Helm, not by this setup, and are kept: {listing}")


def carried_arguments(root: Path, carried: Sequence[tuple[tuple[str, ...], Any]]) -> list[str]:
    """The second ``-f`` for one upgrade: a private file after the wizard's own, so a hand-set option wins.  No carried option: no file, no argument."""
    if not carried:
        return []
    path = _write_private(root, CARRIED_NAME, json.dumps(_nested(dict(carried)), indent=2) + "\n")
    return ["-f", str(path)]


def drop_carried(root: Path) -> None:
    try:
        (root / CARRIED_NAME).unlink()
    except OSError:
        pass


def _values_step(cluster: Cluster, choices: Choices) -> Step:
    def check(context: StepContext) -> FactResult:
        return FactResult(choices.values_ready, "values.yaml is written and shown." if choices.values_ready else "values.yaml is written and shown before anything is installed.")

    def act(context: StepContext) -> None:
        root = context.state_root
        # this setup's own failed or pending release already has its state volume: never give it a new state-volume class (the claim template cannot change)
        existing = release_facts(cluster, choices, _stamp(root, cluster, choices)).status != "absent"
        _settle_storage(cluster, choices, context, existing_release=existing)
        text = _values_text(root, cluster, choices)
        path = _write_private(root, VALUES_NAME, text)
        context.say(f"These are the settings the install will use ({path}):")
        context.say_commands(*text.rstrip("\n").split("\n"))
        context.say("The listener stays off (reach the controller with kubectl port-forward), cloud stays off, and the controller starts in SHADOW mode. No secret is in this file.")
        if choices.placement != "none":
            service = f"NodePort (port {choices.worker_node_port} open on every node of the cluster; machines connect to that port)" if choices.placement == "this-network" else "LoadBalancer (reachable from outside the cluster)"
            context.say(f"The worker port is published as a {service}. It accepts only TLS 1.3 connections from machines holding a client certificate this controller issued; "
                        "nothing is published until you say yes to the install.")
        choices.values_ready = True

    return Step("cluster-values", "Write and show the settings", "install and configure", check, act)


@dataclass
class ReleaseFacts:
    status: str          # "absent" or Helm's own status word (deployed, failed, pending-install, ...)
    stamped: bool


def release_facts(cluster: Cluster, choices: Choices, stamp: str) -> ReleaseFacts:
    code, out, err = cluster.run(cluster.helm("status", choices.release, "--namespace", choices.namespace, "-o", "json"))
    if code != 0:
        if "not found" in err.lower():
            return ReleaseFacts("absent", False)
        raise WizardError(f"Helm could not report on the release ({_brief(err)}). Nothing was changed. Check you can reach the cluster, then choose retry.")
    try:
        status = str(json.loads(out)["info"]["status"])
    except (ValueError, KeyError, TypeError):
        raise WizardError("Helm's answer about the release could not be read, so nothing was changed. Choose retry.") from None
    # The stamp is read from the values Helm stored for the release, so a release of this setup that failed before its StatefulSet existed is still known as its own.
    code, out, _err = cluster.run(cluster.helm("get", "values", choices.release, "--namespace", choices.namespace, "-o", "json"))
    stamped = False
    if code == 0:
        try:
            stamped = ((json.loads(out) or {}).get("podAnnotations") or {}).get(STAMP_ANNOTATION) == stamp
        except (ValueError, AttributeError):
            stamped = False
    return ReleaseFacts(status, stamped)


def _upgrade_wanted(choices: Choices) -> bool:
    """A rerun of this setup's own deployed release (its values were adopted) with a verified bundle image that is not the one the release runs."""
    return bool(choices.adopted and choices.image_digest and choices.image.get("digest") and choices.image["digest"] != choices.image_digest)


def _prior_revision(cluster: Cluster, choices: Choices) -> int:
    refusal = ("Helm did not report which revision of the release is running now, so nothing was changed and the release was not upgraded. "
               f"Check it with `helm history {choices.release} --namespace {choices.namespace}`, then choose retry.")
    code, out, _err = cluster.run(cluster.helm("status", choices.release, "--namespace", choices.namespace, "-o", "json"))
    if code != 0:
        raise WizardError(refusal)
    try:
        revision = json.loads(out)["version"]
    except (ValueError, KeyError, TypeError):
        raise WizardError(refusal) from None
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise WizardError(refusal)
    return revision


PLAN_STATUSES = ("UP_TO_DATE", "FRESH_INSTALL", "UPGRADE_REQUIRED")      # the statuses ``forgecommand upgrade plan`` reports; anything else in a pod's answer is refused
_PLAN_DIGEST = re.compile(r"[0-9a-f]{64}")
_MAX_PENDING_STEPS = 1000


@dataclass
class MigrationPlan:
    """What the new image's ``upgrade plan`` said about the state volume, after this setup checked it.  ``digest`` is set only when a migration is pending (the only case that needs one)."""
    status: str
    target: int
    current: int | None = None
    steps: int = 0
    digest: str = ""
    backup_folder: str = ""


@dataclass
class _Stop:
    """What an upgrade has done to the running controller so far, so every way out says what is true and starts it again when it was only stopped for the check."""
    paused: bool = False
    stopped: bool = False
    launched: bool = False        # Helm has been asked to upgrade: from then on the release (not this setup) brings the pod back
    migration: bool = False


def _exec_in_pod(cluster: Cluster, choices: Choices, *words: str) -> list[str]:
    return cluster.kubectl("exec", "-n", choices.namespace, pod_name(choices), "-c", POD_CONTAINER, "--", "forgecommand", "--root", STATE_ROOT_IN_POD, *words)


def _resume_words(cluster: Cluster, choices: Choices) -> str:
    resume, workers = (" ".join(_quote(part) for part in _exec_in_pod(cluster, choices, *words)) for words in (("resume",), ("workers", "resume")))
    return f"`{resume}` and `{workers}`"


def _whole(value: object, low: int) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and low <= value <= 100000 else None


def parse_upgrade_plan(output: str) -> MigrationPlan:
    """The pod's ``upgrade plan`` answer is untrusted text.  Only a JSON object with a known status, whole-number schema versions and (when a migration is pending) a 64-digit hexadecimal
    digest is accepted; anything else is a plain refusal, so no digest the pod invented ever reaches Helm."""
    refusal = ("The new image's upgrade plan was not in the expected form, so no upgrade was made and no digest was passed on. "
               "Check that the image is the ForgeCommand image from this bundle, then run the setup again.")
    found = _json_of(output)
    if found is None:
        raise WizardError(refusal)
    status, target, current = found.get("status"), _whole(found.get("target_schema"), 1), _whole(found.get("current_schema"), 0)
    if status not in PLAN_STATUSES or target is None:
        raise WizardError(refusal)
    folder = found.get("backup_destination")
    backup = _brief(folder) if isinstance(folder, str) else ""
    if status == "FRESH_INSTALL":
        return MigrationPlan("FRESH_INSTALL", target, backup_folder=backup)
    if current is None:
        raise WizardError(refusal)
    if status == "UP_TO_DATE":
        if current != target:
            raise WizardError(refusal)
        return MigrationPlan("UP_TO_DATE", target, current, backup_folder=backup)
    pending, digest = found.get("pending_migrations"), found.get("plan_digest")
    if not (isinstance(pending, list) and 0 < len(pending) <= _MAX_PENDING_STEPS and current < target and isinstance(digest, str) and _PLAN_DIGEST.fullmatch(digest)):
        raise WizardError(refusal)
    return MigrationPlan("UPGRADE_REQUIRED", target, current, len(pending), digest, backup)


def _plan_in_pod(cluster: Cluster, choices: Choices, argvs: Mapping[str, list[str]]) -> MigrationPlan:
    """One short-lived pod of the NEW image on the state volume (the plan only reads it), always removed again, whatever the plan said."""
    ns, plan_pod = choices.namespace, argvs["name"][0]
    problem: WizardError | None = None
    plan: MigrationPlan | None = None
    cluster.run(argvs["delete"])        # a pod left by an earlier interrupted run; nothing to delete is fine
    try:
        code, _out, err = cluster.run(argvs["create"])
        if code != 0:
            raise WizardError(f"The pod that makes the upgrade plan could not be created ({_brief(err)}), so no upgrade was made and the data volume is untouched.")
        code, _out, err = cluster.run(argvs["ready"])
        if code != 0:
            raise WizardError(f"The pod that makes the upgrade plan did not become ready ({_brief(err)}). If the cluster cannot pull the new image, load or push it first. "
                              f"Look at it with `kubectl describe pod {plan_pod} -n {ns}`. No upgrade was made and the data volume is untouched.")
        code, out, err = cluster.run(argvs["plan"])
        if code != 0:
            raise WizardError(f"The new image refused to make the upgrade plan ({_refusal_words(out) or _brief(err) or f'exit code {code}'}), so no upgrade was made and the data volume is untouched.")
        plan = parse_upgrade_plan(out)
    except WizardError as exc:
        problem = exc
    code, _out, err = cluster.run(argvs["delete"])
    if code != 0:
        gone = f"The pod {plan_pod!r} could not be removed ({_brief(err)}); remove it with `{' '.join(_quote(p) for p in argvs['delete'])}`."
        raise WizardError(f"{problem} {gone}" if problem else gone)
    if plan is None:
        raise problem or WizardError("The upgrade plan could not be made, so no upgrade was made and the data volume is untouched.")
    return plan


def _pause_and_drain(cluster: Cluster, choices: Choices) -> tuple[bool, str]:
    """Pause the controller and stop it taking new work.  Returns (whether either answered, the words for what failed; empty when both worked)."""
    results = [cluster.run(_exec_in_pod(cluster, choices, "pause")), cluster.run(_exec_in_pod(cluster, choices, "workers", "drain"))]
    if results[1][0] != 0:
        # Releases from before the `workers` command group spell it `workers-drain`; only the refusal of the current spelling leads to the older one.
        older = cluster.run(_exec_in_pod(cluster, choices, "workers-drain"))
        results[1] = older if older[0] == 0 else results[1]
    failed = [f"`{what}`: {_brief(err) or f'exit code {code}'}" for (code, _out, err), what in zip(results, ("pause", "workers drain"), strict=True) if code != 0]
    return any(code == 0 for code, _out, _err in results), "; ".join(failed)


def _running_work(cluster: Cluster, choices: Choices) -> int | None:
    """How many workers are doing work right now, from the pod's own read-only ``status``.  None when that cannot be learned: unknown is never taken for none."""
    code, out, _err = cluster.run(_exec_in_pod(cluster, choices, "--json", "status"))
    if code != 0:
        return None
    found = _json_of(out)
    count = found.get("active_worker_count") if found else None
    return count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else None


def _refuse_busy(cluster: Cluster, choices: Choices) -> None:
    """After the pause and drain, before any stop or upgrade: work that is still running is never interrupted, and nothing waits for it (the person retries)."""
    busy = _running_work(cluster, choices)
    kept = f"The controller stays paused and drained, so nothing new starts. Run `{RESUME_COMMAND}` once the running work has finished; if you give the change up instead, allow work again with {_resume_words(cluster, choices)}."
    if busy is None:
        raise WizardError("It could not be learned whether any work is still running (the pod's `forgecommand status` did not give a readable count), so nothing was stopped or upgraded. " + kept)
    if busy:
        raise WizardError(f"{busy} worker{' is' if busy == 1 else 's are'} still running work, and changing the release now would interrupt {'it' if busy == 1 else 'them'}, so nothing was stopped or upgraded. " + kept)


def _controller_running(cluster: Cluster, choices: Choices) -> bool:
    code, out, _err = cluster.run(cluster.kubectl("get", f"pod/{pod_name(choices)}", "-n", choices.namespace, "-o", "json"))
    status = (_json_of(out) or {}).get("status") if code == 0 else None
    return isinstance(status, dict) and status.get("phase") == "Running"


def _no_answer_but_running(cluster: Cluster, choices: Choices, failed: str) -> None:
    """Pause and drain both failed: go on only when no controller pod is running.  A running pod that would not pause may be coordinating work, so that refuses (unknown is never none)."""
    if _controller_running(cluster, choices):
        raise WizardError(f"The controller pod is running but would not pause or stop taking new work ({failed}), so it could not be made safe to change and nothing was stopped or upgraded. "
                          f"Look at `forgecommand status` in the pod and its log, fix the cause, then run `{RESUME_COMMAND}`.")


def _quiet_for_change(cluster: Cluster, choices: Choices, context: StepContext, state: _Stop) -> None:
    """Reconfigure and repair: pause and drain, then refuse while any worker runs.  A controller that does not answer is not coordinating anything, so the change goes on, and that is said."""
    state.paused, failed = _pause_and_drain(cluster, choices)
    if state.paused:
        _refuse_busy(cluster, choices)
    else:
        _no_answer_but_running(cluster, choices, failed)
        context.say(f"The controller could not be paused ({failed}), so it is not running and nothing is coordinating work; the check for running workers is skipped.")


def _stop_and_plan(cluster: Cluster, choices: Choices, context: StepContext, state: _Stop) -> MigrationPlan:
    """Ask once, then: pause and drain the running controller, stop it (scale to zero, data volume kept) and make the NEW image's upgrade plan against the state volume."""
    ns, release, pod = choices.namespace, workload_name(choices), pod_name(choices)
    plan_pod = f"{release}-plan"
    fields = choices.image
    reference = (f"{fields['registry']}/" if fields.get("registry") else "") + f"{fields['repository']}@{fields['digest']}"
    policy = fields.get("pullPolicy") or "IfNotPresent"
    pull_secrets = _read_fixed(cluster, choices, "image pull secrets", "{.spec.template.spec.imagePullSecrets[*].name}").split()
    if not _IMAGE_REFERENCE.fullmatch(reference) or policy not in _PULL_POLICIES or not all(re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", item) for item in pull_secrets):
        raise WizardError("The new image, as it would be named for the plan, is not in a form this setup will use, so nothing was changed. Check the image reference, then run the setup again.")
    pause, drain, status = _exec_in_pod(cluster, choices, "pause"), _exec_in_pod(cluster, choices, "workers", "drain"), _exec_in_pod(cluster, choices, "--json", "status")
    scale_down = cluster.kubectl("scale", f"statefulset/{release}", "-n", ns, "--replicas=0")
    wait_gone = cluster.kubectl("wait", "--for=delete", f"pod/{pod}", "-n", ns, f"--timeout={IMPORT_WAIT}")
    argvs: dict[str, list[str]] = {
        "name": [plan_pod],
        "create": cluster.kubectl("run", plan_pod, "-n", ns, f"--image={reference}", "--restart=Never", "--command",
                                  "--overrides=" + _importer_manifest_overrides(choices, reference, policy, pull_secrets, plan_pod, with_projects=False), "--", "sleep", "3600"),
        "ready": cluster.kubectl("wait", "--for=condition=Ready", f"pod/{plan_pod}", "-n", ns, f"--timeout={IMPORT_WAIT}"),
        "plan": cluster.kubectl("exec", "-n", ns, plan_pod, "--", "forgecommand", "--root", STATE_ROOT_IN_POD, "--json", "upgrade", "plan"),
        "delete": cluster.kubectl("delete", f"pod/{plan_pod}", "-n", ns, "--ignore-not-found", "--wait=true", f"--timeout={IMPORT_WAIT}"),
    }
    context.say("An upgrade may change the database's schema, and the chart's upgrade step can only apply a schema change that was planned against the new image. So, before anything is upgraded, "
                "this setup pauses the controller and stops it taking new work, checks that no worker is still running work (if one is, nothing is stopped), stops it (the data volume is kept), and asks the new image for its upgrade plan in a short-lived pod that only reads the "
                "state volume and is removed again. It then shows you that plan and asks again before the release is upgraded.")
    _show_argv(context, pause, drain, status, scale_down, wait_gone, argvs["create"], argvs["ready"], argvs["plan"], argvs["delete"])
    if not context.confirm_plan(f"Pause and stop the controller of {release} and make the upgrade plan?", verb="go on"):
        raise WizardError("You chose not to upgrade, so nothing was changed. Run the setup again when you are ready.")
    context.say("Pausing the controller and stopping it from taking new work.")
    state.paused, failed = _pause_and_drain(cluster, choices)
    if failed and state.paused:
        # One switch answered and the other did not: the chart's upgrade step refuses a schema change on a controller that is not both paused and drained, and by then the controller is stopped.
        raise WizardError(f"The controller answered but could not be both paused and drained ({failed}), so nothing was stopped or upgraded. An upgrade with a schema change needs both, "
                          f"so the release would be left without a running controller. Check the controller's log (`kubectl logs {pod_name(choices)} -n {choices.namespace}`), then run "
                          f"`{RESUME_COMMAND}`; to give the upgrade up instead, allow work again with {_resume_words(cluster, choices)}.")
    if failed:
        context.say(f"The running controller could not be paused and drained completely ({failed}); it may not be running. It is stopped in the next step either way, "
                    "and the chart's upgrade step runs only once nothing else holds the database.")
    if state.paused:
        _refuse_busy(cluster, choices)       # before any stop: work that is running is never interrupted
    else:
        _no_answer_but_running(cluster, choices, failed)
        context.say("No controller answered, so none is running and nothing is coordinating work; the check for running workers is skipped.")
    state.stopped = True        # from here a failure or a no starts the controller again
    for argv, failure in ((scale_down, "The controller could not be stopped"), (wait_gone, "The controller pod did not go away in time")):
        code, _out, err = cluster.run(argv)
        if code != 0:
            raise WizardError(f"{failure} ({_brief(err)}), so the release was not upgraded and the data volume is untouched.")
    return _plan_in_pod(cluster, choices, argvs)


def _describe_plan(context: StepContext, plan: MigrationPlan) -> None:
    if plan.status == "UPGRADE_REQUIRED":
        where = f" in {plan.backup_folder}" if plan.backup_folder else ""
        context.say(f"The database is at schema {plan.current} and the new image needs schema {plan.target}: {plan.steps} migration step(s) to run. The chart's upgrade step first writes a verified "
                    f"application backup{where}, then migrates the database, then starts the controller. This upgrade carries the plan's digest ({plan.digest[:16]}...) so that step can apply exactly "
                    "this plan; the digest is used for this one upgrade and is not saved. After a migration the previous image cannot read the database: to go back, restore the application backup "
                    "with `forgecommand restore apply`; do not use `helm rollback` over it.")
    elif plan.status == "UP_TO_DATE":
        context.say(f"The database is already at schema {plan.current}, which the new image supports, so no migration and no plan digest are needed.")
    else:
        context.say(f"There is no database yet; the first start creates schema {plan.target}. No migration and no plan digest are needed.")


def _paused_words(cluster: Cluster, choices: Choices, state: _Stop) -> str:
    return f" It was paused and drained for the check and stays so until you allow work again with {_resume_words(cluster, choices)}." if state.paused else ""


def _allow_work(cluster: Cluster, choices: Choices) -> str:
    """Undo the pause and the drain once the controller runs again.  Never raises; the words say what is true and, when something was refused, the exact commands."""
    problems: list[str] = []
    for what, words, older in (("resume", ("resume",), None), ("workers resume", ("workers", "resume"), ("workers-resume",))):
        try:
            code, _out, err = cluster.run(_exec_in_pod(cluster, choices, *words))
            if code != 0 and older is not None:
                # Releases from before the `workers` command group spell it `workers-resume`; only the refusal of the current spelling leads to the older one.
                code, _out, err = cluster.run(_exec_in_pod(cluster, choices, *older))
        except WizardError as exc:
            code, err = 1, str(exc)
        if code != 0:
            problems.append(f"`{what}`: {_brief(err) or f'exit code {code}'}")
    if problems:
        return f"Work could not be allowed again completely ({'; '.join(problems)}). The controller stays paused until you run {_resume_words(cluster, choices)}."
    return "Work is allowed again."


def _start_again(cluster: Cluster, choices: Choices, state: _Stop) -> str:
    """After a failure or a no that came after the controller was stopped for the plan: start it again and say what is true.  Never raises; the words say what could not be done."""
    release, ns = workload_name(choices), choices.namespace
    scale_up = cluster.kubectl("scale", f"statefulset/{release}", "-n", ns, "--replicas=1")
    rollout = cluster.kubectl("rollout", "status", f"statefulset/{release}", "-n", ns, f"--timeout={ROLLOUT_TIMEOUT}")
    try:
        code, _out, err = cluster.run(scale_up)
        if code == 0:
            code, _out, err = cluster.run(rollout)
    except WizardError as exc:
        code, err = 1, str(exc)
    if code != 0:
        return (f"The controller could not be started again ({_brief(err)}). The release {release!r} in {ns!r} may have no running pod right now; its data volume is untouched. "
                f"Start it with `{' '.join(_quote(p) for p in scale_up)}` and check it with `{' '.join(_quote(p) for p in rollout)}`, then run `{RESUME_COMMAND}`.")
    again = "The controller was started again on the image it ran before; the data volume is untouched."
    return f"{again} {_allow_work(cluster, choices)}" if state.paused else again


def _run_image_upgrade(cluster: Cluster, choices: Choices, context: StepContext) -> None:
    """Upgrade this setup's own stamped, deployed release to the verified bundle image; a failed upgrade is rolled back to the revision read first.  Nothing is uninstalled or deleted.
    Before Helm runs, the controller is paused, drained and stopped and the new image makes its upgrade plan against the state volume (in a pod of its own); a pending migration's plan digest goes
    to the chart as ``migration.planDigest`` for this one upgrade (never into the saved values.yaml), so the chart's init container can apply exactly that plan."""
    root = context.state_root
    current, target = choices.image["digest"], choices.image_digest
    previous = dict(choices.image)
    context.say(f"The release {choices.release!r} is not current. It runs the image {current}; this bundle carries {target}. "
                "It can be upgraded to the bundle's image with the same settings. Nothing is uninstalled and no data volume is deleted.")
    carried = hand_set_options(cluster, choices, root)         # before anything is loaded, paused or stopped: a value changed by hand is refused here
    say_carried(context, carried)
    kind = cluster.context[len("kind-"):] if cluster.context.startswith("kind-") else ""
    if choices.image_archive and kind and context.choice("upgrade_load_into_kind", f"This is the kind cluster {kind!r}. Load the new image archive {choices.image_archive} into it?", default=False):
        _load_archive_into_kind(cluster, context, choices, kind, choices.image_archive, target, choices.image_repository or DEFAULT_REPOSITORY)
    else:
        context.say(f"Push the bundle's image to your own registry with your own tools (this setup never pushes or signs in), then give the pushed reference; its digest must be {target}.")
        reference = str(context.value("upgrade_image", "The new image you pushed, pinned by digest (for example registry.example.test/forgecommand@sha256:<64 hex digits>)")).strip()
        image = _parse_reference(reference)
        if image["digest"] != target:
            raise WizardError(f"That image's digest is {image['digest']}, not the {target} this bundle carries, so the release was not upgraded and nothing was changed. "
                              "Push the image from this bundle, then choose retry.")
        choices.image = image
    side = "values.upgrade.yaml"
    state = _Stop()
    try:
        revision = _prior_revision(cluster, choices)
        plan = _stop_and_plan(cluster, choices, context, state)
        state.migration = plan.status == "UPGRADE_REQUIRED"
        _describe_plan(context, plan)
        forced = plan.status == "UPGRADE_REQUIRED" and not state.paused       # no controller answered, so there was none to pause: the init step then needs the force, never otherwise
        if forced:
            context.say("No controller was running to pause, so this upgrade also sets `migration.forceQuiesce: true` for this one upgrade (it is not saved): without it the chart's upgrade step refuses a "
                        "schema change on a controller that was not paused and drained. Nothing was running to be cut off, and that step writes its own verified backup before it migrates.")
        text = _values_text(root, cluster, choices, plan.digest, force_quiesce=forced)
        path = _write_private(root, side, text)
        context.say("These are the settings for the upgrade (the saved settings are replaced only if it succeeds):")
        context.say_commands(*text.rstrip("\n").split("\n"))
        argv = cluster.helm("upgrade", choices.release, choices.chart, "--namespace", choices.namespace, "-f", str(path), *carried_arguments(root, carried), "--wait", "--timeout", HELM_TIMEOUT)
        _show_argv(context, argv)
        if not context.confirm_plan(f"Upgrade the release {choices.release} to {target}?", verb="upgrade"):
            raise WizardError("You chose not to upgrade, so the release was not upgraded and the saved settings are unchanged. Run the setup again when you are ready.")
        state.launched = True
        code, _out, err = cluster.run(argv)
        if code != 0:
            # No --wait: a pod that could not start on the new image stays not ready after the rollback and the StatefulSet does not replace it, so waiting here would only run into the timeout.
            # The record is written first so that an interruption still brings --resume back to that pod; it names the revision so every later message stays true.
            rollback = cluster.helm("rollback", choices.release, str(revision), "--namespace", choices.namespace)
            _write_private(root, REPAIR_RECORD, json.dumps({"release": choices.release, "namespace": choices.namespace, "context": cluster.context, ROLLED_BACK_KEY: revision}) + "\n")
            back, _o, rollback_err = cluster.run(rollback)
            scale_up = cluster.kubectl("scale", f"statefulset/{workload_name(choices)}", "-n", choices.namespace, "--replicas=1")
            migrated = (f" The upgrade included a schema migration: if its init step (`kubectl logs {pod_name(choices)} -n {choices.namespace} -c migrate`) says it was applied, the previous image "
                        "cannot read the migrated database, so the rolled-back pod will not become ready; restore the application backup it names with `forgecommand restore apply` instead of "
                        "going further back.") if state.migration else ""
            if back != 0:
                try:
                    (root / REPAIR_RECORD).unlink()
                except OSError:
                    pass
                raise WizardError(f"Helm did not finish the upgrade ({_brief(err)}) and the rollback to revision {revision} also failed ({_brief(rollback_err)}). The release may be half-changed; "
                                  f"your data volume is untouched and the saved settings are unchanged. See the revisions with `helm history {choices.release} --namespace {choices.namespace}`, "
                                  f"then run `helm rollback {choices.release} {revision} --namespace {choices.namespace}` yourself. The controller was stopped for the plan, so check its pod with "
                                  f"`kubectl get pods -n {choices.namespace}` and, if it is not running, start it with `{' '.join(_quote(p) for p in scale_up)}`.{migrated}")
            # The plan step stopped the controller; the rollback's own patch should bring the replica count back, and this makes sure of it before the pod is awaited.
            cluster.run(scale_up)
            _settle_pod(cluster, choices, context, _stamp(root, cluster, choices), rolled_back=revision)
            raise WizardError(f"Helm did not finish the upgrade to {target} ({_brief(err)}). The release was rolled back to revision {revision} and its pod runs the image it ran before; "
                              f"the saved settings are unchanged.{_paused_words(cluster, choices, state)}{migrated} Look at the pod with `kubectl describe pod`, fix the cause, then run `{KUBERNETES_COMMAND}` again with the bundle.")
        # The saved settings never carry the plan digest: the next run adopts them and compares them with what this setup would write.
        _write_private(root, VALUES_NAME, _values_text(root, cluster, choices))
        choices.installed = True
        if state.paused:
            context.say(f"The controller was paused and drained for this upgrade. {_allow_work(cluster, choices)}")
    except BaseException as exc:
        choices.image = previous
        if state.stopped and not state.launched:
            note = _start_again(cluster, choices, state)
            if isinstance(exc, WizardError):
                raise WizardError(f"{exc} {note}") from None
            context.say(note)
        raise
    finally:
        drop_carried(root)
        try:
            (root / side).unlink()
        except OSError:
            pass


def _json_object(text: str) -> dict[str, Any] | None:
    try:
        found = json.loads(text)
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def _container_image(spec: Any) -> str:
    """The image of the ``POD_CONTAINER`` container in a pod or pod-template spec; empty when it cannot be read."""
    containers = spec.get("containers") if isinstance(spec, dict) else None
    if not isinstance(containers, list):
        return ""
    images = [item.get("image") for item in containers if isinstance(item, dict) and item.get("name") == POD_CONTAINER]
    return images[0] if len(images) == 1 and isinstance(images[0], str) else ""


def _stuck_pod(cluster: Cluster, choices: Choices, stamp: str) -> str | None:
    """The name of the release's one pod when it is the pod a StatefulSet will not replace by itself: it exists, is owned by this setup's stamped StatefulSet, is not being deleted,
    is not ready (the Ready condition says False) and runs another image than the StatefulSet's template names.  Two fixed read-only calls.  Anything unknown or not exactly so
    returns None (nothing is offered, nothing is deleted)."""
    ns, workload, pod_id = choices.namespace, workload_name(choices), pod_name(choices)
    code, out, _err = cluster.run(cluster.kubectl("get", f"statefulset/{workload}", "-n", ns, "-o", "json"))
    sts = _json_object(out) if code == 0 else None
    if sts is None:
        return None
    meta, spec = sts.get("metadata"), sts.get("spec")
    template = spec.get("template") if isinstance(spec, dict) else None
    annotations = (template.get("metadata") or {}).get("annotations") if isinstance(template, dict) and isinstance(template.get("metadata"), dict) else None
    uid = meta.get("uid") if isinstance(meta, dict) else None
    wanted = _container_image(template.get("spec") if isinstance(template, dict) else None)
    if not isinstance(uid, str) or not uid or not wanted or not isinstance(annotations, dict) or annotations.get(STAMP_ANNOTATION) != stamp:
        return None
    code, out, _err = cluster.run(cluster.kubectl("get", f"pod/{pod_id}", "-n", ns, "-o", "json"))
    pod = _json_object(out) if code == 0 else None
    if pod is None:
        return None
    meta, status = pod.get("metadata"), pod.get("status")
    if not isinstance(meta, dict) or not isinstance(status, dict) or meta.get("name") != pod_id or meta.get("deletionTimestamp"):
        return None
    owners = meta.get("ownerReferences")
    if not isinstance(owners, list) or not any(isinstance(item, dict) and item.get("kind") == "StatefulSet" and item.get("name") == workload and item.get("uid") == uid
                                                and item.get("controller") is True for item in owners):
        return None
    conditions = status.get("conditions")
    ready = [item.get("status") for item in conditions if isinstance(item, dict) and item.get("type") == "Ready"] if isinstance(conditions, list) else []
    running = _container_image(pod.get("spec"))
    return pod_id if ready == ["False"] and running and running != wanted else None


def _pending_record(root: Path, cluster: Cluster, choices: Choices) -> dict[str, Any] | None:
    """The record of this wizard's own repair or rollback of this release, namespace and context whose pod was not settled yet (read from the state folder; no cluster call)."""
    path = root / REPAIR_RECORD
    try:
        known = json.loads(path.read_text(encoding="utf-8")) if path.is_file() and not path.is_symlink() else None
    except (OSError, ValueError):
        return None
    if isinstance(known, dict) and (known.get("release"), known.get("namespace"), known.get("context")) == (choices.release, choices.namespace, cluster.context):
        return known
    return None


def _repair_pending(root: Path, cluster: Cluster, choices: Choices) -> bool:
    """True when this wizard's own repair or rollback of this release was made but its pod was not settled yet."""
    return _pending_record(root, cluster, choices) is not None


def _pending_rollback(root: Path, cluster: Cluster, choices: Choices) -> int | None:
    """The revision a failed upgrade was rolled back to, when the pending record says so."""
    known = _pending_record(root, cluster, choices)
    revision = known.get(ROLLED_BACK_KEY) if known is not None else None
    return revision if isinstance(revision, int) and not isinstance(revision, bool) and revision >= 1 else None


def _settle_pod(cluster: Cluster, choices: Choices, context: StepContext, stamp: str, *, rolled_back: int | None = None) -> None:
    """After a repair or a rollback: replace a pod stuck on an image the release no longer names (its own yes; the pod only, never a claim), then wait for the StatefulSet.
    ``rolled_back`` is the revision a failed upgrade was rolled back to; it only changes what the messages say, because the pod then runs the image that could not start."""
    ns, workload = choices.namespace, workload_name(choices)
    after = (f"The upgrade failed and the release was rolled back to revision {rolled_back}, but " if rolled_back is not None else "")
    stuck = _stuck_pod(cluster, choices, stamp)
    if stuck is not None:
        delete = cluster.kubectl("delete", "pod", stuck, "-n", ns)
        if rolled_back is None:
            context.say(f"The pod {stuck} never became ready on the image it first started with, and a StatefulSet does not replace such a pod by itself. "
                        f"Delete the pod {stuck} so the cluster starts it with the corrected image (the stored data is kept).")
        else:
            context.say(f"{after}the pod {stuck} still runs the image that could not start, and a StatefulSet does not replace such a pod by itself. "
                        f"Delete the pod {stuck} so the cluster starts it with the image the release runs now (the stored data is kept).")
        _show_argv(context, delete)
        if not context.confirm_each(f"Delete the pod {stuck}?", "confirm_delete_stuck_pod", verb="delete it"):
            if rolled_back is None:
                raise WizardError(f"You chose not to delete the pod, so it was not deleted. The release has the corrected settings, but the pod {stuck} still runs the old image. "
                                  f"Run `{RESUME_COMMAND}` when you are ready; it offers to delete that pod again.")
            raise WizardError(f"You chose not to delete the pod, so it was not deleted. {after}the pod {stuck} still runs the image that could not start. "
                              f"The saved settings are unchanged and the stored data is kept. Run `{RESUME_COMMAND}` when you are ready; it offers to delete that pod again.")
        context.withdraw_confirmation()
        code, _out, err = cluster.run(delete)
        if code != 0:
            what = f"{after}the pod {stuck} could not be deleted ({_brief(err)}), so it still runs the image that could not start. " if rolled_back is not None \
                else f"The pod {stuck} could not be deleted ({_brief(err)}). "
            raise WizardError(f"{what}Nothing else was changed and the stored data is kept. Check that your account may delete pods in {ns!r}, then run `{RESUME_COMMAND}`.")
    code, _out, err = cluster.run(cluster.kubectl("rollout", "status", f"statefulset/{workload}", "-n", ns, f"--timeout={HELM_TIMEOUT}"))
    if code != 0:
        what = f"{after}the pod did not become ready within {HELM_TIMEOUT} ({_brief(err)}), so it may still run the image that could not start. " if rolled_back is not None \
            else f"The pod did not become ready within {HELM_TIMEOUT} after the repair ({_brief(err)}). "
        raise WizardError(f"{missing_profile_note(cluster, choices)}{what}The release is kept as it is and the stored data is untouched. "
                          f"Look at the pod with `kubectl describe pod {pod_name(choices)} -n {ns}`, fix the cause, then run `{RESUME_COMMAND}`.")
    try:
        (context.state_root / REPAIR_RECORD).unlink()
    except OSError:
        pass


def _release_step(cluster: Cluster, choices: Choices) -> Step:
    def facts_now(context: StepContext) -> ReleaseFacts:
        facts = release_facts(cluster, choices, _stamp(context.state_root, cluster, choices))
        if facts.status != "absent" and not facts.stamped:
            raise WizardError(f"A release named {choices.release!r} already exists in {choices.namespace!r} and this setup did not make it ({facts.status}), so it was left alone. "
                              "Nothing was changed. To change it, upgrade it yourself with `helm upgrade` (see the Kubernetes guide), or run this setup with --namespace set to a different one.")
        return facts

    def check(context: StepContext) -> FactResult:
        facts = facts_now(context)
        # a pending repair or rollback is settled first: after a rollback values.yaml still names the old digest, so the upgrade would otherwise be offered again over a stuck pod
        if facts.status == "deployed" and _repair_pending(context.state_root, cluster, choices):
            if _pending_rollback(context.state_root, cluster, choices) is not None:
                return FactResult(False, f"The release {choices.release!r} was rolled back after a failed upgrade, but its pod {pod_name(choices)} was not settled yet.")
            return FactResult(False, f"The release {choices.release!r} was repaired, but its pod {pod_name(choices)} was not settled yet.")
        if facts.status == "deployed" and _upgrade_wanted(choices):
            return FactResult(False, f"The release {choices.release!r} is not current: it runs the image {choices.image['digest']} and this bundle carries {choices.image_digest}.")
        if facts.status == "deployed":
            return FactResult(True, f"The release {choices.release!r} is installed and ready (made by this setup).")
        if facts.status == "absent":
            return FactResult(False, f"The release {choices.release!r} is not installed yet.")
        return FactResult(False, f"This setup's release {choices.release!r} is {facts.status}; it can be repaired with the same settings.")

    def act(context: StepContext) -> None:
        facts = facts_now(context)
        if facts.status == "deployed" and _repair_pending(context.state_root, cluster, choices):
            # an earlier repair or rollback stopped before the pod was settled
            _settle_pod(cluster, choices, context, _stamp(context.state_root, cluster, choices), rolled_back=_pending_rollback(context.state_root, cluster, choices))
            if _upgrade_wanted(choices):
                _run_image_upgrade(cluster, choices, context)           # only now is the upgrade offered again
            choices.installed = True
            return
        if facts.status == "deployed" and _upgrade_wanted(choices):
            _run_image_upgrade(cluster, choices, context)
            return
        if facts.status == "deployed":
            _settle_pod(cluster, choices, context, _stamp(context.state_root, cluster, choices))
            choices.installed = True
            return
        chart = choices.chart
        held = _Stop()
        carried = hand_set_options(cluster, choices, context.state_root, strict=False) if facts.status in ("failed", "pending-install", "pending-upgrade") else []      # before the saved file is touched
        pins = ["--namespace", choices.namespace, "-f", str(context.state_root / VALUES_NAME)]
        if facts.status == "absent":
            pins += ["--wait", "--timeout", HELM_TIMEOUT]
        if facts.status != "absent" and not choices.storage_checked:
            # values read back from a saved file: only the projects class may still need setting, and the file is rewritten (by this setup) before helm sees it
            _settle_storage(cluster, choices, context, existing_release=True)
            _write_private(context.state_root, VALUES_NAME, _values_text(context.state_root, cluster, choices))
            context.say("The saved settings now include the storage class chosen above:")
            context.say_commands(*(context.state_root / VALUES_NAME).read_text(encoding="utf-8").rstrip("\n").split("\n"))
        if facts.status == "absent":
            context.say(f"Install the release {choices.release!r} into {choices.namespace!r} from {chart} with the settings above. Helm waits up to {HELM_TIMEOUT} for the pod to be ready.")
            if not context.confirm_plan("Install it?", verb="install"):
                raise WizardError("You chose not to install, so nothing was changed. Run the setup again when you are ready.")
            argv = cluster.helm("install", choices.release, chart, *pins)
        elif facts.status in ("failed", "pending-install", "pending-upgrade"):
            context.say(f"This setup's own release is {facts.status}. It will be repaired with `helm upgrade` using the same chart and the settings shown above. "
                        "Nothing is uninstalled and no data volume is deleted. If its pod is stuck on an image that could not start, you are asked before that one pod is replaced.")
            say_carried(context, carried)
            if _controller_running(cluster, choices):
                context.say("Its controller pod is running, so before Helm runs it is paused and stopped from taking new work, and the repair goes on only if no worker is still running work.")
                _show_argv(context, _exec_in_pod(cluster, choices, "pause"), _exec_in_pod(cluster, choices, "workers", "drain"), _exec_in_pod(cluster, choices, "--json", "status"))
                running = True
            else:
                context.say("No controller pod is running, so nothing is coordinating work and the check for running workers is skipped.")
                running = False
            if not context.confirm_plan("Repair it?", verb="repair"):
                raise WizardError("You chose not to repair the release, so nothing was changed. Run the setup again when you are ready.")
            if running:
                _quiet_for_change(cluster, choices, context, held)
            argv = cluster.helm("upgrade", choices.release, chart, *pins, *carried_arguments(context.state_root, carried))
            # recorded before helm runs: an interruption after the upgrade lands still brings --resume back to the pod step
            _write_private(context.state_root, REPAIR_RECORD, json.dumps({"release": choices.release, "namespace": choices.namespace, "context": cluster.context}) + "\n")
        else:
            raise WizardError(f"The release is {facts.status}, which this setup does not repair. Nothing was changed. Check it with `helm status {choices.release} --namespace {choices.namespace}`.")
        try:
            code, _out, err = cluster.run(argv)
        finally:
            drop_carried(context.state_root)
        if code != 0:
            raise WizardError(f"{missing_profile_note(cluster, choices)}Helm did not finish the install ({_brief(err)}). The release is kept as it is so you can see why.{_paused_words(cluster, choices, held)} "
                              f"Look at the pod with `kubectl describe pod`, fix the cause, then run `{KUBERNETES_COMMAND}`; it offers to repair this release with the same settings.")
        if facts.status != "absent":
            try:
                _settle_pod(cluster, choices, context, _stamp(context.state_root, cluster, choices))
            except WizardError as exc:
                raise WizardError(f"{exc}{_paused_words(cluster, choices, held)}") from None
        if held.paused:
            context.say(f"The controller was paused and drained for this repair. {_allow_work(cluster, choices)}")
        choices.installed = True

    return Step("cluster-release", "Install ForgeCommand", "service and readiness", check, act)


# ----------------------------------------------------------------------------- the listener's public host name behind an Ingress

LISTENER_HOST_STEP = "cluster-listener-host"
_LISTENER_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?")      # the chart's allowHosts item: a bare host (the default port) or host:port
_LISTENER_HOSTS_MAX = 16


def _live_listener(cluster: Cluster, choices: Choices) -> dict[str, Any]:
    """The ``listener`` values set on the release (``helm get values``); empty when there is no release, it sets none, or the answer cannot be read."""
    code, out, _err = cluster.run(cluster.helm("get", "values", choices.release, "--namespace", choices.namespace, "-o", "json"))
    try:
        live = json.loads(out) if code == 0 else None
    except ValueError:
        live = None
    listener = live.get("listener") if isinstance(live, dict) else None
    return listener if isinstance(listener, dict) else {}


def needs_listener_host(listener: Mapping[str, Any]) -> bool:
    """A listener that takes plain HTTP behind an Ingress or proxy (``allowPlainHttp``) binds every interface in the pod, and such a listener with no allowed name answers only for
    address literals and localhost: the public name the Ingress forwards is refused until it is in ``listener.allowHosts``."""
    return listener.get("enabled") is True and listener.get("allowPlainHttp") is True and not listener.get("allowHosts")


def parse_listener_hosts(raw: str) -> list[str]:
    names = [part.strip().lower() for part in raw.split(",") if part.strip()]
    if (not names or len(names) > _LISTENER_HOSTS_MAX or len(set(names)) != len(names)
            or not all(_LISTENER_HOST.fullmatch(name) and len(name) <= 259 and (":" not in name or 1 <= int(name.rsplit(":", 1)[1]) <= 65535) for name in names)):
        raise WizardError(f"The public host name must be one to {_LISTENER_HOSTS_MAX} different host names separated by commas, each the name alone as the browser shows it "
                          "(for example forgecommand.example.com, or name:port for a port that is not the default), with no https://, no path and no *. Nothing was changed; choose retry.")
    return names


def _listener_host_step(cluster: Cluster, choices: Choices) -> Step:
    def check(context: StepContext) -> FactResult:
        if choices.listener_host_done:
            return FactResult(True, "The listener answers for the host name your Ingress serves.")
        if needs_listener_host(_live_listener(cluster, choices)):
            return FactResult(False, "The listener takes plain HTTP behind an Ingress or proxy, but no public host name is set, so it refuses every request the Ingress forwards.")
        return FactResult(True, "Nothing about the listener's address is needed from this setup.")

    def act(context: StepContext) -> None:
        root = context.state_root
        if not needs_listener_host(_live_listener(cluster, choices)):
            choices.listener_host_done = True
            return
        context.say("The listener is on and takes plain HTTP from an Ingress or proxy that ends TLS in front of it (listener.allowPlainHttp). It answers only for the names it is told, "
                    "and it has been told no public host name, so every request through the Ingress is refused. Give the name people open the dashboard at; it becomes "
                    "listener.allowHosts on the release, and nothing else changes.")
        names = parse_listener_hosts(str(context.value("listener_host_names", "The public host name people open the dashboard at through your Ingress, for example "
                                                                               "forgecommand.example.com (several separated by commas)")))
        carried = [item for item in hand_set_options(cluster, choices, root) if item[0] != (_LISTENER_KEY, "allowHosts")]       # a value changed by hand is refused here
        carried.append(((_LISTENER_KEY, "allowHosts"), names))
        say_carried(context, [item for item in carried if item[0] != (_LISTENER_KEY, "allowHosts")])
        held = _Stop()
        try:
            argv = cluster.helm("upgrade", choices.release, choices.chart, "--namespace", choices.namespace, "-f", str(root / VALUES_NAME), *carried_arguments(root, carried),
                                "--wait", "--timeout", HELM_TIMEOUT)
            context.say(f"The release {choices.release!r} is upgraded with the same settings plus listener.allowHosts = {', '.join(names)}. The controller pod restarts once; "
                        "no data volume is touched.")
            running = _controller_running(cluster, choices)
            if running:
                context.say("Its controller pod is running, so before Helm runs it is paused and stopped from taking new work, and the change goes on only if no worker is still running work.")
                _show_argv(context, _exec_in_pod(cluster, choices, "pause"), _exec_in_pod(cluster, choices, "workers", "drain"), _exec_in_pod(cluster, choices, "--json", "status"))
            _show_argv(context, argv)
            if not context.confirm_plan(f"Set the public host name {', '.join(names)} on the release?", verb="set the host name"):
                raise WizardError(f"You chose not to set the host name, so nothing was changed and the listener still refuses requests through the Ingress. Run `{RESUME_COMMAND}` when you are ready.")
            if running:
                _quiet_for_change(cluster, choices, context, held)
            code, _out, err = cluster.run(argv)
            if code != 0:
                raise WizardError(f"Helm did not finish setting the host name ({_brief(err)}). The release is kept as it is so you can see why.{_paused_words(cluster, choices, held)} "
                                  f"Look at it with `helm status {choices.release} --namespace {choices.namespace}`, fix the cause, then run `{RESUME_COMMAND}`.")
        finally:
            drop_carried(root)
        if held.paused:
            context.say(f"The controller was paused and drained for this change. {_allow_work(cluster, choices)}")
        choices.listener_host_done = True

    return Step(LISTENER_HOST_STEP, "Name the listener's public host", "service and readiness", check, act)


# ----------------------------------------------------------------------------- the pod's request, the host's action, the re-attach


def workload_name(choices: Choices) -> str:
    """The StatefulSet of the release: the chart's own fullname, which for a release whose name holds the chart's name (the one this setup makes, or a restored one handed over to it,
    which the restore only hands over when its fullname is its name) is the release name."""
    return choices.release


def projects_claim_name(choices: Choices) -> str:
    """The claim the controller mounts for projects: the stored projects.existingClaim, else the chart's own claim <fullname>-projects (templates/projects-pvc.yaml)."""
    return choices.projects_claim or f"{workload_name(choices)}-projects"


def pod_name(choices: Choices) -> str:
    return f"{workload_name(choices)}-0"        # one replica; the schema rejects any other count


def read_pending_action(cluster: Cluster, choices: Choices) -> str | None:
    """The one named host action the pod wizard stopped for, through a fixed read-only argv.  Pod output only selects a name from ``HOST_ACTIONS``; anything else is refused (S2)."""
    argv = cluster.kubectl("exec", "-n", choices.namespace, pod_name(choices), "-c", POD_CONTAINER, "--", "forgecommand", "setup", "wizard", "--pending-host-action")
    code, out, err = cluster.run(argv)
    if code != 0:
        raise WizardError(f"The pod {pod_name(choices)} could not be asked what it is waiting for ({_brief(err)}). Nothing was changed. "
                          f"Check that the pod is running with `kubectl get pods -n {choices.namespace}`, then run `{RESUME_COMMAND}` again.")
    refusal = ("The pod's answer about what it is waiting for was not in the expected form, so nothing was done and nothing was changed. "
               f"Check that the pod runs the same ForgeCommand version as this machine, then run `{RESUME_COMMAND}` again.")
    text = out.strip()
    if "\n" in text:
        raise WizardError(refusal)
    try:
        found = json.loads(text)
    except ValueError:
        raise WizardError(refusal) from None
    if not isinstance(found, dict) or set(found) != {"pending_host_action"}:
        raise WizardError(refusal)
    action = found["pending_host_action"]
    if action is None:
        return None
    if not isinstance(action, str):
        raise WizardError(refusal)
    if action not in HOST_ACTIONS:
        raise WizardError("The pod asked for an action this version does not know, so nothing was done and nothing was changed. "
                          f"Update ForgeCommand on this machine to the version the pod runs, then run `{RESUME_COMMAND}` again.")
    return action


def _show_argv(context: StepContext, *argvs: Sequence[str]) -> None:
    context.say("This is exactly what will run on your machine:")
    context.say_commands(*(" ".join(_quote(part) for part in argv) for argv in argvs))


def _quote(part: str) -> str:
    return shlex.quote(part)


def _run_restart(cluster: Cluster, choices: Choices, context: StepContext) -> None:
    target = f"statefulset/{workload_name(choices)}"
    restart = cluster.kubectl("rollout", "restart", target, "-n", choices.namespace)
    status = cluster.kubectl("rollout", "status", target, "-n", choices.namespace, f"--timeout={ROLLOUT_TIMEOUT}")
    context.say("The pod asked for a restart so that a change it made takes effect. The saved data volume is kept.")
    _show_argv(context, restart, status)
    if not context.confirm_plan("Restart the controller pod?", verb="restart it"):
        raise WizardError("You chose not to restart, so nothing was changed. Run the setup again when you are ready.")
    code, _out, err = cluster.run(restart)
    if code != 0:
        raise WizardError(f"The restart could not be started ({_brief(err)}). Nothing was changed. Check that your account may restart workloads in {choices.namespace!r}, then choose retry.")
    code, _out, err = cluster.run(status)
    if code != 0:
        raise WizardError(f"The pod did not become ready within {ROLLOUT_TIMEOUT} after the restart ({_brief(err)}). The data volume is untouched. "
                          f"Look at it with `kubectl describe pod {pod_name(choices)} -n {choices.namespace}`, fix the cause, then choose retry.")


def _run_reconfigure(cluster: Cluster, choices: Choices, context: StepContext) -> None:
    context.say("The pod found that the install does not match what you need (model placement or check isolation). Answer the two questions again; "
                "the settings are re-made and the same chart is upgraded. Nothing is uninstalled and no data volume is deleted.")
    facts = release_facts(cluster, choices, _stamp(context.state_root, cluster, choices))
    if facts.status != "deployed" or not facts.stamped:
        raise WizardError(f"The release {choices.release!r} is not a deployed release made by this setup ({'not stamped by this setup' if facts.status != 'absent' and not facts.stamped else facts.status}), "
                          "so it was left alone and nothing was changed. To change it, upgrade it yourself with `helm upgrade` (see the Kubernetes guide).")
    carried = hand_set_options(cluster, choices, context.state_root)       # compared with the saved settings as they are now, before the questions change any answer
    _ask_shape(cluster, context, choices)
    _settle_storage(cluster, choices, context, existing_release=True)
    from .setup_kubernetes_nodes import cluster_node_profile_step, kind_node_profile_step      # that module imports this one, so it is read only when the steps are made
    for node_step in (kind_node_profile_step(cluster, choices), cluster_node_profile_step(cluster, choices)):      # a reconfigure to pod-profile puts the profile on the nodes before the upgrade, as an install does
        if not node_step.check(context).done:
            node_step.act(context)
    text = _values_text(context.state_root, cluster, choices)
    context.say("These are the new settings:")
    context.say_commands(*text.rstrip("\n").split("\n"))
    say_carried(context, carried)
    path = context.state_root / VALUES_NAME
    argv = cluster.helm("upgrade", choices.release, choices.chart, "--namespace", choices.namespace, "-f", str(path), *carried_arguments(context.state_root, carried), "--wait", "--timeout", HELM_TIMEOUT)
    context.say("Before Helm runs, the controller is paused and stopped from taking new work, and the upgrade goes on only if no worker is still running work; running work is never interrupted.")
    _show_argv(context, _exec_in_pod(cluster, choices, "pause"), _exec_in_pod(cluster, choices, "workers", "drain"), _exec_in_pod(cluster, choices, "--json", "status"), argv)
    state = _Stop()
    try:
        if not context.confirm_plan(f"Upgrade the release with these settings? Helm waits up to {HELM_TIMEOUT}.", verb="upgrade it"):
            raise WizardError("You chose not to upgrade, so nothing was changed. Run the setup again when you are ready.")
        _quiet_for_change(cluster, choices, context, state)
        _write_private(context.state_root, VALUES_NAME, text)
        code, _out, err = cluster.run(argv)
    finally:
        drop_carried(context.state_root)
    if code != 0:
        raise WizardError(f"{missing_profile_note(cluster, choices)}Helm did not finish the upgrade ({_brief(err)}). The release is kept as it is so you can see why.{_paused_words(cluster, choices, state)} "
                          f"Look at the pod with `kubectl describe pod`, fix the cause, then run `{RESUME_COMMAND}`.")
    if state.paused:
        context.say(f"The controller was paused and drained for this upgrade. {_allow_work(cluster, choices)}")


# ----------------------------------------------------------------------------- import a repository from this machine (FC-41.4a3c2)

STATE_ROOT_IN_POD = "/var/lib/forgecommand"
PROJECTS_ROOT_IN_POD = "/var/lib/forgecommand-projects"      # the chart's projects volume: the only place an imported checkout may be
IMPORT_WAIT = "5m"
VISIBILITIES = ("public", "private", "internal")
_REPO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_IMAGE_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,300}")
_PULL_POLICIES = ("Always", "IfNotPresent", "Never")
_CHECKOUT_IN_POD = re.compile(re.escape(PROJECTS_ROOT_IN_POD) + r"/[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*")
_GIT_QUIET = ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never")


@dataclass
class _Source:
    folder: str
    commit: str
    origin: str
    visibility: str
    name: str
    bundle: str = ""
    sha256: str = ""
    provider: str = ""


def _git_out(cluster: Cluster, folder: str, *args: str) -> tuple[int, str]:
    code, out, _err = cluster.run(["git", *_GIT_QUIET, "-C", folder, *args])
    return code, out


def _origin_is_safe(origin: str) -> bool:
    """False for any address that carries a password, or a user name on https/http (a token is often put there).  Never prints the address."""
    if any(ord(ch) < 32 for ch in origin) or origin.startswith("-"):
        return False
    if "://" in origin:
        try:
            parts = urlsplit(origin)
            parts.port  # noqa: B018 - a malformed port raises ValueError
        except ValueError:
            return False
        return parts.password is None and not (parts.username is not None and parts.scheme in ("http", "https")) and not parts.query and not parts.fragment
    return True


def _inspect_source(cluster: Cluster, context: StepContext) -> _Source:
    """Ask on this machine for the folder, visibility and name, and refuse anything the pod would refuse, before the cluster is touched."""
    raw = str(context.value("repository_folder", "The folder on this machine that holds the repository to import (a clean git checkout)")).strip()
    folder = os.path.abspath(os.path.expanduser(raw))
    again = "Nothing was changed. Fix that, then choose retry."
    if not raw or not os.path.isdir(folder):
        raise WizardError(f"{_brief(raw)!r} is not a folder on this machine, so nothing was imported. {again}")
    code, out = _git_out(cluster, folder, "rev-parse", "--show-toplevel")
    if code != 0 or not out.strip():
        raise WizardError(f"{folder} is not a git working folder, so nothing was imported. Give the folder that holds the repository's files and its .git, then choose retry.")
    top = out.strip()
    if os.path.realpath(top) != os.path.realpath(folder):
        raise WizardError(f"{folder} is inside the repository at {top}, not its top folder, so nothing was imported. Give the top folder, then choose retry.")
    code, out = _git_out(cluster, top, "status", "--porcelain", "--untracked-files=all")
    if code != 0:
        raise WizardError(f"git could not read the state of {top}, so nothing was imported. {again}")
    if out.strip():
        raise WizardError(f"{top} has changes that are not committed (or files git does not track). Only committed work is copied, so what you see there and what the controller gets would differ. "
                          f"Commit or set aside those changes, then choose retry. {again}")
    code, out = _git_out(cluster, top, "ls-files", "-z", "--stage")
    if code != 0:
        raise WizardError(f"git could not list the files of {top}, so nothing was imported. {again}")
    entries = [item for item in out.split("\0") if item]
    if any(item.startswith("160000 ") for item in entries) or any(item.split("\t", 1)[-1].rsplit("/", 1)[-1] == ".gitmodules" for item in entries) or os.path.lexists(os.path.join(top, ".gitmodules")):
        raise WizardError(f"{top} uses submodules, which this import does not copy, so a half-empty repository would result and nothing was imported. "
                          "Import a repository without submodules, or add it on the controller another way.")
    for item in entries:
        path = item.split("\t", 1)[-1]
        if path.rsplit("/", 1)[-1] == ".gitattributes":
            target = os.path.join(top, path)
            try:
                if not os.path.islink(target) and os.path.isfile(target) and "filter=lfs" in Path(target).read_text(encoding="utf-8", errors="replace"):
                    raise WizardError(f"{top} stores large files with Git LFS, which this import does not copy, so the files would arrive as small placeholders and nothing was imported. "
                                      "Add the repository on the controller another way.")
            except OSError:
                raise WizardError(f"{target} could not be read, so nothing was imported. {again}") from None
    code, out = _git_out(cluster, top, "config", "--get", "remote.origin.url")
    origin = out.strip() if code == 0 else ""
    if not origin:
        raise WizardError(f"{top} has no remote named origin, so there is no address to register the repository under and nothing was imported. "
                          "Add one with `git remote add origin ADDRESS` (it is only recorded, never contacted), then choose retry.")
    if not _origin_is_safe(origin):
        raise WizardError("The origin address of that repository contains a password, a token or other text that must not be copied, so nothing was imported. "
                          "Change it to a plain address with `git remote set-url origin ADDRESS` (no user name and password on https), then choose retry.")
    code, out = _git_out(cluster, top, "rev-parse", "HEAD")
    commit = out.strip().lower() if code == 0 else ""
    if not _COMMIT.fullmatch(commit):
        raise WizardError(f"{top} has no commit yet, so there is nothing to import. Make a first commit, then choose retry.")
    visibility = str(context.value("repository_visibility", "Who can see this repository: public, private or internal")).strip().lower()
    if visibility not in VISIBILITIES:
        raise WizardError(f"{_brief(visibility)!r} is not public, private or internal. This is never guessed, because publication checks rely on it. Choose one of those, then choose retry.")
    name = str(context.value("repository_name", "Folder name on the controller, or - to use the name from the address", default="-")).strip()
    if name in ("", "-"):
        name = ""
    elif not _REPO_NAME.fullmatch(name):
        raise WizardError(f"{_brief(name)!r} is not a usable folder name. Use letters, digits, dots, dashes and underscores, or - for the default, then choose retry.")
    allowed = ", ".join(SUPPORTED_PROVIDERS)
    provider = str(context.value("repository_provider", f"The remote's provider ({allowed}), or - to read it from the address", default="-")).strip().lower()
    if provider == "-":
        provider = ""
    elif provider and provider not in SUPPORTED_PROVIDERS:
        raise WizardError(f"{_brief(provider)!r} is not a known provider. Use one of {allowed}, or - to read it from the address. Nothing was changed. Choose retry.")
    return _Source(top, commit, origin, visibility, name, provider=provider)


def _read_fixed(cluster: Cluster, choices: Choices, what: str, jsonpath: str, *, unit: str = "statefulset") -> str:
    code, out, err = cluster.run(cluster.kubectl("get", f"{unit}/{workload_name(choices)}", "-n", choices.namespace, "-o", f"jsonpath={jsonpath}"))
    if code != 0:
        raise WizardError(f"The {what} of the release could not be read ({_brief(err)}). Nothing was changed. Check you can reach the cluster, then run `{RESUME_COMMAND}` again.")
    return out.strip()


def _importer_manifest_overrides(choices: Choices, image: str, pull_policy: str, pull_secrets: Sequence[str], name: str, *, with_projects: bool = True) -> str:
    """The importer pod's spec as the ``--overrides`` of ``kubectl run``: built here from checked values, never from pod output.  It mirrors the chart's pod and container security
    settings, mounts the release's own state volume, its projects volume (unless ``with_projects`` is false, as for the upgrade-plan pod, which needs the state volume only) and an empty /tmp,
    and carries no service account token and no credential."""
    pod_security = {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001, "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"}}
    container_security = {"allowPrivilegeEscalation": False, "privileged": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                          "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}
    spec: dict[str, Any] = {
        "automountServiceAccountToken": False, "enableServiceLinks": False, "restartPolicy": "Never", "securityContext": pod_security,
        "volumes": [{"name": "state", "persistentVolumeClaim": {"claimName": f"state-{workload_name(choices)}-0"}},
                    *([{"name": "projects", "persistentVolumeClaim": {"claimName": projects_claim_name(choices)}}] if with_projects else []),
                    {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}],
        "containers": [{"name": name, "image": image, "imagePullPolicy": pull_policy, "command": ["sleep", "3600"], "securityContext": container_security,
                        "volumeMounts": [{"name": "state", "mountPath": STATE_ROOT_IN_POD}, *([{"name": "projects", "mountPath": PROJECTS_ROOT_IN_POD}] if with_projects else []),
                                         {"name": "tmp", "mountPath": "/tmp"}]}],
    }
    if pull_secrets:
        spec["imagePullSecrets"] = [{"name": secret} for secret in pull_secrets]
    return json.dumps({"spec": spec}, sort_keys=True)


def _make_bundle(cluster: Cluster, root: Path, source: _Source) -> None:
    """A copy of the repository's history in a private (0700) folder under the setup's state folder; the repository itself is only read.  The copy's SHA-256 is recorded."""
    secure_state_root(root)
    work = Path(tempfile.mkdtemp(prefix="import-", dir=root))
    os.chmod(work, stat.S_IRWXU)
    target = work / "repository.bundle"
    source.bundle = str(target)
    code, _out, err = cluster.run(["git", *_GIT_QUIET, "-C", source.folder, "bundle", "create", str(target), "--all"])
    if code != 0 or not target.is_file():
        raise WizardError(f"git could not make a copy of the repository's history ({_brief(err)}). Nothing was changed and your repository is untouched. Check there is room in {root}, then choose retry.")
    os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    code, heads = _git_out(cluster, source.folder, "bundle", "list-heads", str(target))
    if code != 0 or not any(line.split(" ", 1)[0] == source.commit and line.split(" ", 1)[-1].strip() == "HEAD" for line in heads.splitlines()):
        raise WizardError("The copy of the repository's history does not contain the commit you have checked out (HEAD), so nothing was imported. Check out a branch (not an unusual state), then choose retry.")
    digest = hashlib.sha256()
    with open(target, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    source.sha256 = digest.hexdigest()


def _json_of(text: str) -> dict[str, Any] | None:
    try:
        found = json.loads(text)
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def _refusal_words(text: str) -> str:
    found = _json_of(text) or {}
    error = found.get("error") if isinstance(found.get("error"), dict) else {}
    message = _brief(str(error.get("message", ""))) if error else ""
    return f"{_brief(str(error.get('code', '')))}: {message}" if message else ""


def _run_import_repository(cluster: Cluster, choices: Choices, context: StepContext) -> None:
    context.say("The pod is waiting for a repository from this machine. The history is copied from a clean checkout you name, checked in the pod, and registered only after you say yes. "
                "Your own repository is only read. The controller is stopped for a few minutes while this runs, then started again.")
    source = _inspect_source(cluster, context)
    ns, release, pod = choices.namespace, workload_name(choices), pod_name(choices)
    importer = f"{release}-import"
    root = context.state_root
    try:
        _make_bundle(cluster, root, source)
        image = _read_fixed(cluster, choices, "image", '{.spec.template.spec.containers[?(@.name=="' + POD_CONTAINER + '")].image}')
        policy = _read_fixed(cluster, choices, "image pull policy", '{.spec.template.spec.containers[?(@.name=="' + POD_CONTAINER + '")].imagePullPolicy}') or "IfNotPresent"
        secrets_text = _read_fixed(cluster, choices, "image pull secrets", "{.spec.template.spec.imagePullSecrets[*].name}")
        pull_secrets = secrets_text.split()
        if not _IMAGE_REFERENCE.fullmatch(image) or policy not in _PULL_POLICIES or not all(_DNS_LABEL.fullmatch(item) or re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", item) for item in pull_secrets):
            raise WizardError("The image the release runs, as the cluster reports it, is not in a form this setup will use, so nothing was changed. "
                              f"Check it with `kubectl get statefulset {release} -n {ns} -o yaml`, then run `{RESUME_COMMAND}` again.")
        run_pod = ["--root", STATE_ROOT_IN_POD, "--json", "repo", "import-bundle", "--plan", "--expected-commit", source.commit, f"--origin={source.origin}", "--sha256", source.sha256,
                   "--visibility", source.visibility, *(["--name", source.name] if source.name else []),
                   *(["--provider", source.provider] if source.provider else [])]
        scale_down = cluster.kubectl("scale", f"statefulset/{release}", "-n", ns, "--replicas=0")
        wait_gone = cluster.kubectl("wait", "--for=delete", f"pod/{pod}", "-n", ns, f"--timeout={IMPORT_WAIT}")
        create = cluster.kubectl("run", importer, "-n", ns, f"--image={image}", "--restart=Never", "--command", "--overrides=" + _importer_manifest_overrides(choices, image, policy, pull_secrets, importer),
                                 "--", "sleep", "3600")
        ready = cluster.kubectl("wait", "--for=condition=Ready", f"pod/{importer}", "-n", ns, f"--timeout={IMPORT_WAIT}")
        stream = cluster.kubectl("exec", "-i", "-n", ns, importer, "--", "forgecommand", *run_pod)
        delete = cluster.kubectl("delete", f"pod/{importer}", "-n", ns, "--ignore-not-found", "--wait=true", f"--timeout={IMPORT_WAIT}")
        scale_up = cluster.kubectl("scale", f"statefulset/{release}", "-n", ns, "--replicas=1")
        rollout = cluster.kubectl("rollout", "status", f"statefulset/{release}", "-n", ns, f"--timeout={ROLLOUT_TIMEOUT}")
        context.say(f"Repository: {source.folder}  commit {source.commit[:12]}  visibility {source.visibility}{f'  provider {source.provider}' if source.provider else ''}  (history copy SHA-256 {source.sha256[:16]}...)")
        _show_argv(context, scale_down, wait_gone, create, ready, stream, delete, scale_up, rollout)
        context.say("Then, if the pod's check passes and you agree, one more command registers it: `forgecommand repo add ... --confirm ...` in the importer pod. "
                    "The bundle file is read from a private folder on this machine and removed afterward; the importer pod never holds a credential.")
        if not context.confirm_plan("Stop the controller briefly and import this repository?", verb="import it"):
            raise WizardError("You chose not to import, so nothing was changed. Run the setup again when you are ready.")
    except BaseException:
        if source.bundle:
            shutil.rmtree(Path(source.bundle).parent, ignore_errors=True)
        raise
    problem: WizardError | None = None
    restore_failed = ""
    try:
        for argv, failure in ((scale_down, "The controller could not be stopped"), (wait_gone, "The controller pod did not go away in time")):
            code, _out, err = cluster.run(argv)
            if code != 0:
                raise WizardError(f"{failure} ({_brief(err)}), so no repository was imported and the data volume is untouched. Nothing else was changed.")
        code, _out, err = cluster.run(create)
        if code != 0:
            raise WizardError(f"The importer pod could not be created ({_brief(err)}), so no repository was imported. If an earlier importer pod {importer!r} still exists it is removed now; then run `{RESUME_COMMAND}` again.")
        code, _out, err = cluster.run(ready)
        if code != 0:
            raise WizardError(f"The importer pod did not become ready ({_brief(err)}), so no repository was imported. Look at it with `kubectl describe pod {importer} -n {ns}`, then run `{RESUME_COMMAND}` again.")
        code, out, err = cluster.run_with_input(stream, source.bundle)
        found = _json_of(out)
        if code == 1 or (code not in (0, 4) and found is None):
            words = _refusal_words(out) or _brief(err) or f"exit code {code}"
            hint = "Stop the controller or whatever else holds the state folder, then run again. " if "CONTROLLER_RUNNING" in words else "Fix that, then run again. "
            raise WizardError(f"The pod refused the repository ({words}). Nothing was registered and your repository is untouched. {hint}Run `{RESUME_COMMAND}` to try again.")
        if code != 4 or found is None or found.get("status") != "PLAN":
            raise WizardError(f"The importer's answer was not in the expected form (exit code {code}), so nothing was registered. Run `{RESUME_COMMAND}` to try again.")
        checkout, digest = found.get("checkout"), found.get("digest")
        if not (isinstance(checkout, str) and _CHECKOUT_IN_POD.fullmatch(checkout) and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}|sha256:[0-9a-f]{64}", digest)):
            raise WizardError(f"The importer's answer named a place or digest this setup will not use, so nothing was registered. Run `{RESUME_COMMAND}` to try again.")
        entry = found.get("entry") if isinstance(found.get("entry"), dict) else {}
        context.say(f"The pod checked the copy and holds the checkout {checkout}. It would register: id {_brief(str(found.get('repository_id', '?')))}, remote {_brief(str(entry.get('remote_url', '?')))}, visibility {source.visibility}.")
        add = cluster.kubectl("exec", "-n", ns, importer, "--", "forgecommand", "--root", STATE_ROOT_IN_POD, "--json", "repo", "add", checkout, "--visibility", source.visibility,
                               *(["--provider", source.provider] if source.provider else []), "--confirm", digest)
        _show_argv(context, add)
        if not context.confirm_plan("Register this repository?", verb="register it"):
            raise WizardError("You chose not to register it, so the repository is not registered. The checkout stays in the pod's storage and is checked again if you run the setup once more.")
        code, out, err = cluster.run(add)
        if code != 0:
            raise WizardError(f"The repository could not be registered ({_refusal_words(out) or _brief(err) or f'exit code {code}'}). The checkout stays in the pod's storage. Run `{RESUME_COMMAND}` to try again.")
        context.say("The repository is registered.")
    except WizardError as exc:
        problem = exc
    finally:
        shutil.rmtree(Path(source.bundle).parent, ignore_errors=True)
        code, _out, err = cluster.run(delete)
        if code != 0:
            restore_failed = f"The importer pod {importer!r} could not be removed ({_brief(err)}); remove it with `{' '.join(_quote(p) for p in delete)}`. "
        code, _out, err = cluster.run(scale_up)
        if code == 0:
            code, _out, err = cluster.run(rollout)
        if code != 0:
            restore_failed += (f"The controller could not be started again ({_brief(err)}). The release {release!r} in {ns!r} may have no running pod right now, its data volume and every checkout are untouched. "
                               f"Start it again with `{' '.join(_quote(p) for p in scale_up)}` and check it with `{' '.join(_quote(p) for p in rollout)}`, then run `{RESUME_COMMAND}`.")
    if restore_failed:
        raise WizardError(restore_failed + (f" The import itself stopped earlier: {problem}" if problem else ""))
    if problem:
        raise problem


# ----------------------------------------------------------------------------- send an agent program from this machine (FC-41.4b3a, D10)

def _inspect_program(context: StepContext) -> tuple[str, int, str, BinaryIO, os.stat_result]:
    """Ask on this machine for the agent program and refuse anything the pod would refuse, before the cluster is touched.  Returns ``(path, size, sha256, handle, info)``; the one
    open handle (and the ``fstat`` taken from it) is kept for streaming so the file cannot be swapped in between (S6).  The caller closes the handle."""
    from .agent_program_receive import MAX_PROGRAM_BYTES
    raw = str(context.value("agent_program_source", "The path on this machine of the agent command-line tool to copy into the pod (one self-contained program file, built for Linux on the "
                                                    "architecture of the cluster's machines; a script needs its interpreter inside the image)")).strip()
    path = os.path.abspath(os.path.expanduser(raw))
    again = "Nothing was changed. Fix that, then choose retry, or run the resume command again."
    if not raw:
        raise WizardError(f"No path was given, so no program was copied. {again}")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise WizardError(f"{_brief(path)!r} could not be opened as a plain file (it is missing, unreadable, or a link to another file), so no program was copied. {again}") from None
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode):
        os.close(descriptor)
        raise WizardError(f"{_brief(path)!r} is not a regular file (it may be a folder or a device), so no program was copied. {again}")
    handle = os.fdopen(descriptor, "rb")
    try:
        if not os.access(path, os.X_OK):
            raise WizardError(f"{_brief(path)!r} is not marked as runnable, so the controller could not start it and no program was copied. Make it runnable with `chmod u+x`, then choose retry.")
        if info.st_size < 1 or info.st_size > MAX_PROGRAM_BYTES:
            raise WizardError(f"{_brief(path)!r} is {info.st_size} bytes; this setup copies a program of 1 to {MAX_PROGRAM_BYTES} bytes, so no program was copied. {again}")
        digest = hashlib.sha256()
        total = 0
        while chunk := handle.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_PROGRAM_BYTES:
                raise WizardError(f"{_brief(path)!r} grew past {MAX_PROGRAM_BYTES} bytes while it was read, so no program was copied. {again}")
            digest.update(chunk)
    except BaseException:
        handle.close()
        raise
    return path, total, digest.hexdigest(), handle, info


def _same_program(path: str, handle: BinaryIO, inspected: os.stat_result) -> bool:
    """True only when the open handle and the path still both name the regular file that was inspected (same device, inode, size and modification time)."""
    try:
        now = os.fstat(handle.fileno())
        on_path = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    key = lambda i: (i.st_dev, i.st_ino, i.st_size, i.st_mtime_ns)  # noqa: E731
    return stat.S_ISREG(now.st_mode) and stat.S_ISREG(on_path.st_mode) and key(now) == key(inspected) and (on_path.st_dev, on_path.st_ino) == (inspected.st_dev, inspected.st_ino)


def _run_agent_program(cluster: Cluster, choices: Choices, context: StepContext) -> None:
    path, size, sha, handle, inspected = _inspect_program(context)
    try:
        _send_program(cluster, choices, context, path, size, sha, handle, inspected)
    finally:
        handle.close()


def _send_program(cluster: Cluster, choices: Choices, context: StepContext, path: str, size: int, sha: str, handle: BinaryIO, inspected: os.stat_result) -> None:
    from .agent_program_receive import PROGRAM_NAME, FOLDER_NAME
    ns, pod = choices.namespace, pod_name(choices)
    stored = f"{STATE_ROOT_IN_POD}/{FOLDER_NAME}/{PROGRAM_NAME}"
    stream = cluster.kubectl("exec", "-i", "-n", ns, pod, "-c", POD_CONTAINER, "--", "forgecommand", "--root", STATE_ROOT_IN_POD, "--json", "setup", "receive-agent-program",
                             "--sha256", sha, "--size", str(size))
    context.say("The pod is waiting for an agent command-line tool from this machine. Your file is only read here and sent to the pod's own storage; the pod checks its size and "
                "SHA-256 and replaces any program already kept there only if both match.")
    context.say(f"Program: {path}\nSize: {size} bytes\nSHA-256: {sha}")
    context.say(f"The controller will run this program as the agent tool, so only continue if you trust it. It is stored in the pod at {stored}.")
    _show_argv(context, stream)
    if not context.confirm_plan("Copy this program into the pod?", verb="copy it"):
        raise WizardError("You chose not to copy it, so nothing was sent and nothing was changed. Run the setup again when you are ready.")
    handle.seek(0)
    if not _same_program(path, handle, inspected):
        raise WizardError(f"{_brief(path)!r} changed after you were shown its size and SHA-256 (it was replaced, resized or swapped for something else), so nothing was sent and nothing was changed. "
                          f"Check the file, then run `{RESUME_COMMAND}` to see it again.")
    code, out, err = cluster.run_with_input(stream, handle)
    found = _json_of(out)
    if code == 1 or (code != 0 and found is None):
        words = _refusal_words(out) or _brief(err) or f"exit code {code}"
        raise WizardError(f"The pod did not keep the program ({words}). Any program already there is unchanged and your file is untouched. Run `{RESUME_COMMAND}` to try again.")
    if code != 0 or found is None or set(found) != {"status", "path", "size", "sha256"} or found["status"] != "RECEIVED" or found["path"] != stored or found["size"] != size or found["sha256"] != sha:
        raise WizardError(f"The pod's answer was not in the expected form (exit code {code}), so this setup does not treat the program as stored. Run `{RESUME_COMMAND}` to try again.")
    context.say("The program is stored in the pod. The wizard in the pod checks it next and the controller qualifies it before any work runs.")


HOST_ACTION_HANDLERS = {"restart": _run_restart, "reconfigure": _run_reconfigure, "import-repository": _run_import_repository, "agent-program": _run_agent_program}


def _action_step(cluster: Cluster, choices: Choices) -> Step:
    def check(context: StepContext) -> FactResult:
        if choices.action_done:
            return FactResult(True, "The pod's request was carried out.")
        action = read_pending_action(cluster, choices)
        return FactResult(action is None, "The pod is not waiting for anything from this machine." if action is None else f"The pod is waiting for this machine to do: {action}.")

    def act(context: StepContext) -> None:
        action = read_pending_action(cluster, choices)
        handler = HOST_ACTION_HANDLERS.get(action or "")
        if handler is None:
            raise WizardError(f"This machine does not know how to do the pod's request ({_brief(str(action))!r}), so nothing was done. Update ForgeCommand here, then run `{RESUME_COMMAND}`.")
        handler(cluster, choices, context)
        choices.action_done = True

    return Step("cluster-host-action", "Do what the pod asked", "service and readiness", check, act)


POD_ANSWERS_SCRIPT = ('umask 077; d="${FORGECOMMAND_ROOT:?}/setup-state"; mkdir -p -m 700 "$d" && f="$d/answers-from-host.json" && trap \'rm -f "$f"\' EXIT && '
                      'cat > "$f" && forgecommand setup wizard --answers "$f"')
# The pod's own state folder (0700) holds the file for the length of the run only; the shell removes it on exit.  The answers hold no secret (load_answers refuses one).


def _answers_for_pod(answers: Answers, host_steps: set[str]) -> str:
    """The answers file's text for the pod wizard: every entry except the ones for this machine's own steps, which the pod does not have.  A validated file holds no secret."""
    return json.dumps({"schema_version": SCHEMA_VERSION, "confirmations": {k: v for k, v in answers.confirmations.items() if k not in host_steps},
                       "inputs": {k: v for k, v in answers.inputs.items() if k not in host_steps}})


def _pod_wizard_headless(cluster: Cluster, choices: Choices, answers: Answers, host_steps: set[str], say: Callable[[str], None]) -> FactResult:
    """Run the pod's wizard with no terminal and with the same answers; its exit code decides the end state."""
    argv = cluster.kubectl("exec", "-i", "-n", choices.namespace, pod_name(choices), "-c", POD_CONTAINER, "--", "sh", "-c", POD_ANSWERS_SCRIPT)
    descriptor, name = tempfile.mkstemp(prefix=".answers-", suffix=".json")      # mode 0600, this machine only, removed below
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(_answers_for_pod(answers, host_steps))
        code, out, err = cluster.run_with_input(argv, name)
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass
    shown = [line for line in (out + ("\n" + err if err.strip() and code != 0 else "")).splitlines() if line.strip()]
    if shown:
        say("The setup in the pod ran with your answers file. What it reported:")
        for line in shown[-60:]:
            say("  " + clean(line)[:300])
    choices.attached_code = code
    if code == 0:
        return FactResult(True, "The wizard in the pod reports that setup is complete.")
    if code == EXIT_EXCEPT_AGENT_TOOL:
        return FactResult(False, "Set up except the agent tool.")
    return FactResult(False, f"The setup in the pod stopped (exit code {code}); what it reported is shown above and nothing it finished is undone. Fix what it names, then continue with the command below.")


POD_RECORD_CHECK_SCRIPT = ('f="${FORGECOMMAND_ROOT:?}/setup-state/wizard.json"; if [ -e "$f" ] || [ -L "$f" ]; then echo record-present; else echo record-absent; fi')
# The wizard's own record (setup_wizard.RECORD_NAME in the container's setup state folder, workstation_setup.default_setup_state_root).  A link counts as present so the wizard itself refuses it.


def pod_has_setup_record(cluster: Cluster, choices: Choices) -> bool | None:
    """True when the pod already holds a setup record (attach with --resume), False when it does not (a fresh pod: attach without it, as --resume would refuse); None when the
    check itself failed, so the caller refuses rather than guesses.  Only the exact marker words are believed."""
    code, out, _err = cluster.run(cluster.kubectl("exec", "-n", choices.namespace, pod_name(choices), "-c", POD_CONTAINER, "--", "sh", "-c", POD_RECORD_CHECK_SCRIPT))
    marker = out.strip()
    if code != 0 or marker not in ("record-present", "record-absent"):
        return None
    return marker == "record-present"


def attach_to_wizard(cluster: Cluster, choices: Choices, *, interactive: bool, answers: Answers | None = None, host_steps: frozenset[str] = frozenset(),
                     say: Callable[[str], None] = lambda _line: None, command: str = RESUME_COMMAND) -> FactResult:
    """Hand the person's terminal to the wizard in the pod and return its exit code as the result.  With no terminal but an answers file it runs the pod's wizard with the same
    answers (P3b); with neither it does not run it and says plainly what is done and what is not."""
    if not interactive:
        if answers is not None:
            return _pod_wizard_headless(cluster, choices, answers, set(host_steps), say)
        return FactResult(False, "The release is installed and ready, but the setup inside the pod has not run yet. It needs you at a terminal, or an answers file given with --answers. "
                                 "Nothing else is needed. To run it, open a terminal and use the command below (or run it again with --answers FILE).")
    recorded = pod_has_setup_record(cluster, choices)
    if recorded is None:
        return FactResult(False, "The setup could not tell whether the pod already has an earlier setup record, so it did not open the wizard (opening it the wrong way would stop at once or start over). "
                                 f"Check that the pod is running and kubectl can reach it, then run `{command}`.")
    argv = cluster.kubectl("exec", "-it", "-n", choices.namespace, pod_name(choices), "-c", POD_CONTAINER, "--", "forgecommand", "setup", "wizard", *(("--resume",) if recorded else ()))
    choices.attached_code = cluster.attach(argv)
    if choices.attached_code == 0:
        return FactResult(True, "The wizard in the pod reports that setup is complete.")
    return FactResult(False, f"The wizard in the pod stopped (exit code {choices.attached_code}). To continue, run `{command}`.")


NODE_PROFILE_STEP = "cluster-node-profile"


def missing_profile_note(cluster: Cluster, choices: Choices) -> str:
    """A plain sentence when the namespace's pod events say a pod could not start because the node lacks the check profile (FC-41.4 UN1 5b); empty otherwise.  Only the pod-profile answer
    asks for the file, and the event text only selects this sentence; it is never run or trusted."""
    if choices.sandbox != "pod-profile":
        return ""
    code, out, _err = cluster.run(cluster.kubectl("get", "events", "-n", choices.namespace, "-o", r'jsonpath={range .items[*]}{.message}{"\n"}{end}'))
    if code == 0 and any("seccomp" in line.lower() and "check-sandbox.json" in line for line in out.splitlines()):
        return ("The pod could not start because a node does not have the check profile file (its events name the seccomp profile check-sandbox.json). "
                f"Put the file on every node with the command the setup step {NODE_PROFILE_STEP!r} shows, then run `{RESUME_COMMAND}`; or run `{KUBERNETES_COMMAND}` and choose job (checks only). ")
    return ""


def default_chart() -> str:
    """The chart folder shipped beside this source tree; empty when there is none (the person then names one)."""
    found = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "forgecommand"
    return str(found) if (found / "Chart.yaml").is_file() else ""


def kubernetes_steps(cluster: Cluster, choices: Choices) -> tuple[Step, ...]:
    from .setup_kubernetes_nodes import cluster_node_profile_step, kind_node_profile_step      # that module imports this one, so it is read only when the steps are made
    return (_context_step(cluster, choices), _questions_step(cluster, choices), _image_step(cluster, choices), _namespace_step(cluster, choices),
            _values_step(cluster, choices), kind_node_profile_step(cluster, choices), cluster_node_profile_step(cluster, choices), _release_step(cluster, choices),
            _listener_host_step(cluster, choices), _action_step(cluster, choices))


class HostSession(Session):
    """The engine's session for the host half: the command it prints to continue is this one, never the in-pod wizard's."""

    def not_complete_text(self) -> str:
        done = len(self.done_this_run)
        finished = f"{done} step{'s' if done != 1 else ''} finished in this run (marked Done above)" if done else "no step finished in this run"
        why = f" {self.stop_reason}" if self.stop_reason else ""
        return f"{self.position}{why} {finished.capitalize()}; the rest has not run and nothing was undone. Continue with the command above."

    def _command(self, *, resume: bool) -> str:
        """The launcher by its short name when it is on PATH, else by its full path (setup may have just installed it into a folder that is not on PATH)."""
        installed = installed_launcher(self.runner.environment)
        base = KUBERNETES_COMMAND if installed is None else f"{shlex.quote(installed)} setup kubernetes"
        return base + (" --resume" if resume else "") + (f" --state-root {self.state_root}" if self.custom_state_root else "")


def run_from_arguments(*, kubeconfig: str | None, context: str | None, namespace: str | None, chart: str | None, answers_path: str | None, plain: bool,
                       state_root: str | None, out: TextIO | None = None, err: TextIO | None = None, env: Mapping[str, str] | None = None,
                       interactive: bool | None = None, image_archive: str | None = None, image_digest: str | None = None, image_reference: str | None = None,
                       resume: bool = False, attach: Callable[[Sequence[str], Mapping[str, str]], int] | None = None) -> int:
    """``forgecommand setup kubernetes``.  Reads only its own files and the person's kubectl; imports no controller code."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    env = dict(os.environ if env is None else env)
    try:
        if state_root is None:
            from .workstation_setup import default_setup_state_root
            root = default_setup_state_root(env) / "kubernetes"
        else:
            root = Path(os.path.abspath(os.path.expanduser(state_root)))
        chart_path = chart or default_chart()
        packed = Path(chart_path)
        if not chart_path or not ((packed / "Chart.yaml").is_file() or (packed.suffix == ".tgz" and packed.is_file())):
            raise WizardError("The Helm chart was not found. Name it with --chart: the folder that holds Chart.yaml, or a packaged chart file ending in .tgz. Nothing was changed.")
        if (image_archive is None) != (image_digest is None):
            raise WizardError("--image-archive and --image-digest go together: give both (the archive file and the digest it must record, sha256: and 64 hex digits) or neither. Nothing was changed.")
        if image_reference is not None and image_archive is None:
            raise WizardError("--image-reference names the image of an --image-archive, so it needs --image-archive and --image-digest too. Nothing was changed.")
        if image_digest is not None and not _DIGEST.fullmatch(image_digest):
            raise WizardError("--image-digest must be sha256: followed by 64 lower-case hex digits. Nothing was changed.")
        if image_reference is not None and not (_REPOSITORY.fullmatch(image_reference) and len(image_reference) <= 255):
            raise WizardError("--image-reference is the image's repository name only, with no tag and no digest, in lower-case letters, digits and . _ / - (for example forgecommand or team/forgecommand). Nothing was changed.")
        if image_archive is not None:
            image_archive = os.path.abspath(image_archive)
            if not os.path.isfile(image_archive) or os.path.islink(image_archive):
                raise WizardError("--image-archive must be an image archive file (not a link or a folder). Nothing was changed. Check the path, or install with `./install.sh --kubernetes --bundle \"<path-to-bundle>\" --expected-sha256 \"<digest>\"`, which stages it for you.")
        if kubeconfig is not None:
            kubeconfig = os.path.abspath(kubeconfig)
        if namespace is not None and not _DNS_LABEL.fullmatch(namespace):
            raise WizardError("The namespace must be lower-case letters, digits and dashes, for example forgecommand. Nothing was changed.")
        answers = load_answers(Path(answers_path)) if answers_path is not None else None
    except WizardError as exc:
        print(clean(exc), file=err)
        return EXIT_NOT_COMPLETE
    if resume:
        print("Resuming. Every host step is checked again first; nothing is taken from an earlier run.", file=out)
    cluster = Cluster(kubeconfig or "", context or "", env, attach)
    choices = Choices(namespace=namespace or "", chart=os.path.abspath(chart_path), image_archive=image_archive or "", image_digest=image_digest or "",
                      image_repository=image_reference or "")
    if interactive is None:
        interactive = answers is None and bool(getattr(sys.stdin, "isatty", lambda: False)())

    held: list[HostSession] = []

    def completion() -> FactResult:
        me = held[0]
        found = attach_to_wizard(cluster, choices, interactive=interactive, answers=answers, host_steps=frozenset(step.name for step in me.steps), say=me.say,
                                 command=me.resume_command())
        if not found.done and choices.attached_code == EXIT_EXCEPT_AGENT_TOOL:
            me.skipped_steps.append("the pod's setup steps that need the agent tool (listed above)")
            me.skipped_detail = "the pod's setup steps that need the agent tool (listed above)"
            me.except_next = ("Next: copy the agent program into the pod: run the command below at a terminal (it asks which program to copy), or give agent_program_source "
                              "in the answers file's cluster-host-action step and leave skip_agent_program out, then run:")
        if found.done:
            # P4-07: the controller commands run in the pod, so the host person gets the same kubectl form the rest of this setup uses; the dashboard is the guide's port-forward.
            pod = [*cluster.kubectl("exec", "-it", "-n", choices.namespace, pod_name(choices), "-c", POD_CONTAINER, "--", "forgecommand", "--root", STATE_ROOT_IN_POD)]
            me.next_commands = tuple(shlex.join([*pod, *words]) for words in (("resume",), ("workers", "resume")))
            forward = shlex.join(cluster.kubectl("port-forward", "-n", choices.namespace, f"pod/{pod_name(choices)}", "8765:8765"))
            me.next_dashboard = f"Then open the dashboard: run `{forward}` (it stays in the foreground until you press Ctrl+C) and open http://127.0.0.1:8765 in a browser."
        return found

    session = HostSession(steps=kubernetes_steps(cluster, choices), look=resolve_look(plain, env, out), out=out, err=err, state_root=root, runner=CommandRunner(env),
                          answers=answers, interactive=interactive, custom_state_root=state_root is not None, completion=completion)
    held.append(session)
    try:
        code = run_wizard(session)
        return choices.attached_code if choices.attached_code is not None else code
    finally:
        session.reset_screen()
