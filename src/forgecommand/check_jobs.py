"""Controller-owned checks as short-lived Kubernetes Jobs (Stage 15b part S2, D-021).

This is the opt-in fallback for clusters whose pods cannot create the user namespaces bubblewrap needs.  It is
never "no sandbox": each check runs in its own pod that has no service-account token, no network (NetworkPolicy
deny-all, rendered by the chart), a non-root user, a read-only root filesystem, resource limits, and a deadline.
The candidate worktree reaches the pod only as a read-only snapshot that the controller copied into its own
state volume; the pod verifies the snapshot's digest before it runs anything.

Authority: the Job's pass/fail is the exit status Kubernetes records for the container (not something the
candidate can write).  The log record only carries output and digests, and every field is cross-checked.  Any
missing permission, unknown Job or pod state, wrong digest, or malformed record is a failure, never a pass.

Standard library only: a small HTTPS client authenticates with the mounted service-account token.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import time
from dataclasses import dataclass
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import check_program_rules, kube_api
from .errors import ConductorError

CONFIG_ENV = "FORGECOMMAND_CHECK_JOBS_CONFIG"
SERVICE_ACCOUNT_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
STAGING_SUBPATH = ".runtime/check-inputs"
JOB_PYTHON = "/opt/forgecommand/bin/python"
RESULT_MARKER = "FORGECOMMAND-CHECK-RESULT "
RESULT_SCHEMA = 2
OUTPUT_LIMIT = 20000
SNAPSHOT_MAX_BYTES = 512 * 1024 * 1024
SNAPSHOT_MAX_FILES = 100_000
LOG_LIMIT_BYTES = 1024 * 1024
RESPONSE_LIMIT_BYTES = kube_api.RESPONSE_LIMIT_BYTES
SOURCE_ENV = "FORGECOMMAND_CHECK_COMMAND"
KIND_ENV = "FORGECOMMAND_CHECK_KIND"   # always set: "catalog" (PROGRAM_ENV present) or "task" (PROGRAM_ENV absent); the runner refuses any other combination before it spawns (b1a-2a S1)
PROGRAM_ENV = "FORGECOMMAND_CHECK_PROGRAM"   # a catalog check only: the JSON argv list; the runner inspects argv[0] in the pod (P8-04 b1a-2a)
DIGEST_ENV = "FORGECOMMAND_CHECK_INPUT_DIGEST"
TIMEOUT_ENV = "FORGECOMMAND_CHECK_TIMEOUT"
PROBE_ENV = "FORGECOMMAND_CHECK_PROBE_TARGETS"
WORKSPACE = "/workspace"
CONTAINER_NAME = "check"
JOB_NAME_PATTERN = re.compile(r"^fc-check-[0-9a-f]{12}$")
_NAME_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")
_DEADLINE_GRACE_SECONDS = 120
_STALE_SNAPSHOT_SECONDS = 2 * 3600

#: Namespace-scoped permissions the controller needs, as (apiGroup, resource, verb).  The chart's Role grants exactly these.
#: ``pods`` get/list is needed only to find the one pod a Job created: the Kubernetes log endpoint is addressed by pod name.
REQUIRED_PERMISSIONS: tuple[tuple[str, str, str], ...] = (
    ("batch", "jobs", "create"), ("batch", "jobs", "get"), ("batch", "jobs", "list"), ("batch", "jobs", "watch"), ("batch", "jobs", "delete"),
    ("", "pods", "get"), ("", "pods", "list"), ("", "pods/log", "get"),
)


class CheckJobError(ConductorError):
    """The Job fallback cannot give a trustworthy answer; the check is treated as not run (fail closed)."""


@dataclass(frozen=True)
class JobFallbackConfig:
    image: str
    pull_policy: str
    claim: str
    state_mount: str
    instance: str
    name: str
    selector_labels: Mapping[str, str]
    resources: Mapping[str, Any]
    max_seconds: int
    tmp_size: str
    pull_secrets: tuple[str, ...]


@dataclass(frozen=True)
class JobOutcome:
    exit_code: int
    output: str
    timed_out: bool = False
    refusal: str | None = None      # the runner refused the catalog check's program (nothing ran): the inspection words


def _fail(message: str) -> CheckJobError:
    return CheckJobError(message)


# The Docker reference grammar, strictly: an optional registry domain (it must contain a dot or a port, or be `localhost`; no IPv6 literal),
# lowercase path components, an optional tag, and the digest.  Anything else (an empty component, an uppercase path, userinfo, a query) does not match.
_PATH_PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_DOMAIN_PART = r"(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])"
_DOMAIN = rf"(?:{_DOMAIN_PART}(?:\.{_DOMAIN_PART})+(?::[0-9]{{1,5}})?|{_DOMAIN_PART}:[0-9]{{1,5}}|localhost(?::[0-9]{{1,5}})?)"
_REPOSITORY = rf"(?:{_DOMAIN}/)?{_PATH_PART}(?:/{_PATH_PART})*"
_TAG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
_REPOSITORY_LIMIT = 255
_PINNED_IMAGE = re.compile(rf"({_REPOSITORY})(?::{_TAG})?@sha256:([0-9a-f]{{64}})")        # the configured image: repository, optional tag, digest
_IMAGE_REPOSITORY = re.compile(_REPOSITORY)
_IMAGE_ID_FORM = re.compile(rf"(docker-pullable://)?({_REPOSITORY})@sha256:([0-9a-f]{{64}})")   # a runtime's imageID: optional docker-pullable://, repository, digest


def _pinned_parts(image: Any) -> "re.Match[str] | None":
    found = _PINNED_IMAGE.fullmatch(image) if isinstance(image, str) and len(image) <= 600 else None
    return found if found is not None and len(found.group(1)) <= _REPOSITORY_LIMIT else None


def _image_id_parts(value: Any) -> "re.Match[str] | None":
    found = _IMAGE_ID_FORM.fullmatch(value) if isinstance(value, str) and len(value) <= 600 else None
    return found if found is not None and len(found.group(2)) <= _REPOSITORY_LIMIT else None


def image_digest(image: str) -> str | None:
    """The lowercase 64-hex digest of a ``repo@sha256:..`` or ``repo:tag@sha256:..`` image reference, else ``None``."""
    found = _pinned_parts(image)
    return found.group(2) if found else None


def _image_text(image: Any) -> str:
    """The configured image as a description, never as text: even a well-formed reference can hold a token in a path or a tag
    (``registry.example.test/token123/repo:latest``), so only the form, the length and at most 12 hex of a digest are shown."""
    return _describe_image(image)


_REASON_TOKEN = re.compile(r"[A-Z][A-Za-z]{0,63}")
_DNS_SUBDOMAIN = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*")


_KNOWN_REASONS = {name: name for name in (
    "ImagePullBackOff", "ErrImagePull", "CrashLoopBackOff", "OOMKilled", "DeadlineExceeded", "BackoffLimitExceeded", "Completed", "Error",
    "ContainerCreating", "PodInitializing", "CreateContainerConfigError", "InvalidImageName", "Evicted", "Unschedulable")}


def _safe_reason(value: Any) -> str:
    """A Kubernetes status reason is shown only when it is one of a fixed list of known words, and then as the fixed word from the list, never the
    cluster's own text: a secret can be a single CamelCase-shaped word (``BearerAbcDef``), so shape alone is not a safe test."""
    return _KNOWN_REASONS.get(value, "an unrecognized reason") if isinstance(value, str) else "an unrecognized reason"


def _pod_name_text(value: Any) -> str:
    return value if isinstance(value, str) and _DNS_SUBDOMAIN.fullmatch(value) else "<the check pod>"


def _describe_image(value: Any) -> str:
    """A description of an untrusted image or imageID value for a refusal message.  It never repeats the text itself (a reference can carry a
    token, a password or a query string): only the form detected, the length, and at most the first 12 hex digits of a digest found in it."""
    if not isinstance(value, str):
        return f"a value that is not text (type {type(value).__name__})"
    found = _image_id_parts(value)
    form = "the plain form" if found is not None and not found.group(1) else "the docker-pullable form" if found is not None else "an unrecognized form"
    digest = re.search(r"sha256:([0-9a-f]{64})", value)
    return f"{form}, {len(value)} characters" + (f", digest sha256:{digest.group(1)[:12]}..." if digest else ", no sha256 digest found")


def require_pinned(config: JobFallbackConfig) -> None:
    """Refuse a check Job image that is not pinned by digest (a tag can be moved to different files)."""
    if image_digest(config.image) is None:
        raise _fail(
            f"the check Job image ({_image_text(config.image)}; the reference itself is not printed, because a path or tag can hold a token) is a tag, which can be moved to different files; set `image.digest` "
            "(or `verification.jobFallback.image` with `@sha256:`) to the digest of the image you approved (the form is `repository[:tag]@sha256:<64 lowercase hex>`). "
            "Until then the Job fallback is unusable and FULL verification on this backend fails closed.")


def load_config(environ: Mapping[str, str] | None = None) -> JobFallbackConfig | None:
    """Read the chart-rendered Job fallback configuration; ``None`` when the fallback is not configured."""
    source = (environ if environ is not None else os.environ).get(CONFIG_ENV)
    if source is None or not source.strip():
        return None
    try:
        raw = json.loads(source)
    except json.JSONDecodeError as exc:
        raise _fail(f"{CONFIG_ENV} is not valid JSON ({exc.msg}); the Job fallback is unusable until the chart value is fixed") from None
    if not isinstance(raw, dict):
        raise _fail(f"{CONFIG_ENV} must be a JSON object; the Job fallback is unusable until the chart value is fixed")
    allowed = {"image", "pullPolicy", "claim", "stateMount", "instance", "name", "selectorLabels", "resources", "maxSeconds", "tmpSize", "pullSecrets"}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise _fail(f"{CONFIG_ENV} has unknown fields {unknown}; the Job fallback refuses configuration it does not understand")

    def text(key: str, pattern: re.Pattern[str] | None = None, *, default: str | None = None) -> str:
        value = raw.get(key, default)
        if not isinstance(value, str) or not value or len(value) > 253 or "\x00" in value or (pattern is not None and not pattern.fullmatch(value)):
            raise _fail(f"{CONFIG_ENV} field '{key}' is missing or malformed; the Job fallback is unusable until the chart value is fixed")
        return value

    selector = raw.get("selectorLabels")
    if not isinstance(selector, dict) or not selector or not all(isinstance(k, str) and isinstance(v, str) and k and v for k, v in selector.items()):
        raise _fail(f"{CONFIG_ENV} field 'selectorLabels' must be a non-empty map of strings")
    resources = raw.get("resources")
    if not isinstance(resources, dict) or not isinstance(resources.get("limits"), dict) or not resources["limits"]:
        raise _fail(f"{CONFIG_ENV} field 'resources' must declare limits so a check cannot use unbounded memory or CPU")
    seconds = raw.get("maxSeconds")
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 30 <= seconds <= 86400:
        raise _fail(f"{CONFIG_ENV} field 'maxSeconds' must be a whole number between 30 and 86400")
    pull_secrets = raw.get("pullSecrets", [])
    if not isinstance(pull_secrets, list) or not all(isinstance(item, str) and _NAME_PATTERN.fullmatch(item) for item in pull_secrets):
        raise _fail(f"{CONFIG_ENV} field 'pullSecrets' must be a list of Secret names")
    pull_policy = text("pullPolicy", default="IfNotPresent")
    if pull_policy not in {"Always", "IfNotPresent", "Never"}:
        raise _fail(f"{CONFIG_ENV} field 'pullPolicy' must be Always, IfNotPresent or Never")
    state_mount = text("stateMount", default="/var/lib/forgecommand")
    if not state_mount.startswith("/") or ".." in Path(state_mount).parts:
        raise _fail(f"{CONFIG_ENV} field 'stateMount' must be an absolute path")
    return JobFallbackConfig(
        image=text("image"), pull_policy=pull_policy, claim=text("claim", _NAME_PATTERN), state_mount=state_mount,
        instance=text("instance"), name=text("name"), selector_labels=dict(selector), resources=dict(resources), max_seconds=seconds,
        tmp_size=text("tmpSize", default="64Mi"), pull_secrets=tuple(pull_secrets),
    )


# ---------------------------------------------------------------------------------------------- Kubernetes API client

Transport = kube_api.Transport


class KubernetesApi(kube_api.KubernetesApi):
    """The check Jobs' view of the shared client (``kube_api``): the pod's own service-account files, read fresh for every request, with the words the chart-based install needs."""

    error_class = CheckJobError
    words_unauthorized = "the Kubernetes API did not accept the pod's service-account token (401); the pod may need to be restarted"
    words_forbidden = ("the Kubernetes API refused {method} {path} (403): the controller's service account lacks the namespace-scoped Role for check Jobs. Run forgecommand setup "
                       "wizard in the pod; its check step hands you to forgecommand setup kubernetes on your machine, which reapplies the check-isolation answer (job) and "
                       "restores a Role or RoleBinding that was removed. Only for a release that setup did not make: helm upgrade <release> <chart> --reuse-values "
                       "--set verification.jobFallback.enabled=true.")
    words_ca_missing = "the Kubernetes API certificate authority file is missing, so the API cannot be authenticated; nothing was sent"
    words_ca_unreadable = "the Kubernetes API certificate authority file cannot be read as certificates, so the API cannot be authenticated; nothing was sent"
    words_unreachable = ("the Kubernetes API at {host}:{port} could not be reached ({kind}). If the controller's NetworkPolicy restricts egress, allow the API server; "
                         "otherwise check the cluster.")
    words_log_forbidden = "the Kubernetes API refused to read the check pod's log (403): the Role lacks pods/log get"
    words_log_failed = "the check pod's log could not be read (status {status})"

    def __init__(
        self, *, service_account_dir: Path = SERVICE_ACCOUNT_DIR, host: str | None = None, port: int | None = None,
        timeout: float = 20.0, transport: Transport | None = None,
    ) -> None:
        self.service_account_dir = Path(service_account_dir)
        super().__init__(
            host=host or os.environ.get("KUBERNETES_SERVICE_HOST") or "kubernetes.default.svc", port=port or int(os.environ.get("KUBERNETES_SERVICE_PORT") or 443),
            token=lambda: self._read("token", 16384),
            ca_file=lambda: str(self.service_account_dir / "ca.crt") if (self.service_account_dir / "ca.crt").is_file() else None,
            timeout=timeout, transport=transport)

    # -- identity files
    def _read(self, name: str, limit: int) -> str:
        path = self.service_account_dir / name
        try:
            with path.open("rb") as handle:
                data = handle.read(limit + 1)
        except OSError as exc:
            raise _fail(
                f"the Kubernetes service-account file {name} is not available ({type(exc).__name__}). The controller pod has no "
                "token for the Kubernetes API. Run forgecommand setup wizard in the pod; its check step hands you to forgecommand setup kubernetes on "
                "your machine, which reapplies the check-isolation answer (job) so the pod receives one. Only for a release that setup did not make: helm upgrade "
                "<release> <chart> --reuse-values --set verification.jobFallback.enabled=true."
            ) from None
        if not data or len(data) > limit:
            raise _fail(f"the Kubernetes service-account file {name} is empty or unexpectedly large")
        return data.decode("utf-8", "replace").strip()

    @property
    def namespace(self) -> str:
        value = self._read("namespace", 253)
        if not _NAME_PATTERN.fullmatch(value):
            raise _fail("the pod namespace file does not hold a valid namespace name")
        return value


def new_api() -> KubernetesApi:
    """Seam for tests: the client the controller uses when it runs checks as Jobs."""
    return KubernetesApi()


def permission_gaps(api: KubernetesApi, namespace: str | None = None) -> list[str]:
    """Ask the API (SelfSubjectAccessReview, allowed to every authenticated caller) which required permissions are missing."""
    namespace = namespace or api.namespace
    missing: list[str] = []
    for group, resource, verb in REQUIRED_PERMISSIONS:
        resource_name, _, subresource = resource.partition("/")
        attributes: dict[str, Any] = {"namespace": namespace, "verb": verb, "group": group, "resource": resource_name}
        if subresource:
            attributes["subresource"] = subresource
        status, answer = api.request("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", {
            "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": {"resourceAttributes": attributes}})
        allowed = isinstance(answer, dict) and isinstance(answer.get("status"), dict) and answer["status"].get("allowed") is True
        if status not in (200, 201) or not allowed:
            missing.append(f"{verb} {resource}")
    return missing


# ---------------------------------------------------------------------------------------------- snapshot

def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_digest(root: Path) -> str:
    """Digest of a tree's names, kinds, executable bits, symlink targets and file contents (symlinks are never followed)."""
    entries: list[tuple[str, str]] = []

    def walk(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as scan:
            children = sorted(scan, key=lambda entry: entry.name)
        for child in children:
            relative = prefix + child.name
            details = child.stat(follow_symlinks=False)
            if stat.S_ISLNK(details.st_mode):
                entries.append((relative, "L " + os.readlink(child.path)))
            elif stat.S_ISDIR(details.st_mode):
                entries.append((relative, "D"))
                walk(Path(child.path), relative + "/")
            elif stat.S_ISREG(details.st_mode):
                entries.append((relative, f"F {1 if details.st_mode & 0o111 else 0} {_file_digest(Path(child.path))}"))
            else:
                raise _fail(f"the snapshot contains a special file ({relative}); only files, directories and symlinks are allowed")

    walk(Path(root), "")
    overall = hashlib.sha256(b"forgecommand-check-snapshot-v1\n")
    for relative, description in sorted(entries):
        overall.update(f"{relative}\0{description}\n".encode("utf-8", "surrogateescape"))
    return overall.hexdigest()


def stage_snapshot(source: Path, destination: Path) -> str:
    """Copy a worktree (without Git metadata) to ``destination`` and return the digest of what was copied.

    ``destination`` must not exist.  Only regular files, directories and symlinks are copied; a special file, an
    oversized tree, or a source that is not a directory is refused so nothing unexpected reaches the pod.
    """
    source = Path(source)
    if not source.is_dir():
        raise _fail(f"the candidate worktree {source} is not a directory")
    destination.mkdir(parents=True, mode=0o700)
    total = {"bytes": 0, "files": 0}

    def copy(directory: Path, target: Path, top: bool) -> None:
        with os.scandir(directory) as scan:
            children = sorted(scan, key=lambda entry: entry.name)
        for child in children:
            if top and child.name == ".git":
                continue  # Git metadata lies outside the snapshot; checks that call git need the in-process sandbox
            details = child.stat(follow_symlinks=False)
            destination_path = target / child.name
            total["files"] += 1
            if total["files"] > SNAPSHOT_MAX_FILES:
                raise _fail(f"the candidate worktree has more than {SNAPSHOT_MAX_FILES} entries, which is more than the Job fallback copies")
            if stat.S_ISLNK(details.st_mode):
                os.symlink(os.readlink(child.path), destination_path)
            elif stat.S_ISDIR(details.st_mode):
                destination_path.mkdir(mode=0o755)
                copy(Path(child.path), destination_path, False)
            elif stat.S_ISREG(details.st_mode):
                total["bytes"] += details.st_size
                if total["bytes"] > SNAPSHOT_MAX_BYTES:
                    raise _fail(f"the candidate worktree is larger than {SNAPSHOT_MAX_BYTES // (1024 * 1024)} MiB, which is more than the Job fallback copies")
                shutil.copyfile(child.path, destination_path, follow_symlinks=False)
                os.chmod(destination_path, 0o755 if details.st_mode & 0o111 else 0o644)
            else:
                raise _fail(f"the candidate worktree contains a special file ({child.name}); the Job fallback copies only files, directories and symlinks")

    copy(source, destination, True)
    os.chmod(destination, 0o755)
    return tree_digest(destination)


def purge_stale_snapshots(staging_root: Path, *, now: float | None = None, older_than: float = _STALE_SNAPSHOT_SECONDS) -> int:
    """Remove snapshot directories left by an earlier controller that stopped mid-check (best effort)."""
    removed = 0
    current = now if now is not None else time.time()
    try:
        entries = list(os.scandir(staging_root))
    except OSError:
        return 0
    for entry in entries:
        if not JOB_NAME_PATTERN.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            if current - entry.stat(follow_symlinks=False).st_mtime > older_than:
                shutil.rmtree(entry.path, ignore_errors=True)
                removed += 1
        except OSError:
            continue
    return removed


# ---------------------------------------------------------------------------------------------- the Job

def job_labels(config: JobFallbackConfig) -> dict[str, str]:
    return {"app.kubernetes.io/name": config.name, "app.kubernetes.io/instance": config.instance, "app.kubernetes.io/component": "check"}


def build_job(
    config: JobFallbackConfig, name: str, command: str, digest: str, seconds: int, probes: "list[tuple[str, int]] | None" = None,
    argv: "Sequence[str] | None" = None,
) -> dict[str, Any]:
    """The Job manifest for one check.  Everything restrictive is explicit rather than inherited from cluster defaults."""
    labels = job_labels(config)
    program_env = [{"name": PROGRAM_ENV, "value": json.dumps(list(argv))}] if argv is not None else []   # never an exec string: the runner builds the spawn after inspecting argv[0]
    container: dict[str, Any] = {
        "name": CONTAINER_NAME, "image": config.image, "imagePullPolicy": config.pull_policy,
        "command": [JOB_PYTHON, "-I", "-m", "forgecommand.check_job_runner"],
        "workingDir": WORKSPACE,
        "env": [
            {"name": SOURCE_ENV, "value": command}, {"name": KIND_ENV, "value": "catalog" if argv is not None else "task"}, *program_env, {"name": DIGEST_ENV, "value": digest}, {"name": TIMEOUT_ENV, "value": str(seconds)},
            {"name": PROBE_ENV, "value": json.dumps([[host, port] for host, port in (probes or [])])},
        ],
        "securityContext": {
            "allowPrivilegeEscalation": False, "privileged": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True,
            "runAsUser": 10001, "runAsGroup": 10001, "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"},
        },
        "resources": json.loads(json.dumps(config.resources)),
        "volumeMounts": [
            {"name": "workspace", "mountPath": WORKSPACE, "subPath": f"{STAGING_SUBPATH}/{name}", "readOnly": True},
            {"name": "tmp", "mountPath": "/tmp"},
        ],
    }
    pod_spec: dict[str, Any] = {
        "restartPolicy": "Never", "automountServiceAccountToken": False, "enableServiceLinks": False, "hostNetwork": False,
        "hostPID": False, "hostIPC": False, "shareProcessNamespace": False,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
        # The state claim is ReadWriteOnce, so the check pod runs on the controller's node (as the chart's backup Job does).
        "affinity": {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
            {"topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchLabels": dict(config.selector_labels)}}]}},
        "containers": [container],
        "volumes": [
            {"name": "workspace", "persistentVolumeClaim": {"claimName": config.claim, "readOnly": True}},
            {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": config.tmp_size}},
        ],
    }
    if config.pull_secrets:
        pod_spec["imagePullSecrets"] = [{"name": item} for item in config.pull_secrets]
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "labels": labels},
        "spec": {
            "completions": 1, "parallelism": 1, "backoffLimit": 0,
            "activeDeadlineSeconds": seconds + _DEADLINE_GRACE_SECONDS, "ttlSecondsAfterFinished": 600,
            "template": {"metadata": {"labels": labels}, "spec": pod_spec},
        },
    }


def _condition(job: Mapping[str, Any], kind: str) -> Mapping[str, Any] | None:
    for item in (job.get("status") or {}).get("conditions") or []:
        if isinstance(item, dict) and item.get("type") == kind and item.get("status") == "True":
            return item
    return None


def _wait_for_job(api: KubernetesApi, path: str, deadline: float, *, sleep: Callable[[float], None], clock: Callable[[], float]) -> Mapping[str, Any]:
    pause = 1.0
    while True:
        status, job = api.request("GET", path)
        if status == 404 or not isinstance(job, dict):
            raise _fail("the check Job disappeared before it finished; its result cannot be trusted")
        if _condition(job, "Complete") or _condition(job, "Failed"):
            return job
        if clock() >= deadline:
            raise _fail("the check Job did not finish within its deadline and its state is unknown; it was removed")
        sleep(pause)
        pause = min(pause + 0.5, 3.0)


def _parse_record(log: str) -> dict[str, Any] | None:
    lines = [line for line in log.splitlines() if line.startswith(RESULT_MARKER)]
    if len(lines) != 1:
        return None
    try:
        record = json.loads(lines[0][len(RESULT_MARKER):])
    except json.JSONDecodeError:
        return None
    return record if isinstance(record, dict) else None


_PROGRAM_KEYS = {"path", "real", "interpreter", "inspection"}


def _check_program(program: Any, argv: "Sequence[str] | None", output: str, exit_code: int) -> str | None:
    """Validate the runner's inspection attestation; returns the refusal words when the runner refused the program, ``None`` when it passed, raises when the record is not credible."""
    if argv is None:
        if program is not None:
            raise _fail("the check pod attested a program inspection for a check that names no program; the result was refused")
        return None
    if not isinstance(program, dict) or set(program) != _PROGRAM_KEYS or program["path"] != argv[0] or program["inspection"] not in ("passed", "refused"):
        raise _fail("the check pod's result record carries no valid program inspection for this catalog check; it was refused")
    real, interpreter = program["real"], program["interpreter"]
    if program["inspection"] == "refused":
        if real is not None or interpreter is not None or exit_code != 125 or not output:
            raise _fail("the check pod's refusal record is malformed; it was refused")
        return output
    if not check_program_rules.normalised_under_usr(real) or not (interpreter is None or check_program_rules.normalised_under_usr(interpreter)):
        raise _fail("the check pod attested a program path that is not a plain absolute path under /usr; the result was refused")
    return None


def _verify_record(record: Mapping[str, Any], *, command: str, digest: str, exit_code: int, argv: "Sequence[str] | None" = None) -> JobOutcome:
    schema = record.get("schema")
    if type(schema) is int and schema == 1:
        raise _fail("the check Job image is older than this controller (result schema 1); set `image.digest` to this release's image")
    expected = {"schema", "input_digest", "observed_digest", "command_sha256", "exit_code", "timed_out", "output", "output_sha256", "network_isolated", "program"}
    if set(record) != expected or type(schema) is not int or schema != RESULT_SCHEMA:
        raise _fail("the check pod's result record has an unexpected shape; it was refused")
    output = record["output"]
    if not isinstance(output, str) or len(output) > OUTPUT_LIMIT or not isinstance(record["timed_out"], bool):
        raise _fail("the check pod's result record is malformed; it was refused")
    if type(record["exit_code"]) is not int:   # not bool, and not a float such as 0.0 or -0.0, which compare equal to an int
        raise _fail("the check pod's result record is malformed (its exit code is not a whole number); it was refused")
    if record["timed_out"] and record["exit_code"] != 124:
        raise _fail("the check pod's result record says the check timed out but its exit code is not the timeout code (124); the result was refused")
    if record["input_digest"] != digest or record["observed_digest"] != digest:
        raise _fail("the check pod saw a different candidate than the controller staged (digest mismatch); the result was refused")
    if record["command_sha256"] != hashlib.sha256(command.encode("utf-8")).hexdigest():
        raise _fail("the check pod ran a different command than the controller sent (digest mismatch); the result was refused")
    if record["network_isolated"] is not True:
        raise _fail(
            "the check pod could still reach the network, so the check was not run. The cluster's network plugin must enforce NetworkPolicy "
            "for the Job fallback (the chart denies the check pods all traffic); use a plugin that does, or use the pod profile instead. "
            + (f"Detail: {output[:300]}" if isinstance(output, str) else "")
        )
    if record["output_sha256"] != hashlib.sha256(output.encode("utf-8")).hexdigest():
        raise _fail("the check pod's output does not match its digest; the result was refused")
    if record["exit_code"] != exit_code:
        raise _fail("the check pod's reported exit code differs from the exit status Kubernetes recorded; the result was refused")
    refusal = _check_program(record["program"], argv, output, exit_code)
    return JobOutcome(exit_code, output, record["timed_out"], refusal)


def run_check_job(
    config: JobFallbackConfig, api: KubernetesApi, command: str, worktree: Path, timeout: int, *, argv: "Sequence[str] | None" = None,
    sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
) -> JobOutcome:
    """Run one check as a Job and return its verified outcome, or raise CheckJobError (fail closed)."""
    require_pinned(config)   # defense in depth: no Job is created for an image that is not pinned by digest, whatever the caller checked
    if not isinstance(command, str) or not command.strip() or "\x00" in command:
        raise _fail("the required check must be a non-empty command string")
    if argv is not None and (not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(item, str) and item for item in argv) or shlex.join(argv) != command):
        raise _fail("the catalog check's argument list does not match its command; it was not run")
    namespace = api.namespace
    seconds = max(1, min(int(timeout), config.max_seconds))
    staging_root = Path(config.state_mount) / STAGING_SUBPATH
    staging_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    purge_stale_snapshots(staging_root, older_than=max(_STALE_SNAPSHOT_SECONDS, 2 * config.max_seconds + 3600))
    name = "fc-check-" + secrets.token_hex(6)
    staged = staging_root / name
    jobs_path = f"/apis/batch/v1/namespaces/{namespace}/jobs"
    job_path = f"{jobs_path}/{name}"
    created = False
    try:
        digest = stage_snapshot(worktree, staged)
        manifest = build_job(config, name, command, digest, seconds, api.probe_targets(), argv)
        status, job = api.request("POST", jobs_path, manifest)
        if status not in (200, 201) or not isinstance(job, dict) or (job.get("metadata") or {}).get("name") != name:
            raise _fail("the Kubernetes API did not confirm the check Job it was asked to create")
        created = True
        uid = (job.get("metadata") or {}).get("uid")
        finished = _wait_for_job(api, job_path, clock() + seconds + 2 * _DEADLINE_GRACE_SECONDS, sleep=sleep, clock=clock)
        return _collect(api, namespace, name, uid or (finished.get("metadata") or {}).get("uid"), finished, command, digest, argv, config.image, manifest["spec"]["template"]["spec"],
                        manifest["spec"]["template"]["metadata"]["labels"])
    finally:
        if created:
            try:
                api.request("DELETE", job_path, {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})
            except CheckJobError:
                pass  # ttlSecondsAfterFinished and the deadline remove it; the staged copy below is removed regardless
        shutil.rmtree(staged, ignore_errors=True)


_IMAGE_MISMATCH = "the check pod ran a different image than the approved digest"
_REPORTED_CONTAINERS_LIMIT = 5


def _image_refusal(reason: str, expected: str, observed: str) -> CheckJobError:
    """``observed`` is always a description built by ``_describe_image`` or ``_describe_containers``, never raw pod text."""
    return _fail(f"{_IMAGE_MISMATCH} (reason: {reason}; expected {expected}; observed {observed}). The result was refused.")


def _describe_containers(containers: Any) -> str:
    if not isinstance(containers, list):
        return "a `containers` value that is not a list"
    parts = []
    for index, item in enumerate(containers[:_REPORTED_CONTAINERS_LIMIT], start=1):
        if not isinstance(item, dict):
            parts.append(f"#{index} not an object")
            continue
        named = f"named `{CONTAINER_NAME}`" if item.get("name") == CONTAINER_NAME else f"not named `{CONTAINER_NAME}`"
        parts.append(f"#{index} {named}, image {_describe_image(item.get('image'))}")
    more = f"; and {len(containers) - _REPORTED_CONTAINERS_LIMIT} more" if len(containers) > _REPORTED_CONTAINERS_LIMIT else ""
    return f"{len(containers)} container(s): " + ("; ".join(parts) or "none") + more


def _require_approved_image(pod: Mapping[str, Any], config_image: str) -> None:
    """The pod ran only the approved image: one ``check`` container, no init or ephemeral containers, one status, and the digest reported.

    imageID forms accepted, matched in full against the Docker reference grammar (see ``_REPOSITORY``): containerd/CRI-O
    ``<repository>@sha256:<hex>`` and ``docker-pullable://<repository>@sha256:<hex>``.
    The bare ``sha256:<hex>`` some runtimes report is refused: it can be an image config id, not the manifest digest, so it is weak evidence.
    Anything else (empty, other algorithm, a chained digest, an empty or uppercase path, a query or credentials, a different digest) is refused.
    Init and ephemeral containers (in the spec or the status) are refused because another image may have run in the pod.
    A refusal never repeats the observed text, only a description of it (``_describe_image``).
    """
    wanted = image_digest(config_image)
    spec, pod_status = pod.get("spec") or {}, pod.get("status") or {}
    containers = spec.get("containers")
    if (wanted is None or not isinstance(containers, list) or len(containers) != 1 or not isinstance(containers[0], dict)
            or containers[0].get("name") != CONTAINER_NAME or containers[0].get("image") != config_image):
        raise _image_refusal("the pod did not have exactly one `check` container with the approved image",
                             f"one container `{CONTAINER_NAME}` with the configured image ({_image_text(config_image)})", _describe_containers(containers))
    for field, found in (("spec.initContainers", spec.get("initContainers")), ("spec.ephemeralContainers", spec.get("ephemeralContainers")),
                         ("status.initContainerStatuses", pod_status.get("initContainerStatuses")), ("status.ephemeralContainerStatuses", pod_status.get("ephemeralContainerStatuses"))):
        if found:
            raise _fail(
                f"the check pod had an init or ephemeral container (field `{field}`), so another image may have run in it; the result was refused. "
                "Something injected it, such as a service-mesh sidecar injector: turn sidecar or container injection off for the check pods "
                "(they carry the label `app.kubernetes.io/component: check`; use that label or a namespace setting), then re-run verification.")
    statuses = pod_status.get("containerStatuses")
    named = statuses if isinstance(statuses, list) and len(statuses) == 1 and isinstance(statuses[0], dict) and statuses[0].get("name") == CONTAINER_NAME else []
    image_id = named[0].get("imageID") if named else None
    expected = f"`<repository>@sha256:{wanted}` or `docker-pullable://<repository>@sha256:{wanted}`"
    if not isinstance(image_id, str) or not image_id:
        raise _image_refusal("the runtime reported no imageID for the `check` container", expected, _describe_image(image_id))
    found = _image_id_parts(image_id)
    if found is None:
        raise _image_refusal("the imageID is not one of the supported forms", expected, _describe_image(image_id))
    if found.group(3) != wanted:
        raise _image_refusal("the imageID carries a different digest", expected, _describe_image(image_id))


# What a cluster may add to the check pod on its own: defaults filled in by the API server or the scheduler.  Each added key is checked for the value
# a cluster would set, not just allowed by name; anything else the controller did not set (runtimeClassName, hostUsers, nodeSelector, a different
# volume, ...) means something changed the pod, and the result is refused.
def _is_int(value: Any) -> bool:
    return type(value) is int


def _non_empty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


_STOCK_TOLERATION_KEYS = frozenset({"node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable"})


def _stock_tolerations(value: Any) -> bool:
    """Only the API server's default not-ready / unreachable NoExecute tolerations: operator Exists, an integer ``tolerationSeconds``, each key at most once."""
    if not isinstance(value, list) or len(value) > len(_STOCK_TOLERATION_KEYS):
        return False
    seen = set()
    for item in value:
        if (not isinstance(item, dict) or set(item) != {"key", "operator", "effect", "tolerationSeconds"} or item["key"] not in _STOCK_TOLERATION_KEYS
                or item["key"] in seen or item["operator"] != "Exists" or item["effect"] != "NoExecute"
                or not _is_int(item["tolerationSeconds"]) or item["tolerationSeconds"] < 0):
            return False
        seen.add(item["key"])
    return True


def _pull_secret_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, dict) and set(item) == {"name"} and _non_empty_text(item["name"]) for item in value)


_POD_DEFAULTS: Mapping[str, Callable[[Any], bool]] = {
    "dnsPolicy": lambda v: v == "ClusterFirst",
    "schedulerName": lambda v: v == "default-scheduler",
    "serviceAccountName": lambda v: v == "default",
    "serviceAccount": lambda v: v == "default",
    "terminationGracePeriodSeconds": lambda v: _is_int(v) and v == 30,
    "tolerations": _stock_tolerations,
    "priority": _is_int,
    "priorityClassName": _non_empty_text,
    "preemptionPolicy": lambda v: v in ("PreemptLowerPriority", "Never"),   # scheduling only
    "imagePullSecrets": _pull_secret_list,   # from the service account when the controller set none
    "nodeName": _non_empty_text,
}
_CONTAINER_DEFAULTS: Mapping[str, Callable[[Any], bool]] = {
    "terminationMessagePath": lambda v: v == "/dev/termination-log",
    "terminationMessagePolicy": lambda v: v == "File",
}
# Annotations a stock cluster puts on the check pod.  A dry-run on a stock kind cluster (v1.37) showed none; add a key here only with evidence.
_POD_ANNOTATION_ALLOWLIST: frozenset[str] = frozenset()
_JOB_CONTROLLER_LABELS = ("batch.kubernetes.io/job-name", "job-name", "batch.kubernetes.io/controller-uid", "controller-uid")
_MUTATED = (
    "the check pod's `{field}` differs from the Job the controller created ({how}). An admission webhook or policy mutated the check pod, "
    "so the result was refused; disable mutation for the check pods (they carry the label `app.kubernetes.io/component: check`), then re-run verification.")


def _same(left: Any, right: Any) -> bool:
    """Strict JSON equality: ``0`` is not ``False`` and ``1`` is not ``1.0``."""
    try:
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)
    except (TypeError, ValueError):
        return False


def _require_unmutated(actual: Any, built: Mapping[str, Any], *, where: str, skip: frozenset[str], defaults: Mapping[str, Callable[[Any], bool]]) -> None:
    if not isinstance(actual, dict):
        raise _fail(_MUTATED.format(field=where, how="it is missing"))
    for key, value in built.items():
        if key in skip:
            continue
        if key not in actual:
            raise _fail(_MUTATED.format(field=f"{where}.{key}", how="it was removed"))
        if not _same(actual[key], value):
            raise _fail(_MUTATED.format(field=f"{where}.{key}", how="its value was changed"))
    for key, value in actual.items():
        if key in built or key in skip:
            continue
        if key not in defaults:
            raise _fail(_MUTATED.format(field=f"{where}.{key}", how="it was added"))
        if not defaults[key](value):
            raise _fail(_MUTATED.format(field=f"{where}.{key}", how="it was added with a value a cluster would not set by default"))


# -- Kubernetes quantities: the API server may respell a quantity (1.5Gi becomes 1536Mi), so both sides are reduced to the exact number first.
_OMITTED_WHEN_FALSE = ("hostNetwork", "hostPID", "hostIPC")   # the API server drops these three from the pod it returns when they are false (seen on a real cluster)
_QUANTITY = re.compile(r"([0-9]+\.?[0-9]*|\.[0-9]+)(?:([eE][+-]?[0-9]+)|(Ki|Mi|Gi|Ti|Pi|Ei|[numkMGTPE]))?")
_QUANTITY_SUFFIX = {"n": Decimal("1e-9"), "u": Decimal("1e-6"), "m": Decimal("1e-3"), "k": Decimal("1e3"), "M": Decimal("1e6"), "G": Decimal("1e9"),
                    "T": Decimal("1e12"), "P": Decimal("1e15"), "E": Decimal("1e18"), **{name: Decimal(2) ** (10 * power) for power, name in enumerate(("Ki", "Mi", "Gi", "Ti", "Pi", "Ei"), start=1)}}
_QUANTITY_EXPONENT_LIMIT = 30


class _BadQuantity(ValueError):
    pass


def _canonical_quantity(value: Any) -> str:
    """The exact value of a quantity as plain decimal text; raises ``_BadQuantity`` for anything that is not a non-negative Kubernetes quantity."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise _BadQuantity
    text = value if isinstance(value, str) else repr(value)
    found = _QUANTITY.fullmatch(text) if len(text) <= 64 else None
    if found is None:
        raise _BadQuantity
    number, exponent, suffix = found.groups()
    with localcontext() as context:
        context.prec = 200
        amount = Decimal(number)
        if exponent is not None:
            power = int(exponent[1:])
            if abs(power) > _QUANTITY_EXPONENT_LIMIT:
                raise _BadQuantity
            amount = amount.scaleb(power)
        elif suffix is not None:
            amount = amount * _QUANTITY_SUFFIX[suffix]
        return format(amount.normalize(), "f")


def _canonical_resources(resources: Any) -> Any:
    """``resources`` with every limit/request quantity made exact.  The API server's one default is applied to this copy: a limit with no request means
    the request equals the limit.  Any other key (``claims``) and any other shape is left as it is, so the comparison refuses it."""
    if not isinstance(resources, dict):
        return resources
    out = {key: ({name: _canonical_quantity(quantity) for name, quantity in value.items()} if key in ("limits", "requests") and isinstance(value, dict) else value)
           for key, value in resources.items()}
    limits, requests = out.get("limits"), out.get("requests", {})
    if isinstance(limits, dict) and isinstance(requests, dict):
        missing = {name: quantity for name, quantity in limits.items() if name not in requests}
        if missing:
            out["requests"] = {**requests, **missing}
    return out


def _canonical_spec(spec: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of a pod spec with the container ``resources`` and ``emptyDir.sizeLimit`` quantities canonicalized (raises ``_BadQuantity``), and
    the three host-namespace flags the API server omits when false written out as false (absent means false)."""
    out = copy.deepcopy(dict(spec))
    for key in _OMITTED_WHEN_FALSE:
        out.setdefault(key, False)
    containers = out.get("containers")
    for item in containers if isinstance(containers, list) else []:
        if isinstance(item, dict) and "resources" in item:
            item["resources"] = _canonical_resources(item["resources"])
    volumes = out.get("volumes")
    for item in volumes if isinstance(volumes, list) else []:
        empty = item.get("emptyDir") if isinstance(item, dict) else None
        if isinstance(empty, dict) and "sizeLimit" in empty:
            empty["sizeLimit"] = _canonical_quantity(empty["sizeLimit"])
    return out


def _require_built_spec(pod: Mapping[str, Any], built: Mapping[str, Any]) -> None:
    """The pod spec the cluster returned is the one the controller built (a pinned image alone does not prove the command, mounts or host access were kept).

    Both specs are first reduced to one canonical form (resource and ``emptyDir.sizeLimit`` quantities as exact numbers, and the API server's
    one resource default: a limit with no request gets a request equal to the limit), then every key the controller set must be equal, with the
    whole ``resources`` object included (an added key such as ``claims`` is refused).  Extra keys are allowed only from the named default tables
    above, and only with the value a cluster would set.

    Node trust: ``nodeName`` is owned by the scheduler, so any non-empty node name is accepted.  The check runs on the one cluster that the
    controller already trusts with its state volume; every node of that cluster is trusted the same way, and ``nodeSelector`` (which would steer
    the pod) is refused.  A pod placed on another node of the cluster is therefore not a refusal reason.
    """
    actual = pod.get("spec")
    try:
        built_canonical = _canonical_spec(built)
    except _BadQuantity:
        raise _fail("the check Job's own resources or tmp size are not valid Kubernetes quantities (for example `2Gi` or `500m`); fix the chart values `verification.jobFallback.resources` and `verification.jobFallback.tmpSize`") from None
    try:
        actual_canonical = _canonical_spec(actual) if isinstance(actual, dict) else actual
    except _BadQuantity:
        raise _fail(_MUTATED.format(field="spec", how="a resource or tmp-size quantity is not a valid Kubernetes quantity")) from None
    _require_unmutated(actual_canonical, built_canonical, where="spec", skip=frozenset({"containers"}), defaults=_POD_DEFAULTS)
    # The image check ran first, so exactly one container exists here.
    _require_unmutated(actual_canonical["containers"][0], built_canonical["containers"][0], where="spec.containers[0]", skip=frozenset(), defaults=_CONTAINER_DEFAULTS)


def _require_pod_metadata(pod: Mapping[str, Any], built_labels: Mapping[str, str], job_name: str, uid: Any) -> None:
    """The pod carries every label the controller set, and besides those only the Job controller's own labels; no annotation is allowed except the
    named allowlist.  An extra label could make a looser NetworkPolicy select the check pod, so it is refused."""
    metadata = pod.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    labels = metadata.get("labels")
    labels = labels if isinstance(labels, dict) else {}
    for key, value in built_labels.items():
        if key not in labels:
            raise _fail(_MUTATED.format(field=f"metadata.labels.{key}", how="it was removed"))
        if labels[key] != value:
            raise _fail(_MUTATED.format(field=f"metadata.labels.{key}", how="its value was changed"))
    controller = {"batch.kubernetes.io/job-name": job_name, "job-name": job_name}
    if _non_empty_text(uid):
        controller.update({"batch.kubernetes.io/controller-uid": uid, "controller-uid": uid})
    for key, value in labels.items():
        if key in built_labels:
            continue
        if key not in controller or value != controller[key]:
            raise _fail(_MUTATED.format(field=f"metadata.labels.{key}" if isinstance(key, str) and len(key) <= 80 else "metadata.labels",
                                        how="a label was added, or a Job-controller label carries another value" if key in _JOB_CONTROLLER_LABELS else "a label was added"))
    annotations = metadata.get("annotations")
    if annotations is not None and (not isinstance(annotations, dict) or any(key not in _POD_ANNOTATION_ALLOWLIST for key in annotations)):
        extra = sorted(key for key in annotations if key not in _POD_ANNOTATION_ALLOWLIST) if isinstance(annotations, dict) else []
        raise _fail(_MUTATED.format(field="metadata.annotations", how=f"{len(extra)} annotation(s) were added" if extra else "it is not a map"))


def _collect(
    api: KubernetesApi, namespace: str, name: str, uid: Any, job: Mapping[str, Any], command: str, digest: str,
    argv: "Sequence[str] | None" = None, config_image: str = "", built_spec: "Mapping[str, Any] | None" = None,
    built_labels: "Mapping[str, str] | None" = None,
) -> JobOutcome:
    selector = f"batch.kubernetes.io/job-name={name}"
    status, pods = api.request("GET", f"/api/v1/namespaces/{namespace}/pods?labelSelector={selector.replace('/', '%2F')}")
    items = pods.get("items") if isinstance(pods, dict) else None
    if status != 200 or not isinstance(items, list) or len(items) != 1:
        raise _fail("the check Job did not leave exactly one pod, so its result cannot be trusted")
    pod = items[0]
    _require_approved_image(pod, config_image)
    if not isinstance(built_spec, dict):
        raise _fail("the check pod cannot be compared with the Job the controller created; the result was refused")
    _require_built_spec(pod, built_spec)
    if not isinstance(built_labels, dict):
        raise _fail("the check pod cannot be compared with the Job the controller created; the result was refused")
    _require_pod_metadata(pod, built_labels, name, uid)
    owners = (pod.get("metadata") or {}).get("ownerReferences") or []
    if not any(isinstance(owner, dict) and owner.get("kind") == "Job" and owner.get("name") == name and (not uid or owner.get("uid") == uid) for owner in owners):
        raise _fail("the pod found for the check Job is not owned by it; the result was refused")
    pod_name = (pod.get("metadata") or {}).get("name")
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    terminated = None
    waiting = None
    for item in statuses:
        if isinstance(item, dict) and item.get("name") == CONTAINER_NAME:
            state = item.get("state") or {}
            terminated, waiting = state.get("terminated"), state.get("waiting")
    if not isinstance(pod_name, str) or not isinstance(terminated, dict) or isinstance(terminated.get("exitCode"), bool) or not isinstance(terminated.get("exitCode"), int):
        reason = ""
        if isinstance(waiting, dict):
            reason = f" (the container is waiting: {_safe_reason(waiting.get('reason'))})"
        failure = _condition(job, "Failed")
        if failure:
            reason += f" [the Job reports Failed: {_safe_reason(failure.get('reason'))}]"
        raise _fail("the check pod never ran to completion" + reason + ". The cluster's own message is not repeated here because it can carry credentials; "
                    f"run `kubectl describe pod {_pod_name_text(pod_name)} --namespace {namespace}` to read it. Check the image, quota and node capacity, then re-run verification.")
    pod_uid = (pod.get("metadata") or {}).get("uid")
    if not _non_empty_text(pod_uid) or not _DNS_SUBDOMAIN.fullmatch(pod_name):
        raise _fail("the check pod reported no usable identity (its uid or name), so its log cannot be tied to the pod that was verified; the result was refused")
    exit_code = int(terminated["exitCode"])
    log = api.request_text(f"/api/v1/namespaces/{namespace}/pods/{pod_name}/log?container={CONTAINER_NAME}&limitBytes={LOG_LIMIT_BYTES}")
    after_status, after = api.request("GET", f"/api/v1/namespaces/{namespace}/pods/{pod_name}")
    if after_status != 200 or not isinstance(after, dict) or (after.get("metadata") or {}).get("uid") != pod_uid:
        raise _fail("the check pod was deleted or replaced while its log was being read, so the log cannot be tied to the pod that was verified; "
                    "the result was refused. Re-run verification; if it repeats, look for another actor deleting pods in the namespace.")
    record = _parse_record(log)
    if record is None:
        if exit_code == 0:
            raise _fail("the check pod exited 0 without a result record; a pass cannot be confirmed")
        reason = _safe_reason(terminated.get("reason")) if terminated.get("reason") else "no result record"
        return JobOutcome(exit_code, f"the check pod ended without a result record ({reason}); it did not pass"[:OUTPUT_LIMIT])
    outcome = _verify_record(record, command=command, digest=digest, exit_code=exit_code, argv=argv)
    if outcome.exit_code == 0 and (_condition(job, "Complete") is None):
        raise _fail("the check reported success but the Job is not Complete; the result was refused")
    return outcome
