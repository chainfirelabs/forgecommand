"""The manifests ForgeCommand asks a cluster for: the Job of one step, the probe pod, the network policy a cluster's operator applies, and the permissions the controller needs
(Stage 18b, D-037, D-045).  Everything here is pure: configuration in, manifest out, so every manifest has a golden test.

What a step's pod is:

* one Job per step with a name made from the step (so a retry of the same launch finds the same Job), ``backoffLimit 0``, a deadline, and a time to live after it finishes;
* ``automountServiceAccountToken false`` - the pod holds **no Kubernetes credential** - and no Secret is made or mounted: the one-use job token travels in the pod's environment;
* a non-root user, a read-only root file system, all capabilities dropped, the runtime's default seccomp profile, no host namespaces, no service links;
* for a ``sandbox`` cluster, its own user namespace (``hostUsers: false``) so the worker's sandbox can run inside the pod, the check profile (``Localhost``) in place of the
  runtime's default, and an unmasked ``/proc``: the settings the controller container has;
* an ``emptyDir`` work volume with a size limit, and a memory-backed ``/tmp``;
* the pod's own name and uid through the downward API, which is how the controller knows which pod redeemed the job's token.

The network policy lets a pod reach only the declared model servers and the controller's worker listener, by address and port, and nothing else (no name lookup, no cluster API, no
other pod).  The cluster's operator applies it from ``forgecommand cluster policy --print``; the controller only reads policies to verify them.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from .errors import ConductorError
from .kube_config import ClusterConfig, canonical_bytes, quantity_value

JOB_PREFIX = "fc-job-"
PROBE_PREFIX = "fc-probe-"
LABEL_ROLE = "forgecommand-role"
LABEL_CLUSTER = "forgecommand-cluster"
LABEL_JOB = "forgecommand-job"
ANNOTATION_JOB = "forgecommand-job-id"
ANNOTATION_CONFIG = "forgecommand-config-digest"
CONTAINER_NAME = "agent"
WORKER_COMMAND = ["forgecommand-worker"]
WORKER_ARGUMENTS = ["pod"]
RUN_AS_USER = 10001
WORK_ROOT = "/work"
POD_ROOT = "/work/worker"
#: RC-F2: the volume that holds copies of shared folders.  Memory-backed, so a copy never reaches the node's disk, and capped at the folders input's default cap (folder_snapshot.MAX_TOTAL_BYTES).
SNAPSHOT_VOLUME = "snapshots"
SNAPSHOT_MOUNT = "/snapshots"
SNAPSHOT_MEDIUM = "Memory"
SNAPSHOT_CAP_BYTES = 64 * 1024 * 1024
SNAPSHOT_SIZE = "64Mi"
TTL_SECONDS_AFTER_FINISHED = 600
#: When the cluster ends a pod (a drain, an eviction, preemption, the Job's deadline) it sends SIGTERM and waits this long before killing it: the time the pod has to stop its agent and hand
#: over the work done so far.
TERMINATION_GRACE_SECONDS = 120
PROBE_RESULT_MARKER = "FORGECOMMAND-PROBE-RESULT "
POLICY_NAME_PREFIX = "fc-egress-"
#: The check profile, relative to the kubelet's seccomp folder on each node.  The chart's controller container and a sandbox cluster's step pods both run under it.
SANDBOX_PROFILE = "forgecommand/check-sandbox.json"

#: Namespace-scoped permissions the controller needs for pods (apiGroup, resource, verb).  Nothing else: no Secrets, no namespaces, no changes to roles.
REQUIRED_PERMISSIONS: tuple[tuple[str, str, str], ...] = (
    ("batch", "jobs", "create"), ("batch", "jobs", "get"), ("batch", "jobs", "list"), ("batch", "jobs", "watch"), ("batch", "jobs", "delete"),
    ("", "pods", "get"), ("", "pods", "list"), ("", "pods", "watch"),
    ("", "pods/log", "get"),
    ("", "events", "list"), ("", "events", "watch"),
    ("networking.k8s.io", "networkpolicies", "get"), ("networking.k8s.io", "networkpolicies", "list"),
)


def job_hash(job_id: str) -> str:
    return hashlib.sha256(job_id.encode("utf-8")).hexdigest()[:24]


def job_name(job_id: str) -> str:
    """The deterministic Job name of a step: the same step always names the same Job."""
    return JOB_PREFIX + job_hash(job_id)


def probe_name(cluster_id: str, nonce: str) -> str:
    return PROBE_PREFIX + hashlib.sha256(f"{cluster_id}\0{nonce}".encode("utf-8")).hexdigest()[:24]


def policy_name(cluster_id: str) -> str:
    """The name of the cluster's network policy.  A cluster id too long for a Kubernetes name keeps its start and gets a short hash of the whole id, so two long ids never collide."""
    whole = POLICY_NAME_PREFIX + cluster_id
    if len(whole) <= 63:
        return whole.rstrip("-") or POLICY_NAME_PREFIX.rstrip("-")
    return whole[:54].rstrip("-") + "-" + hashlib.sha256(cluster_id.encode("utf-8")).hexdigest()[:8]


def pod_labels(cluster_id: str, role: str, job_id: str | None = None, *, name: str | None = None) -> dict[str, str]:
    labels = {"app.kubernetes.io/name": "forgecommand-agent", "app.kubernetes.io/managed-by": "forgecommand", LABEL_ROLE: role, LABEL_CLUSTER: cluster_id[:63]}
    if job_id is not None:
        labels[LABEL_JOB] = job_hash(job_id)
    return labels


def worker_pod_selector(cluster_id: str) -> dict[str, str]:
    """The labels every pod ForgeCommand makes in this cluster carries, and that the network policy selects."""
    return {"app.kubernetes.io/name": "forgecommand-agent", "app.kubernetes.io/managed-by": "forgecommand", LABEL_CLUSTER: cluster_id[:63]}


def _seccomp(isolation: str) -> dict[str, str]:
    """A sandbox pod runs under the check profile from the node's kubelet seccomp folder, as the controller container does; a pod-only pod keeps the runtime's default."""
    return {"type": "Localhost", "localhostProfile": SANDBOX_PROFILE} if isolation == "sandbox" else {"type": "RuntimeDefault"}


def _security_context(isolation: str) -> dict[str, Any]:
    context: dict[str, Any] = {"allowPrivilegeEscalation": False, "privileged": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "runAsUser": RUN_AS_USER,
                               "runAsGroup": RUN_AS_USER, "capabilities": {"drop": ["ALL"]}, "seccompProfile": _seccomp(isolation)}
    if isolation == "sandbox":
        context["procMount"] = "Unmasked"       # the worker's sandbox mounts its own /proc, which the runtime refuses over a masked one (allowed only with hostUsers false)
    return context


def _environment(config: ClusterConfig, *, token: str | None, fingerprint: str, job_id: str, extra: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    controller = config.controller
    env: list[dict[str, Any]] = []
    if token is not None:
        env.append({"name": "FORGECOMMAND_POD_TOKEN", "value": token})
    env += [
        {"name": "FORGECOMMAND_POD_CONTROLLER", "value": f"{controller['address']}:{controller['port']}" if ":" not in controller["address"] else f"[{controller['address']}]:{controller['port']}"},
        {"name": "FORGECOMMAND_POD_SERVER_NAME", "value": controller["server_name"]},
        {"name": "FORGECOMMAND_POD_AUTHORITY_FINGERPRINT", "value": fingerprint},
        {"name": "FORGECOMMAND_POD_JOB", "value": job_id},
        {"name": "FORGECOMMAND_POD_ISOLATION", "value": config.isolation},
        {"name": "FORGECOMMAND_POD_AGENT", "value": config.body["agent_executable"]},
        {"name": "FORGECOMMAND_POD_ROOT", "value": POD_ROOT},
        {"name": "FORGECOMMAND_POD_START_SECONDS", "value": str(config.start_window_seconds)},
        {"name": "FORGECOMMAND_POD_CANARIES", "value": json.dumps([[item["address"], item["port"]] for item in config.canaries])},
        {"name": "HOME", "value": WORK_ROOT + "/home"},
        {"name": "FORGECOMMAND_POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
        {"name": "FORGECOMMAND_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}},
    ]
    for key, value in sorted((extra or {}).items()):
        env.append({"name": key, "value": value})
    return env


def _job(config: ClusterConfig, cluster_id: str, name: str, role: str, job_id: str, env: list[dict[str, Any]], arguments: list[str]) -> dict[str, Any]:
    labels = pod_labels(cluster_id, role, job_id)
    annotations = {ANNOTATION_JOB: job_id[:128], ANNOTATION_CONFIG: config.digest}
    resources = json.loads(json.dumps(config.body["resources"]))
    resources = {key: value for key, value in resources.items() if value}
    for part in resources.values():
        if isinstance(part, dict) and isinstance(part.get("memory"), str):
            part["memory"] = _plus_snapshot_cap(part["memory"])      # (the memory-backed snapshot volume counts against the pod's memory, so the pod asks for it)
    container = {
        "name": CONTAINER_NAME, "image": config.image, "imagePullPolicy": "IfNotPresent", "command": list(WORKER_COMMAND), "args": arguments, "workingDir": WORK_ROOT,
        "env": env, "securityContext": _security_context(config.isolation), "resources": resources,
        "volumeMounts": [{"name": "work", "mountPath": WORK_ROOT}, {"name": "tmp", "mountPath": "/tmp"}, {"name": SNAPSHOT_VOLUME, "mountPath": SNAPSHOT_MOUNT}],
    }
    spec: dict[str, Any] = {
        "restartPolicy": "Never", "automountServiceAccountToken": False, "enableServiceLinks": False, "hostNetwork": False, "hostPID": False, "hostIPC": False,
        "shareProcessNamespace": False, "terminationGracePeriodSeconds": TERMINATION_GRACE_SECONDS,
        "securityContext": {"runAsNonRoot": True, "runAsUser": RUN_AS_USER, "runAsGroup": RUN_AS_USER, "fsGroup": RUN_AS_USER, "seccompProfile": _seccomp(config.isolation)},
        "containers": [container],
        "volumes": [{"name": "work", "emptyDir": {"sizeLimit": config.body["work_volume_size"]}}, {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": config.body["tmp_size"]}},
                    {"name": SNAPSHOT_VOLUME, "emptyDir": {"medium": SNAPSHOT_MEDIUM, "sizeLimit": SNAPSHOT_SIZE}}],
    }
    if config.isolation == "sandbox":
        spec["hostUsers"] = False       # the pod's own user namespace: what lets the worker's sandbox run inside the pod
    job = {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "labels": labels, "annotations": annotations},
        "spec": {"completions": 1, "parallelism": 1, "backoffLimit": 0, "activeDeadlineSeconds": config.active_deadline_seconds, "ttlSecondsAfterFinished": TTL_SECONDS_AFTER_FINISHED,
                 "template": {"metadata": {"labels": labels, "annotations": annotations}, "spec": spec}},
    }
    check_job_spec(job)
    return job


class PodSpecError(ConductorError):
    """A pod spec that would put shared-folder copies on a disk."""


def _plus_snapshot_cap(quantity: str) -> str:
    """A memory quantity with the snapshot volume's cap added, in whole MiB when it divides evenly and in bytes otherwise."""
    total = int(quantity_value(quantity)) + SNAPSHOT_CAP_BYTES
    return f"{total // 1048576}Mi" if total % 1048576 == 0 else str(total)


def check_job_spec(job: Mapping[str, Any]) -> None:
    """Refuse a Job whose snapshot volume is missing, is not an ``emptyDir`` with ``medium: Memory`` and a size limit, or is not mounted in the agent container.  A copy of a shared folder
    must never reach a disk, and a pod spec that lost the medium would put it on the node's."""
    try:
        pod = job["spec"]["template"]["spec"]
        volume = next((item for item in pod["volumes"] if item.get("name") == SNAPSHOT_VOLUME), None)
        container = next(item for item in pod["containers"] if item.get("name") == CONTAINER_NAME)
        mounted = any(item.get("name") == SNAPSHOT_VOLUME and item.get("mountPath") == SNAPSHOT_MOUNT for item in container.get("volumeMounts") or [])
    except (KeyError, TypeError, StopIteration, AttributeError):
        raise PodSpecError("The pod spec has no agent container or no volumes, so it was not used.") from None
    empty = volume.get("emptyDir") if isinstance(volume, Mapping) else None
    if not isinstance(empty, Mapping) or empty.get("medium") != "Memory" or not empty.get("sizeLimit"):
        raise PodSpecError("The pod spec's snapshot volume is missing or is not a memory-backed emptyDir with a size limit, so it was not used. Copies of shared folders must not reach a disk.")
    if not mounted:
        raise PodSpecError(f"The pod spec does not mount the snapshot volume at {SNAPSHOT_MOUNT}, so it was not used.")


def build_job(config: ClusterConfig, cluster_id: str, job_id: str, *, token: str, fingerprint: str) -> dict[str, Any]:
    """The Job of one step.  ``token`` is the step's one-use job token (it is in the pod's environment and nowhere else)."""
    return _job(config, cluster_id, job_name(job_id), "agent", job_id, _environment(config, token=token, fingerprint=fingerprint, job_id=job_id), list(WORKER_ARGUMENTS))


def build_probe_job(config: ClusterConfig, cluster_id: str, nonce: str, *, fingerprint: str) -> dict[str, Any]:
    """The probe pod of ``cluster check``: the same pod, with no token, that proves the controller's listener is reachable and everything else is not."""
    probe_id = "probe-" + hashlib.sha256(f"{cluster_id}\0{nonce}".encode("utf-8")).hexdigest()[:24]
    # The probe is given what a step pod is given (the declared policy and the certificates to trust), so it makes the same verified TLS handshake the step's relay makes (public material only).
    targets: dict[str, Any] = {"models": [{"name": item.name, "address": item.address, "port": item.port, **({"tls": True} if item.tls else {})} for item in config.endpoints]}
    if any(item.tls for item in config.endpoints):
        targets.update({"inference_network_policy": config.inference_policy(), "inference_trust": config.trust_material()})
    env = _environment(config, token=None, fingerprint=fingerprint, job_id=probe_id, extra={"FORGECOMMAND_POD_PROBE_TARGETS": json.dumps(targets, sort_keys=True)})
    job = _job(config, cluster_id, probe_name(cluster_id, nonce), "probe", probe_id, env, ["pod", "--probe"])
    job["spec"]["activeDeadlineSeconds"] = 300
    return job


def build_network_policy(config: ClusterConfig, cluster_id: str) -> dict[str, Any]:
    """The only network a pod of this cluster has: egress to the declared model servers and the controller's listener, by address and port; no ingress; no name lookup."""
    def rule(address: str, port: int) -> dict[str, Any]:
        suffix = "/128" if ":" in address else "/32"
        return {"to": [{"ipBlock": {"cidr": address + suffix}}], "ports": [{"protocol": "TCP", "port": port}]}

    destinations = {(config.controller["address"], int(config.controller["port"]))} | {(item.address, item.port) for item in config.endpoints}
    return {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": policy_name(cluster_id), "namespace": config.namespace, "labels": {"app.kubernetes.io/managed-by": "forgecommand", LABEL_CLUSTER: cluster_id[:63]}},
        "spec": {"podSelector": {"matchLabels": worker_pod_selector(cluster_id)}, "policyTypes": ["Ingress", "Egress"], "ingress": [],
                 "egress": [rule(address, port) for address, port in sorted(destinations)]},
    }


def policy_spec_digest(policy: Mapping[str, Any]) -> str:
    """The digest of what a policy does (its pod selector, its types and its rules), so a policy is judged by its effect and not by who labelled it."""
    spec = policy.get("spec") or {}
    body = {"podSelector": spec.get("podSelector") or {}, "policyTypes": sorted(spec.get("policyTypes") or []), "ingress": spec.get("ingress") or [], "egress": spec.get("egress") or []}

    def order(value: Any) -> Any:
        if isinstance(value, list):
            return sorted((order(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
        if isinstance(value, dict):
            return {key: order(item) for key, item in sorted(value.items())}
        return value

    return hashlib.sha256(canonical_bytes(order(body))).hexdigest()


#: The labels that are the same on every pod ForgeCommand makes in a cluster.  The role (agent or probe) and the job's hash differ from pod to pod.
_VARYING_LABELS = (LABEL_ROLE, LABEL_JOB)


def selects_worker_pods(policy: Mapping[str, Any], cluster_id: str, *, labels: Mapping[str, str] | None = None) -> bool:
    """Whether a policy's pod selector can select a pod ForgeCommand makes in this cluster (an empty selector selects every pod in the namespace).

    The labels that differ from pod to pod (the role and the job's hash) are treated as satisfiable by *some* pod, whatever the selector says about them: a selector that says "every job
    except this one" selects the real pods, and so does one that names a job.  Judging a selector against one invented job would let both slip by."""
    selector = (policy.get("spec") or {}).get("podSelector") or {}
    have = dict(labels if labels is not None else pod_labels(cluster_id, "agent", "x"))
    for key, value in dict(selector.get("matchLabels") or {}).items():
        if key in _VARYING_LABELS:
            continue
        if have.get(key) != value:
            return False
    for expression in selector.get("matchExpressions") or []:
        if not isinstance(expression, Mapping):
            return True            # not a selector this code understands: treated as selecting (fail closed)
        key, operator, values = expression.get("key"), expression.get("operator"), expression.get("values") or []
        if key in _VARYING_LABELS:
            if operator == "DoesNotExist":
                return False       # every pod has both labels
            continue
        if operator == "In" and have.get(key) not in values:
            return False
        if operator == "NotIn" and have.get(key) in values:
            return False
        if operator == "Exists" and key not in have:
            return False
        if operator == "DoesNotExist" and key in have:
            return False
    return True


def grants_egress(policy: Mapping[str, Any]) -> bool:
    """Whether a policy can allow any egress at all: only a policy with at least one egress rule can; a policy with none only denies."""
    spec = policy.get("spec") or {}
    return bool(spec.get("egress"))


def grants_traffic(policy: Mapping[str, Any]) -> bool:
    """Whether a policy can allow any traffic at all, out of or into a pod: only a policy with at least one egress or ingress rule can; a policy with none only denies."""
    spec = policy.get("spec") or {}
    return bool(spec.get("egress")) or bool(spec.get("ingress"))


def build_rbac(namespace: str, subject: str, *, subject_kind: str = "ServiceAccount", subject_namespace: str | None = None, role_name: str = "forgecommand-pods") -> list[dict[str, Any]]:
    """The Role and RoleBinding the cluster's operator applies for the account the controller uses (a service account, or a user the cluster knows): the permissions in
    ``REQUIRED_PERMISSIONS`` in one namespace, and nothing else."""
    groups: dict[str, dict[str, set[str]]] = {}
    for group, resource, verb in REQUIRED_PERMISSIONS:
        groups.setdefault(group, {}).setdefault(resource, set()).add(verb)
    rules = []
    for group in sorted(groups):
        by_verbs: dict[tuple[str, ...], list[str]] = {}
        for resource, verbs in sorted(groups[group].items()):
            by_verbs.setdefault(tuple(sorted(verbs)), []).append(resource)
        for verbs, resources in sorted(by_verbs.items()):
            rules.append({"apiGroups": [group], "resources": sorted(resources), "verbs": list(verbs)})
    return [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": role_name, "namespace": namespace}, "rules": rules},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": role_name, "namespace": namespace},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role_name}, "subjects": [{"kind": subject_kind, "name": subject, **({"namespace": subject_namespace or namespace} if subject_kind == "ServiceAccount" else {"apiGroup": "rbac.authorization.k8s.io"})}]},
    ]
