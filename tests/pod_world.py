"""Shared fixtures for the Stage 18b credential tests: the real worker listener on 127.0.0.1, a cluster (added through the store and approved in the database), jobs offered to it with their
one-use tokens, and a pod that redeems its token over real TLS.  No Kubernetes is involved here: what the cluster says about a pod is a function the test sets."""
from __future__ import annotations

import copy
import json
from typing import Any

from forgecommand.kube_config import EXAMPLE, ClusterConfig, parse_config
from forgecommand.kube_cluster import ClusterStore
from forgecommand.pod_tokens import PodIdentity, PodTokens
from forgecommand.pull_adapter import PullAdapter, job_directory, write_private
from forgecommand.worker.identity import WorkerIdentity
from tests.worker_world import ListenerWorld

CLUSTER = "example-cluster"
IMAGE_DIGEST = "b" * 64
IMAGE = f"registry.example.test/forgecommand-worker@sha256:{IMAGE_DIGEST}"
IMAGE_ID = f"registry.example.test/forgecommand-worker@sha256:{IMAGE_DIGEST}"


def cluster_body(**changes: Any) -> dict[str, Any]:
    body = copy.deepcopy(EXAMPLE)
    body["image"] = IMAGE
    body["agent_executable"] = "/opt/agent/bin/agent"
    body["controller"] = {"address": "127.0.0.1", "port": 9443, "server_name": "worker.example.test"}
    body.update(changes)
    return body


class FakeClusterApi:
    """The few answers the controller needs from a cluster when it launches a pod or removes a Job: a created Job is kept (its manifest), and a deleted Job is gone with no pod left."""

    def __init__(self) -> None:
        self.created: list[dict[str, Any]] = []
        self.expected: list[tuple[int, ...]] = []

    def request(self, method: str, path: str, body: Any = None, expect: tuple[int, ...] = ()) -> tuple[int, Any]:
        self.expected.append(expect)
        if method == "POST":
            self.created.append(body)
            return 201, {"metadata": {"uid": f"job-uid-{len(self.created)}"}}
        if method == "DELETE":
            return 200, {}
        if "/jobs/" in path:
            return 404, {}
        return 200, {"items": []}


def pod_environment(manifest: dict[str, Any], name: str) -> str | None:
    """One environment value a launched Job gives its pod (for example the authority fingerprint the pod is told to trust)."""
    for container in manifest["spec"]["template"]["spec"]["containers"]:
        for item in container.get("env") or []:
            if item.get("name") == name:
                return item.get("value")
    return None


class PodListenerWorld(ListenerWorld):
    isolation = "sandbox"

    def setUp(self) -> None:
        super().setUp()
        self.store = ClusterStore(self.db, clock=lambda: self.now)
        self.tokens = PodTokens(self.db, self.authority, clock=lambda: self.now)
        self.observed: dict[str, PodIdentity | None] = {}
        self.service.pod_verifier = lambda row: self.observed.get(str(row["job_id"]))
        self.pod_names: dict[str, tuple[str, str]] = {}

    # ---- the cluster
    def add_cluster(self, name: str = CLUSTER, *, approved: bool = True, **changes: Any) -> ClusterConfig:
        config = parse_config(cluster_body(isolation=self.isolation, **changes))
        self.store.add(name, config, actor="admin", reason="test")
        if approved:
            approval = {"trust_zone": "untrusted" if config.isolation == "pod-only" else "restricted", "repositories": ["acme/app"], "concurrency": 2, "network_zone": "private-lan",
                        "approved_by": "admin", "approved_at": "t", "isolation": config.isolation, "config_version": 1, "config_digest": config.digest}
            with self.db.transaction() as connection:
                connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PASSED',state='APPROVED' WHERE machine_id=?", (json.dumps(approval), name))
        return config

    # ---- a step's job and its token
    def offer_pod_job(self, job_id: str = "mt-pod-1", cluster: str = CLUSTER, *, window: int = 60, kind: str = "MACHINE_TEST", task_id: str | None = None,
                      attempt_id: str | None = None, lease_id: str | None = None) -> str:
        """A job (a test job unless ``kind`` says otherwise) offered to the cluster with its one-use token; returns the token (the only time it exists in the clear)."""
        stored = self.store.current(cluster)
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        digest, size = write_private(directory / "inputs" / "packet", b'{"packet": true}')
        with self.db.transaction() as connection:
            adapter.create_job(connection, job_id=job_id, kind=kind, machine_id=cluster, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model",
                               base_sha="a" * 40, packet_sha256=digest, inputs=[{"name": "packet", "sha256": digest, "bytes": size}], documents_delivered=False,
                               task_id=task_id, attempt_id=attempt_id, lease_id=lease_id)
            token = self.tokens.mint(connection, job_id=job_id, cluster_id=cluster, config_version=stored.version, config_digest=stored.digest, job_name="fc-job-" + job_id[-12:], window_seconds=window)
        self.pod_names[job_id] = (f"fc-job-{job_id[-12:]}-abcde", f"uid-{job_id}")
        self.observed[job_id] = PodIdentity(self.pod_names[job_id][0], self.pod_names[job_id][1], "job-uid", IMAGE_ID, "127.0.0.1")
        return token

    def offer_untokened_job(self, job_id: str, cluster: str = CLUSTER) -> None:
        """A step offered to the cluster whose pod is not launched yet (the launch mints its token)."""
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        digest, size = write_private(directory / "inputs" / "packet", b'{"packet": true}')
        with self.db.transaction() as connection:
            adapter.create_job(connection, job_id=job_id, kind="MACHINE_TEST", machine_id=cluster, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model",
                               base_sha="a" * 40, packet_sha256=digest, inputs=[{"name": "packet", "sha256": digest, "bytes": size}], documents_delivered=False)

    def cluster_adapter(self, authority: Any) -> Any:
        """The controller's Kubernetes adapter in front of a fake cluster (``self.cluster_api``), using ``authority`` to tell each new pod which controller to trust."""
        from forgecommand.kube_adapter import KubeAdapter
        self.cluster_api = FakeClusterApi()
        return KubeAdapter(PullAdapter(self.db, self.runtime, clock=lambda: self.now), store=self.store, authority=authority, api_factory=lambda *_: self.cluster_api,
                           clock=lambda: self.now)

    # ---- the pod's side of the exchange
    def pod_identity(self, name: str = "pod") -> WorkerIdentity:
        identity = WorkerIdentity(self.worker_dir(name))
        identity.store_authority(self.authority.certificate_pem(), self.authority.fingerprint())
        return identity

    def redeem(self, token: str, job_id: str = "mt-pod-1", *, identity: WorkerIdentity | None = None, name: str | None = None, uid: str | None = None):
        identity = identity or self.pod_identity()
        request = identity.make_request()
        pod_name, pod_uid = self.pod_names.get(job_id, ("fc-job-x-abcde", "uid-x"))
        client = self.ControllerClient("127.0.0.1", self.port, authority_path=identity.authority_path, server_name="127.0.0.1")
        answer = client.post_json("/worker/v1/pod/redeem", {"token": token, "certificate_request": request, "pod_name": name or pod_name, "pod_uid": uid or pod_uid})
        return answer, identity

    def redeemed(self, job_id: str = "mt-pod-1", *, name: str = "pod"):
        """Offer a job, redeem its token, and return the pod's identity (certificate stored) and the controller's answer."""
        token = self.offer_pod_job(job_id)
        answer, identity = self.redeem(token, job_id, identity=self.pod_identity(name))
        assert answer.status == 200, answer.body
        data = answer.json()
        identity.store_certificate(data["certificate_pem"])
        return identity, data

    def job_row(self, job_id: str = "mt-pod-1"):
        return self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,))[0]

    def token_row(self, job_id: str = "mt-pod-1"):
        return self.db.query("SELECT * FROM pod_job_tokens WHERE job_id=?", (job_id,))[0]

    def report_body(self, **overrides: Any) -> dict[str, Any]:
        body = {"tripwire": {"ok": True, "detail": "the API address, the name servers and the canaries are all unreachable", "checked": 3},
                "isolation": {"running": self.isolation, "user_namespace": self.isolation == "sandbox", "detail": "measured in the pod", "uid_map": "0 100000 65536"},
                "self_test": {name: {"ok": True, "detail": "checked"} for name in ("sandbox", "network", "read_only_root", "git", "model_runtime")}}
        body.update(overrides)
        return body
