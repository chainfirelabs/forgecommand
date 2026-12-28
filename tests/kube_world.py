"""The Stage 18b world: a controller, the real worker listener, a fake Kubernetes API (tests/fake_kube.py) and the real ``forgecommand-worker pod`` code run as the "pod" of every Job the
fake cluster is given, in a temporary directory.  Everything else is the real thing: the real controller and database, the real certificate authority (OpenSSL), the real supervisor
and sandbox around a stand-in agent program, the real bundles, quarantine, verification and review.
"""
from __future__ import annotations

import json
import re
import shutil
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from forgecommand.kube_adapter import build_machine_adapter
from forgecommand.kube_api import KubernetesApi
from forgecommand.kube_config import ClusterConfig, EXAMPLE, parse_config
from forgecommand.kube_pod_spec import build_network_policy, policy_name
from forgecommand.kube_watch import ClusterWatchers
from forgecommand.service import run_maintenance_cycle
from forgecommand.worker.pod import PodSeams, _Termination, run_pod, run_probe
from forgecommand.worker_service import WorkerService
from tests import fake_kube
from tests.fake_kube import FakeKube, PodContext
from tests.worker_e2e import AGENT_SOURCE, MACHINE, MODEL_IDENTITY, SERVED_MODEL, E2EWorld, setUpModule  # noqa: F401
from tests.test_machine_dispatch import REPOSITORY

CLUSTER = "example-cluster"
SHA_IMAGE = "registry.example.test/forgecommand-worker@sha256:" + "a" * 64


class KubeWorld(E2EWorld):
    """E2EWorld with a cluster instead of a worker.  ``self.kube`` is the fake API; ``self.pods`` lists what the fake cluster ran."""

    isolation = "sandbox"
    measured_user_namespace = True
    reachable_addresses: set[tuple[str, int]] = set()     # addresses the pods CAN reach (everything else is cut off, as a policy would make it)
    quick_pods = True

    def setUp(self) -> None:
        super().setUp()
        self.kube = FakeKube(pod_runner=self.run_pod, image_digest="a" * 64)
        self.addCleanup(self.kube.stop)
        self.pod_count = 0
        self.pod_runs: list[tuple[str, str]] = []
        self.pod_seams: dict[str, PodSeams] = {}
        self.terminations: dict[str, _Termination] = {}      # what a pod's SIGTERM handler would call, by pod name
        self.pod_results: dict[str, int] = {}
        self.runners: dict[str, Any] = {}
        self.adapter = build_machine_adapter(self.controller, api_factory=self.api_factory)
        self.controller.machine_adapter = self.adapter
        self.service.pod_verifier = self.adapter.pod_verifier
        # a pod's work folder is a folder of this machine, as /work is the pod's
        self.pod_root = Path(self.temp.name) / "pods"
        self.pod_root.mkdir()
        for target, value in (("forgecommand.kube_adapter.CANCEL_GRACE_SECONDS", 4), ("forgecommand.kube_adapter.POD_ENDED_SETTLE_SECONDS", 1), ("forgecommand.cluster_check.PROBE_POLL_SECONDS", 0.2),
                              ("forgecommand.kube_watch.WATCH_SLICE_SECONDS", 1), ("forgecommand.kube_adapter.REFUSAL_PAUSE_SECONDS", 1)):
            from unittest.mock import patch
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.cluster_id = CLUSTER
        # the supervisor's configuration of every agent a pod started (the pod removes its runner folder when the step is over)
        self.supervisor_configs: list[dict[str, Any]] = []
        from forgecommand.worker import executor as worker_executor
        real_configuration = worker_executor.supervisor_configuration

        def recording(**arguments: Any) -> dict[str, Any]:
            body = real_configuration(**arguments)
            self.supervisor_configs.append(json.loads(json.dumps(body)))
            return body
        from unittest.mock import patch as _patch
        recorder = _patch.object(worker_executor, "supervisor_configuration", recording)
        recorder.start()
        self.addCleanup(recorder.stop)
        # what the serving controller does: one watch thread for each cluster that can run steps (they write evidence rows only)
        self.watchers = ClusterWatchers(self.controller.clusters, self.adapter.gateway, slice_seconds=1.0, idle_seconds=3.0)
        self.addCleanup(self.watchers.stop)
        self.offset = 0.0
        self.adapter._clock = lambda: datetime.now(UTC) + timedelta(seconds=self.offset)

    # ---- the cluster's API as the controller reaches it
    def api_factory(self, config: ClusterConfig, cluster_id: str) -> KubernetesApi:
        access = config.access
        return KubernetesApi.outside(access["server"], ca_pem=access["ca_certificate_pem"], token=lambda: self.kube.token, namespace=config.namespace, timeout=10.0)

    def config_body(self, **changes: Any) -> dict[str, Any]:
        body = json.loads(json.dumps(EXAMPLE))
        body["access"] = {"mode": "outside", "server": self.kube.url, "ca_certificate_pem": self.kube.ca_pem, "key": "example-cluster-token"}
        body["namespace"] = self.kube.namespace
        body["image"] = SHA_IMAGE
        body["agent_executable"] = str(self.agent)
        body["isolation"] = self.isolation
        body["controller"] = {"address": "127.0.0.1", "port": self.listener.port, "server_name": "worker.example.test"}
        body["model_endpoints"] = [{"name": "local-model", "address": "10.0.0.20", "port": 8000, "model_identity": MODEL_IDENTITY, "served_model_id": SERVED_MODEL,
                                    "context_capacity": 65536, "max_output_tokens": 8192, "supports_developer_role": True, "supports_multiple_system_messages": True}]
        body["canaries"] = [{"address": "10.0.0.99", "port": 443}]
        body["start_window_seconds"] = 60
        body.update(changes)
        return body

    def config_text(self, **changes: Any) -> str:
        return json.dumps(self.config_body(**changes))

    def apply_policy(self) -> None:
        config = self.controller.clusters.current(self.cluster_id).config
        self.kube.policies[policy_name(self.cluster_id)] = build_network_policy(config, self.cluster_id)

    # ---- the pods
    def pod_seams_for(self, context: PodContext) -> PodSeams:
        def reachable(host: str, port: int, timeout: float) -> bool:
            return (host, port) in self.reachable_addresses

        def on_runner(runner: Any) -> None:
            self.runners[context.pod["metadata"]["name"]] = runner

            def watch() -> None:
                context.stop.wait()
                for job in list(runner.jobs.values()):
                    job.request_stop("fence")      # the pod's processes die: the agent is stopped and nothing more is said to the controller
                runner.stopping.set()
            threading.Thread(target=watch, daemon=True).start()

        termination = self.terminations[context.pod["metadata"]["name"]] = _Termination()
        return PodSeams(termination=termination, reachable=reachable, measure_isolation=lambda: {"user_namespace": self.measured_user_namespace, "uid_map": "0 100000 65536" if self.measured_user_namespace else "0 0 4294967295"},
                        tripwire_wait=0.2, full_self_test=not self.quick_pods, nameservers=lambda: [("10.96.0.10", 53)], say=context.say, emit=context.say, on_runner=on_runner)

    def run_pod(self, context: PodContext) -> int:
        """The real ``forgecommand-worker pod`` code, as the process of the pod the fake cluster started."""
        self.pod_count += 1
        self.pod_runs.append(("probe" if "--probe" in context.args else "pod", context.pod["metadata"]["name"]))
        root = self.pod_root / context.pod["metadata"]["name"]
        root.mkdir(parents=True, exist_ok=True)
        environ = {key: re.sub(r"^/work", str(root), value) if key == "FORGECOMMAND_POD_ROOT" else value for key, value in context.environ.items()}
        environ["KUBERNETES_SERVICE_HOST"], environ["KUBERNETES_SERVICE_PORT"] = "10.96.0.1", "443"
        seams = self.pod_seams_for(context)
        self.pod_seams[context.pod["metadata"]["name"]] = seams
        code = run_probe(environ, seams=seams) if "--probe" in context.args else run_pod(environ, seams=seams)
        self.pod_results[context.pod["metadata"]["name"]] = code
        return code

    def pump(self, until: Any, *, seconds: float = 90.0, message: str = "the condition") -> None:
        """Drive the controller as its maintenance loop does, and keep the cluster watches running as the serving controller does."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.watchers.sync()
            run_maintenance_cycle(self.controller)
            if until():
                return
            time.sleep(0.4)
        self.fail(f"timed out waiting for {message}")

    # ---- the cluster, added, checked, approved
    def add_cluster(self, **changes: Any) -> dict[str, Any]:
        return self.controller.cluster_add(self.cluster_id, self.config_text(**changes), actor="admin", reason="a new cluster")

    def ready_to_check(self, **changes: Any) -> None:
        self.add_cluster(**changes)
        self.apply_policy()
        self.reachable_addresses = {("127.0.0.1", self.listener.port)} | {("10.0.0.20", 8000)}
        self.controller_reachable()

    def controller_reachable(self) -> None:
        """What the probe pod may reach: the controller's listener (really) and the declared model server."""
        real = self.reachable_addresses

        def reachable(host: str, port: int, timeout: float) -> bool:
            return (host, port) in real
        self.reachable_addresses = real

    def check_cluster(self) -> dict[str, Any]:
        return self.controller.cluster_check(self.cluster_id, actor="admin")

    def approve_cluster(self, *, trust_zone: str | None = None, admin: bool = True) -> dict[str, Any]:
        zone = trust_zone or ("untrusted" if self.isolation == "pod-only" else "managed")
        return self.controller.approve_machine(self.cluster_id, actor="operator", admin=admin, trust_zone=zone, repositories=[REPOSITORY], concurrency=2)

    def cluster_row(self) -> dict[str, Any]:
        return dict(self.controller.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (self.cluster_id,))[0])

    def make_ready_cluster(self, **changes: Any) -> None:
        """Add, check, approve; the test job runs in a pod, passes verification, and the cluster is approved."""
        self.ready_to_check(**changes)
        result = self.check_cluster()
        self.assertTrue(result["passed"], result["findings"])
        self.approve_cluster()
        self.pump(lambda: self.cluster_row()["state"] == "APPROVED", seconds=120, message="the cluster's test job to pass")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (self.cluster_id,))

    def run_state(self, task_id: str) -> str | None:
        """The state of the agent's run for a task, in the ledger of whichever pod ran it."""
        attempt = self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))
        if not attempt:
            return None
        for runner in list(self.runners.values()):
            rows = runner.ledger.query("SELECT state FROM runtime_runs WHERE attempt_id=?", (attempt[0][0],))
            if rows:
                return str(rows[0]["state"])
        return None

    def job_for(self, task_id: str) -> dict[str, Any]:
        return dict(self.controller.db.query("SELECT * FROM worker_jobs WHERE task_id=? ORDER BY offered_at DESC", (task_id,))[0])

    def token_for(self, job_id: str) -> dict[str, Any]:
        return dict(self.controller.db.query("SELECT * FROM pod_job_tokens WHERE job_id=?", (job_id,))[0])

    def wait_for(self, condition: Any, seconds: float = 60.0, message: str = "the condition") -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.2)
        self.fail(f"timed out waiting for {message}")
