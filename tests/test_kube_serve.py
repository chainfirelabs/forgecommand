"""Stage 18b: Kubernetes is off until an administrator adds a cluster.  `serve` installs the router in front of the pull adapter (so a controller with no cluster behaves exactly as before), starts
a watch thread only for a cluster that can run steps, hands the worker listener the way to ask the cluster which pod is a Job's pod, and stops the watches when it stops."""
from __future__ import annotations

import json
import time
from pathlib import Path
import unittest
from unittest import mock

from forgecommand import service
from forgecommand.key_store import KeyStore
from forgecommand.kube_adapter import KubeAdapter
from forgecommand.kube_pod_spec import build_job
from forgecommand.kube_watch import ClusterWatchers
from forgecommand.pull_adapter import PullAdapter
from tests import fast_fixtures
from tests.fake_kube import NAMESPACE, TOKEN, FakeKube
from tests.kube_world import SHA_IMAGE
from tests.pod_world import cluster_body
from tests.test_machine_dispatch import MachineFixture
from forgecommand.kube_config import parse_config


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ServeWorld(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.controller.machine_adapter = None            # as a freshly started `serve` finds it
        self.created: list[ClusterWatchers] = []
        real = ClusterWatchers

        def recording(*arguments, **options):
            watchers = real(*arguments, **options, slice_seconds=0.5, idle_seconds=2.0)
            self.created.append(watchers)
            return watchers
        patcher = mock.patch("forgecommand.kube_watch.ClusterWatchers", recording)
        patcher.start()
        self.addCleanup(patcher.stop)

    def serve_for(self, seconds: float, **options) -> None:
        handlers: dict[int, object] = {}
        started = time.monotonic()

        class Server:
            timeout = 0.0

            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass

            def handle_request(self) -> None:
                time.sleep(0.2)
                if time.monotonic() - started >= seconds:
                    handlers[15](15, None)

            def server_close(self) -> None:
                pass

        instance = Server()
        with mock.patch("forgecommand.service.ThreadingHTTPServer", return_value=instance), mock.patch("forgecommand.service.make_handler", return_value=object()), \
                mock.patch("forgecommand.service._maintenance_sleep", side_effect=lambda stopping, seconds: instance.handle_request()), \
                mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(self.controller, maintenance_interval_seconds=0.2, **options)


class OffByDefaultTests(ServeWorld):
    def test_with_no_cluster_the_router_is_installed_and_no_watch_thread_runs(self) -> None:
        self.serve_for(0.6)
        self.assertIsInstance(self.controller.machine_adapter, KubeAdapter)
        self.assertIsInstance(self.controller.machine_adapter.pull.pull, PullAdapter)       # (Kubernetes -> SSH -> pull)
        self.assertEqual(1, len(self.created))
        self.assertEqual({}, self.created[0].threads, "Kubernetes is off: nothing is watched and nothing is asked of any cluster")
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM machine_identities WHERE kind='KUBERNETES'")[0][0])

    def test_the_router_hands_every_other_machine_to_the_pull_adapter_unchanged(self) -> None:
        adapter = KubeAdapter(PullAdapter(self.controller.db, self.controller.settings.runtime_dir, git=self.controller.git, registry=self.controller.registry),
                              store=self.controller.clusters, authority=self.controller.enrollment.authority)
        self.assertFalse(adapter.is_cluster("example-machine"))
        for name in ("receives_documents", "pending_command", "fetch_result_artifact", "machine_trust_zone"):
            self.assertIs(adapter.pull, getattr(adapter, name).__self__, f"{name} is the pull adapter's own")
        self.assertEqual({"launched": [], "removed": [], "retests": [], "judged": [], "policy_problems": []}, self.controller.reconcile_clusters())


class WithAClusterTests(ServeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.kube = FakeKube(pod_runner=lambda context: (time.sleep(2.0), 0)[1])
        self.addCleanup(self.kube.stop)
        KeyStore(self.controller.db, state_dir=Path(self.controller.settings.database).parent).add(
            "example-cluster-token", source="encrypted", hosts=["localhost"], value=TOKEN, actor="admin", entered_via="command-line", presence="workstation")
        config = parse_config(cluster_body(access={"mode": "outside", "server": self.kube.url, "ca_certificate_pem": self.kube.ca_pem, "key": "example-cluster-token"}, namespace=NAMESPACE,
                                          isolation="sandbox", image=SHA_IMAGE))
        self.controller.clusters.add("example-cluster", config, actor="admin", reason="test")

    def approve(self) -> None:
        approval = {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 1, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t",
                    "isolation": "sandbox"}
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PASSED',state='APPROVED' WHERE machine_id='example-cluster'", (json.dumps(approval),))

    def test_a_quarantined_cluster_is_not_watched_and_an_approved_one_is(self) -> None:
        self.serve_for(0.8)
        self.assertEqual({}, self.created[-1].threads)
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM cluster_pods")[0][0])
        self.approve()
        manifest = build_job(self.controller.clusters.current("example-cluster").config, "example-cluster", "job-1", token="T", fingerprint="f" * 64)
        from forgecommand.pod_tokens import PodTokens
        from forgecommand.pull_adapter import PullAdapter
        stored = self.controller.clusters.current("example-cluster")
        with self.controller.db.transaction() as connection:        # (the controller's own record of the Job it made: only pods of such a Job are evidence)
            PullAdapter(self.controller.db, Path(self.controller.settings.runtime_dir)).create_job(
                connection, job_id="job-1", kind="MACHINE_TEST", machine_id="example-cluster", dispatch_id="job-1", runner_id="runner-job-1", endpoint_name="local-model", base_sha="a" * 40,
                packet_sha256="0" * 64, inputs=[{"name": "packet", "sha256": "0" * 64, "bytes": 1}], documents_delivered=False)
            PodTokens(self.controller.db, None).mint(connection, job_id="job-1", cluster_id="example-cluster", config_version=stored.version, config_digest=stored.digest,
                                                     job_name=manifest["metadata"]["name"], window_seconds=300)
        self.kube.create_job(manifest)
        self.serve_for(3.0)
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM cluster_pods")[0][0], "the watch recorded the pod the cluster made")
        self.assertIsNotNone(self.controller.db.query("SELECT last_contact_at FROM machine_identities WHERE machine_id='example-cluster'")[0][0])
        self.assertEqual({}, self.created[-1].threads, "the watch threads were stopped when the controller stopped")

    def test_the_worker_listener_is_given_the_way_to_ask_the_cluster_which_pod_is_a_jobs_pod(self) -> None:
        captured: list = []
        from forgecommand import worker_service
        original = worker_service.WorkerService.__init__

        def spying(self_, *arguments, **options):
            captured.append(options.get("pod_verifier"))
            return original(self_, *arguments, **options)
        with mock.patch.object(worker_service.WorkerService, "__init__", spying):
            self.serve_for(0.6, worker_listen="127.0.0.1:0", worker_names=("worker.example.test",))
        self.assertEqual(1, len(captured))
        self.assertEqual(self.controller.machine_adapter.pod_verifier, captured[0])


if __name__ == "__main__":
    unittest.main()
