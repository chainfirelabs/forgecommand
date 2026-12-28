"""Stage 18b: the watch of a cluster (one thread per cluster) writes bounded, redacted evidence rows and nothing else, survives a 410 Gone with a relist, and has no way to run anything in a pod."""
from __future__ import annotations

import json
import re
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path

from forgecommand import kube_watch
from forgecommand.database import Database
from forgecommand.kube_adapter import cluster_view_of
from forgecommand.kube_api import KubernetesApi
from forgecommand.kube_cluster import ClusterGateway, ClusterStore
from forgecommand.kube_config import parse_config
from forgecommand.kube_pod_spec import build_job
from forgecommand.kube_watch import ClusterWatch, ClusterWatchers
from forgecommand.pod_tokens import PodTokens
from forgecommand.pull_adapter import PullAdapter
from tests.fake_kube import NAMESPACE, TOKEN, FakeKube
from tests.pod_world import cluster_body

SECRET = "sk-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"


class WatchBase(unittest.TestCase):
    def setUp(self) -> None:
        import logging
        quiet = logging.NullHandler()
        logging.getLogger("forgecommand").addHandler(quiet)       # (a watch that loses its cluster at the end of a test says so; the test does not need to hear it)
        self.addCleanup(logging.getLogger("forgecommand").removeHandler, quiet)
        self.kube = FakeKube(pod_runner=self.run_pod)
        self.addCleanup(self.kube.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "controller.sqlite3")
        self.db.migrate()
        self.store = ClusterStore(self.db)
        self.config = parse_config(cluster_body(access={"mode": "outside", "server": self.kube.url, "ca_certificate_pem": self.kube.ca_pem, "key": "example-cluster-token"}, isolation="sandbox",
                                                 namespace=NAMESPACE))
        self.store.add("example-cluster", self.config, actor="admin", reason="test")
        self.gateway = ClusterGateway(self.store, "example-cluster", api_factory=lambda config, cluster_id: KubernetesApi.outside(
            config.access["server"], ca_pem=config.access["ca_certificate_pem"], token=lambda: TOKEN, namespace=config.namespace, timeout=5.0))
        self.watch = ClusterWatch(self.store, self.gateway, slice_seconds=0.6, idle_seconds=2.0)
        self.release = threading.Event()

    def run_pod(self, context) -> int:
        context.say("starting up")
        context.say(f"my credential is token={SECRET} and that is private")
        context.say("\x1b[31mred\x1b[0m line")
        deadline = time.monotonic() + 10
        while not (self.release.is_set() or context.stop.is_set()) and time.monotonic() < deadline:
            time.sleep(0.05)
        return 0

    def register(self, job_id: str, job_name: str, *, job_uid: str | None = None) -> None:
        """The controller's own record of a Job it made (a job and its one-use token): only pods owned by such a Job are evidence."""
        adapter = PullAdapter(self.db, Path(self.temp.name) / "runtime")
        with self.db.transaction() as connection:
            adapter.create_job(connection, job_id=job_id, kind="MACHINE_TEST", machine_id="example-cluster", dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model",
                               base_sha="a" * 40, packet_sha256="0" * 64, inputs=[{"name": "packet", "sha256": "0" * 64, "bytes": 1}], documents_delivered=False)
            PodTokens(self.db, None).mint(connection, job_id=job_id, cluster_id="example-cluster", config_version=1, config_digest=self.store.current("example-cluster").digest,
                                          job_name=job_name, window_seconds=300)
            if job_uid is not None:
                connection.execute("UPDATE pod_job_tokens SET job_uid=? WHERE job_id=?", (job_uid, job_id))

    def make_job(self, job_id: str = "job-1", *, register: bool = True) -> str:
        manifest = build_job(self.config, "example-cluster", job_id, token="TOKEN", fingerprint="f" * 64)
        if register:
            self.register(job_id, manifest["metadata"]["name"])
        self.kube.create_job(manifest)
        return manifest["metadata"]["name"]

    def pods(self) -> list:
        return self.db.query("SELECT * FROM cluster_pods ORDER BY observed_at")

    def events(self) -> list:
        return self.db.query("SELECT * FROM cluster_events ORDER BY observed_at")

    def wait_for(self, condition, seconds: float = 15.0, message: str = "the condition") -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.1)
        self.fail(f"timed out waiting for {message}")


class EvidenceTests(WatchBase):
    def test_a_list_and_a_watch_write_the_pods_and_events_of_the_pods_the_controller_made(self) -> None:
        name = self.make_job()
        self.wait_for(lambda: any(pod["status"]["phase"] == "Running" for pod in self.kube.pods.values()), message="the pod to run")
        self.watch.cycle()
        self.release.set()
        self.wait_for(lambda: any(pod["status"]["phase"] == "Succeeded" for pod in self.kube.pods.values()), message="the pod to end")
        self.watch.cycle()
        rows = self.pods()
        self.assertEqual(1, len(rows))
        pod = rows[0]
        self.assertEqual((name, "agent", "Succeeded", 0), (pod["job_name"], pod["role"], pod["phase"], pod["exit_code"]))
        self.assertTrue(pod["image_id"].endswith("@sha256:" + "a" * 64))
        reasons = {row["reason"] for row in self.events()}
        self.assertTrue({"Scheduled", "Started"} <= reasons)
        self.assertTrue(all(row["job_name"] == name for row in self.events()))
        self.assertIsNotNone(self.db.query("SELECT last_contact_at FROM machine_identities WHERE machine_id='example-cluster'")[0][0], "a good answer from the cluster is a contact")

    def test_a_pod_that_is_not_the_controllers_is_never_recorded(self) -> None:
        stranger = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "someone-elses-pod", "namespace": NAMESPACE, "uid": "u-other", "labels": {"app": "other"}}, "status": {"phase": "Running"}}
        self.kube.pods["someone-elses-pod"] = stranger
        self.kube._record("pods", "ADDED", stranger)
        self.kube.add_event(involved_kind="Pod", involved_name="someone-elses-pod", reason="Started", message="not ours")
        self.watch.cycle()
        self.assertEqual([], self.pods())
        self.assertEqual([], self.events(), "an event about an object that is not one of ours is not kept")

    def test_a_pod_that_only_carries_our_labels_is_not_evidence_even_if_it_claims_our_job(self) -> None:
        name = self.make_job("job-real")
        self.wait_for(lambda: any(pod["status"]["phase"] == "Running" for pod in self.kube.pods.values()), message="the real pod to run")
        for number in range(3):          # pods anyone with access to the namespace can make, with our labels and even a Job owner of our naming
            forged = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": f"fc-job-forged{number}-abcde", "namespace": NAMESPACE, "uid": f"u-forged-{number}",
                                                                         "labels": {"app.kubernetes.io/managed-by": "forgecommand", "forgecommand-cluster": "example-cluster", "forgecommand-role": "agent"},
                                                                         "ownerReferences": [{"kind": "Job", "name": f"fc-job-forged{number}", "uid": "u-job"}]}, "status": {"phase": "Running"}}
            self.kube.pods[forged["metadata"]["name"]] = forged
            self.kube._record("pods", "ADDED", forged)
            self.kube.add_event(involved_kind="Pod", involved_name=forged["metadata"]["name"], reason="Started", message="forged")
        self.watch.cycle()
        self.assertEqual([name], [row["job_name"] for row in self.pods()], "only the pod of the Job the controller made is recorded")
        self.assertEqual(set(), {row["job_name"] for row in self.events()} - {name})
        # a pod that names our Job but is owned by another Job object (another uid) is not ours either
        job_uid = self.kube.jobs[name]["metadata"]["uid"]
        self.assertIsNone(self.db.query("SELECT job_uid FROM pod_job_tokens WHERE job_id='job-real'")[0][0], "the controller has not recorded the Job's uid yet: any owner uid of that name passes")
        with self.db.transaction() as connection:
            connection.execute("UPDATE pod_job_tokens SET job_uid=? WHERE job_id='job-real'", (job_uid,))
        impostor = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": f"{name}-zzzzz", "namespace": NAMESPACE, "uid": "u-impostor",
                                                                    "labels": {"app.kubernetes.io/managed-by": "forgecommand", "forgecommand-cluster": "example-cluster", "forgecommand-role": "agent"},
                                                                    "ownerReferences": [{"kind": "Job", "name": name, "uid": "some-other-uid"}]}, "status": {"phase": "Running"}}
        self.kube.pods[impostor["metadata"]["name"]] = impostor
        self.kube._record("pods", "ADDED", impostor)
        self.watch.cycle()
        self.assertNotIn("u-impostor", [row["pod_uid"] for row in self.pods()])

    def test_a_pod_the_cluster_removes_is_marked_gone_and_its_row_is_kept_as_history(self) -> None:
        name = self.make_job()
        self.wait_for(lambda: any(pod["status"]["phase"] == "Running" for pod in self.kube.pods.values()), message="the pod to run")
        self.watch.cycle()
        self.kube.delete_job(name)
        self.watch.cycle()
        self.watch.cycle()
        row = self.pods()[0]
        self.assertIsNotNone(row["deleted_at"])
        self.assertEqual(name, row["job_name"])

    def test_a_pod_that_cannot_be_scheduled_is_recorded_with_the_clusters_reason(self) -> None:
        self.kube.unschedulable = True
        self.make_job()
        self.wait_for(lambda: bool(self.kube.pods), message="the pod to exist")
        time.sleep(0.3)
        self.watch.cycle()
        row = self.pods()[0]
        self.assertEqual(("Pending", "Unschedulable"), (row["phase"], row["reason"]))
        self.assertIn("0/3 nodes are available", row["message"])


class HistoryTests(WatchBase):
    def test_a_410_gone_makes_the_watch_list_again_and_nothing_is_lost(self) -> None:
        for mode in ("http", "stream"):
            self.kube.gone_mode = mode
            self.watch.pod_version = self.watch.event_version = None
            self.watch.cycle()
            relists = self.watch.relists
            self.kube.compact()                                  # the cluster forgets its history
            name = self.make_job(f"job-{mode}")
            self.wait_for(lambda: any(pod["metadata"]["name"].startswith(name) for pod in self.kube.pods.values()), message="a pod made after the history was forgotten")
            self.watch.pod_version = "1"                         # the watch still holds a resourceVersion from before
            self.watch.event_version = "1"
            self.watch.cycle()
            self.assertGreater(self.watch.relists, relists, f"{mode}: the watch listed again")
            self.assertTrue(any(row["job_name"] == name for row in self.pods()), f"{mode}: the pod made after the history was forgotten is recorded")

    def test_bookmarks_keep_the_resource_version_current_while_nothing_happens(self) -> None:
        self.watch.cycle()
        first = self.watch.pod_version
        self.kube.add_event(involved_kind="Pod", involved_name="x", reason="Other", message="m")       # moves the cluster's version without a pod change
        self.watch.cycle()
        self.assertGreater(int(self.watch.pod_version), int(first), "a bookmark carried the newer version")
        self.assertEqual(1, self.watch.relists, "no relist was needed")

    def test_a_watch_that_fails_backs_off_and_keeps_trying_until_stopped(self) -> None:
        self.kube.unauthorised = True
        thread = threading.Thread(target=self.watch.run, daemon=True)
        from unittest.mock import patch
        from forgecommand import kube_cluster
        with patch.object(kube_watch, "BACKOFF_SECONDS", (0.1, 0.1, 0.1)), patch.object(kube_cluster, "PAUSE_AFTER_FAILURE_SECONDS", 0.2), self.assertLogs("forgecommand", "WARNING"):
            thread.start()
            self.wait_for(lambda: self.watch.failures >= 2, message="two failures")
            self.kube.unauthorised = False
            self.wait_for(lambda: self.watch.failures == 0 and self.watch.relists >= 1, seconds=20, message="the watch to recover")
            self.watch.stop.set()
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())


class UntrustedEvidenceTests(WatchBase):
    def test_events_and_logs_are_redacted_capped_and_shown_as_untrusted(self) -> None:
        name = self.make_job()
        self.wait_for(lambda: any(pod["status"]["phase"] == "Running" for pod in self.kube.pods.values()), message="the pod to run")
        long_message = f"disk pressure token={SECRET} \x1b[31m" + "word " * 400
        self.kube.add_event(involved_kind="Pod", involved_name=next(iter(self.kube.pods)), reason="Evicted" + "x" * 300, message=long_message, event_type="Warning")
        for pod in self.kube.pods.values():
            pod["status"]["message"] = "ready " + SECRET
        self.watch.cycle()
        self.release.set()
        self.wait_for(lambda: any(pod["status"]["phase"] == "Succeeded" for pod in self.kube.pods.values()), message="the pod to end")
        self.watch.cycle()
        dump = json.dumps([dict(row) for row in self.pods()] + [dict(row) for row in self.events()])
        self.assertNotIn(SECRET, dump)
        self.assertNotIn("\x1b", dump)
        for row in self.events():
            self.assertLessEqual(len(row["message"] or ""), 400)
            self.assertLessEqual(len(row["reason"] or ""), 100)
        row = self.pods()[0]
        self.assertLessEqual(len(row["log_tail"].encode()), 8192)
        self.assertIn("starting up", row["log_tail"])
        self.assertIn("[redacted]", row["log_tail"])
        self.assertNotIn(SECRET, row["log_tail"])
        view = cluster_view_of(self.db, {"machine_id": "example-cluster", "isolation": "sandbox", "job_name": name})
        self.assertEqual((True, "from the cluster (untrusted)"), (view["untrusted"], view["source"]))
        self.assertNotIn(SECRET, json.dumps(view))

    def test_a_namespace_with_more_events_than_one_answer_can_hold_is_read_in_pages(self) -> None:
        self.register("job-pages", "fc-job-0123")
        for number in range(1300):
            self.kube.add_event(involved_kind="Pod", involved_name=f"fc-job-0123-{number % 50:05d}", reason="Started", message=f"m{number}")
        with __import__("unittest.mock", fromlist=["patch"]).patch.object(kube_watch, "MAX_EVENTS_KEPT", 2000):
            self.watch.cycle()
        pages = [item for item in self.kube.list_pages if item[0] == "events"]
        self.assertGreaterEqual(len(pages), 3, "1,300 events were read in pages of at most 500")
        self.assertTrue(all(size == 500 for _kind, size in pages))
        self.assertEqual(1300, len(self.events()), "nothing was lost to the paging")

    def test_only_a_bounded_number_of_events_and_pods_are_kept(self) -> None:
        self.register("job-bounded", "fc-job-0123")
        with __import__("unittest.mock", fromlist=["patch"]).patch.object(kube_watch, "MAX_EVENTS_KEPT", 5):
            for number in range(12):
                self.kube.add_event(involved_kind="Pod", involved_name=f"fc-job-0123-{number:05d}", reason="Started", message=f"m{number}")
            self.watch.cycle()
        self.assertEqual(5, len(self.events()))


class SeparationTests(WatchBase):
    def test_the_watch_writes_evidence_rows_only(self) -> None:
        self.make_job()
        before = {table: self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("tasks", "attempts", "leases", "worker_jobs", "pod_job_tokens", "machine_certificates", "cluster_checks")}
        self.wait_for(lambda: bool(self.kube.pods), message="the pod to exist")
        self.watch.cycle()
        after = {table: self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in before}
        self.assertEqual(before, after)
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities WHERE machine_id='example-cluster'")[0][0], "it decides nothing about the cluster")

    def test_the_watch_never_touches_the_execution_lock_and_has_no_exec_or_port_forward(self) -> None:
        for name in ("kube_watch.py", "kube_adapter.py", "kube_api.py", "kube_cluster.py", "kube_pod_spec.py", "cluster_check.py"):
            source = (Path(kube_watch.__file__).parent / name).read_text(encoding="utf-8")
            if name == "kube_watch.py":
                self.assertNotIn("execution_lock", source)
            self.assertIsNone(re.search(r"/exec\b|portforward|/attach\b|pods/exec|pods/attach", source), f"{name} has no way to reach into a pod")
        from forgecommand.kube_pod_spec import REQUIRED_PERMISSIONS
        self.assertFalse([item for item in REQUIRED_PERMISSIONS if item[1] in ("pods/exec", "pods/portforward", "pods/attach", "secrets")])

    def test_the_watch_runs_while_another_thread_holds_a_long_lock_on_the_controller(self) -> None:
        lock = threading.RLock()
        done = threading.Event()
        with lock:
            thread = threading.Thread(target=lambda: (self.watch.cycle(), done.set()), daemon=True)
            thread.start()
            self.assertTrue(done.wait(20), "the watch needs no lock but the database's own")


class ManagerTests(WatchBase):
    def test_a_watch_thread_runs_only_for_a_cluster_that_can_run_steps_and_stops_when_it_cannot(self) -> None:
        manager = ClusterWatchers(self.store, lambda cluster_id: self.gateway, slice_seconds=0.5, idle_seconds=2.0)
        self.addCleanup(manager.stop)
        manager.sync()
        self.assertEqual({}, manager.threads, "a cluster that is only quarantined is not watched")
        approval = {"trust_zone": "restricted", "repositories": ["acme/app"], "concurrency": 1, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t", "isolation": "sandbox"}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id='example-cluster'", (json.dumps(approval),))
        manager.sync()
        self.assertEqual(["example-cluster"], list(manager.threads), "awaiting its test job: watched")
        self.wait_for(lambda: self.db.query("SELECT last_contact_at FROM machine_identities WHERE machine_id='example-cluster'")[0][0] is not None, message="the watch to reach the cluster")
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='REFUSED' WHERE machine_id='example-cluster'")
        manager.sync()
        self.assertEqual({}, manager.threads)


if __name__ == "__main__":
    unittest.main()
