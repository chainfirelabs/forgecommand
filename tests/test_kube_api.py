"""Stage 18b: the shared Kubernetes API client (in-cluster files, or an address with a stored key), its bounded answers, its streaming watch reader, and the controller's gateway to a cluster,
against the fake Kubernetes API (a real HTTPS server on 127.0.0.1 with a test authority)."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from forgecommand import kube_api
from forgecommand.database import Database
from forgecommand.key_store import KeyStore
from forgecommand.kube_api import KubeError, KubernetesApi, parse_server
from forgecommand.kube_cluster import ClusterGateway, ClusterStore, permission_gaps
from forgecommand.kube_config import EXAMPLE, parse_config
from forgecommand.kube_pod_spec import REQUIRED_PERMISSIONS
from tests.fake_kube import NAMESPACE, TOKEN, FakeKube


class ClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.kube = FakeKube()
        self.addCleanup(self.kube.stop)
        self.api = KubernetesApi.outside(self.kube.url, ca_pem=self.kube.ca_pem, token=lambda: TOKEN, namespace=NAMESPACE, timeout=5.0)

    def test_an_outside_client_verifies_the_cluster_with_the_authority_it_was_given(self) -> None:
        status, answer = self.api.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods")
        self.assertEqual((200, "PodList"), (status, answer["kind"]))
        other = FakeKube()
        self.addCleanup(other.stop)
        wrong = KubernetesApi.outside(self.kube.url, ca_pem=other.ca_pem, token=lambda: TOKEN, namespace=NAMESPACE, timeout=5.0)
        with self.assertRaises(KubeError) as caught:
            wrong.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods")
        self.assertIn("could not be reached", str(caught.exception))
        self.assertNotIn(TOKEN, str(caught.exception))

    def test_the_token_is_read_fresh_for_every_request_and_never_appears_in_an_error(self) -> None:
        current = {"token": "stale-token-value"}
        api = KubernetesApi.outside(self.kube.url, ca_pem=self.kube.ca_pem, token=lambda: current["token"], namespace=NAMESPACE, timeout=5.0)
        with self.assertRaises(KubeError) as caught:
            api.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods")
        self.assertEqual(401, caught.exception.status)
        self.assertNotIn("stale-token-value", str(caught.exception))
        current["token"] = TOKEN
        self.assertEqual(200, api.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods")[0])

    def test_a_token_that_is_not_plain_text_is_refused_before_anything_is_sent(self) -> None:
        for token in ("", "two words", "line\nbreak", "tab\there"):
            api = KubernetesApi.outside(self.kube.url, ca_pem=self.kube.ca_pem, token=lambda value=token: value, namespace=NAMESPACE, timeout=5.0)
            with self.assertRaises(KubeError):
                api.request("GET", "/version")
        self.assertEqual([], self.kube.requests)

    def test_403_is_plain_and_names_the_command_that_prints_what_is_needed(self) -> None:
        self.kube.permissions.discard(("batch", "jobs", None, "create"))
        gaps = permission_gaps(self.api, NAMESPACE)
        self.assertEqual(["create jobs"], gaps)
        self.assertEqual(len(REQUIRED_PERMISSIONS), len({(group, resource, verb) for group, resource, verb in REQUIRED_PERMISSIONS}))

    def test_a_status_the_caller_asks_for_is_returned_and_any_other_is_a_plain_error(self) -> None:
        manifest = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "x", "labels": {"forgecommand-role": "agent"}}, "spec": {"template": {"metadata": {"labels": {}}, "spec": {"containers": [{"name": "agent", "env": []}]}}}}
        self.kube.quota = "create"
        status, answer = self.api.request("POST", f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs", manifest, expect=(403,))
        self.assertEqual(403, status)
        self.assertIn("exceeded quota", kube_api.status_message(answer))
        with self.assertRaises(KubeError) as caught:
            self.api.request("POST", f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs", manifest)
        self.assertEqual(403, caught.exception.status)
        self.kube.quota = None
        self.assertEqual(404, self.api.request("GET", f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs/absent")[0], "404 is an answer, not an error")

    def test_an_answer_larger_than_the_limit_is_refused(self) -> None:
        from unittest.mock import patch
        with patch.object(kube_api, "RESPONSE_LIMIT_BYTES", 20):
            with self.assertRaises(KubeError) as caught:
                self.api.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods")
        self.assertIn("larger than the limit", str(caught.exception))

    def test_a_server_address_is_https_only_without_login_path_or_query(self) -> None:
        self.assertEqual(("cluster.example.test", 6443), parse_server("https://cluster.example.test:6443"))
        self.assertEqual(("cluster.example.test", 443), parse_server("https://cluster.example.test/"))
        for bad in ("http://cluster.example.test", "https://user:pw@cluster.example.test", "https://cluster.example.test/api", "https://cluster.example.test?x=1", "cluster.example.test", ""):
            with self.assertRaises(KubeError, msg=bad):
                parse_server(bad)

    def test_in_cluster_files_are_read_fresh_and_the_namespace_comes_from_the_pod(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "token").write_text("first\n")
            (folder / "namespace").write_text(NAMESPACE + "\n")
            (folder / "ca.crt").write_text(self.kube.ca_pem)
            api = KubernetesApi.in_cluster(service_account_dir=folder, host="localhost", port=self.kube.port, timeout=5.0)
            self.assertEqual(NAMESPACE, api.namespace)
            with self.assertRaises(KubeError) as caught:
                api.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods")
            self.assertEqual(401, caught.exception.status)
            (folder / "token").write_text(TOKEN + "\n")
            self.assertEqual(200, api.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods")[0])
            (folder / "token").unlink()
            with self.assertRaises(KubeError):
                api.request("GET", "/version")


class StreamTests(unittest.TestCase):
    def setUp(self) -> None:
        self.kube = FakeKube()
        self.addCleanup(self.kube.stop)
        self.api = KubernetesApi.outside(self.kube.url, ca_pem=self.kube.ca_pem, token=lambda: TOKEN, namespace=NAMESPACE, timeout=5.0)

    def test_a_watch_delivers_events_and_bookmarks_one_json_object_per_line(self) -> None:
        self.kube.add_event(involved_kind="Pod", involved_name="fc-job-0123-abcde", reason="Scheduled", message="assigned")
        path = f"/api/v1/namespaces/{NAMESPACE}/events?watch=1&allowWatchBookmarks=true&timeoutSeconds=2&resourceVersion=0"
        seen = list(self.api.stream(path, total_seconds=4))
        kinds = [item["type"] for item in seen]
        self.assertEqual("ADDED", kinds[0])
        self.assertIn("BOOKMARK", kinds)
        self.assertTrue(all(isinstance(item, dict) for item in seen))

    def test_a_line_larger_than_the_limit_stops_the_watch(self) -> None:
        self.kube.add_event(involved_kind="Pod", involved_name="fc-job-0123-abcde", reason="Scheduled", message="x" * 5000)
        path = f"/api/v1/namespaces/{NAMESPACE}/events?watch=1&timeoutSeconds=2&resourceVersion=0"
        with self.assertRaises(KubeError) as caught:
            list(self.api.stream(path, total_seconds=4, max_line_bytes=1000))
        self.assertEqual("line-too-large", caught.exception.reason)

    def test_a_watch_has_a_total_deadline(self) -> None:
        path = f"/api/v1/namespaces/{NAMESPACE}/pods?watch=1&allowWatchBookmarks=true&timeoutSeconds=30"
        started = time.monotonic()
        list(self.api.stream(path, total_seconds=1.0))
        self.assertLess(time.monotonic() - started, 5.0, "the reader's own deadline ends a watch the server would keep open")

    def test_a_server_that_drips_bytes_without_ever_finishing_a_line_cannot_hold_the_reader_past_its_total_time(self) -> None:
        """The reader's time-out is per read, so a server sending one byte at a time kept a read going; a watchdog now ends the connection when the total time is up."""
        self.kube.drip_watch = True
        path = f"/api/v1/namespaces/{NAMESPACE}/pods?watch=1&timeoutSeconds=30"
        started = time.monotonic()
        self.assertEqual([], list(self.api.stream(path, total_seconds=1.0, idle_seconds=10.0)))
        self.assertLess(time.monotonic() - started, 6.0)

    def test_a_request_answer_that_drips_is_cut_off_too(self) -> None:
        api = KubernetesApi.outside(self.kube.url, ca_pem=self.kube.ca_pem, token=lambda: TOKEN, namespace=NAMESPACE, timeout=0.5)
        self.kube.drip_watch = True
        started = time.monotonic()
        with self.assertRaises(KubeError):
            api.request("GET", f"/api/v1/namespaces/{NAMESPACE}/pods?watch=1")
        self.assertLess(time.monotonic() - started, 6.0)

    def test_a_too_old_history_is_a_410_the_caller_can_act_on(self) -> None:
        self.kube.add_event(involved_kind="Pod", involved_name="fc-job-0123-abcde", reason="Scheduled", message="m")
        self.kube.compact()
        path = f"/api/v1/namespaces/{NAMESPACE}/events?watch=1&timeoutSeconds=2&resourceVersion=1"
        with self.assertRaises(KubeError) as caught:
            list(self.api.stream(path, total_seconds=4))
        self.assertEqual(410, caught.exception.status)

    def test_an_unauthorised_watch_is_a_plain_error(self) -> None:
        self.kube.unauthorised = True
        with self.assertRaises(KubeError) as caught:
            list(self.api.stream(f"/api/v1/namespaces/{NAMESPACE}/pods?watch=1&timeoutSeconds=1", total_seconds=2))
        self.assertEqual(401, caught.exception.status)


class GatewayTests(unittest.TestCase):
    """The controller's way to a cluster: the stored key bound to the API's host, and a short pause after a failure."""

    def setUp(self) -> None:
        self.kube = FakeKube()
        self.addCleanup(self.kube.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.db = Database(self.state / "controller.sqlite3")
        self.db.migrate()
        self.keys = KeyStore(self.db, state_dir=self.state)
        self.store = ClusterStore(self.db)
        body = json.loads(json.dumps(EXAMPLE))
        body["access"] = {"mode": "outside", "server": self.kube.url, "ca_certificate_pem": self.kube.ca_pem, "key": "example-cluster-token"}
        body["image"] = "registry.example.test/forgecommand-worker@sha256:" + "a" * 64
        body["namespace"] = NAMESPACE
        self.store.add("example-cluster", parse_config(body), actor="admin", reason="test")

    def gateway(self, **options) -> ClusterGateway:
        return ClusterGateway(self.store, "example-cluster", keys=lambda: self.keys, **options)

    def test_the_token_is_a_stored_key_bound_to_the_apis_host_and_is_read_at_every_use(self) -> None:
        self.keys.add("example-cluster-token", source="encrypted", hosts=["localhost"], value=TOKEN, actor="admin", entered_via="command-line", presence="workstation")
        gateway = self.gateway()
        status, answer = gateway.call(lambda api, namespace: api.request("GET", f"/api/v1/namespaces/{namespace}/pods"))
        self.assertEqual(200, status)
        self.assertEqual(NAMESPACE, gateway.config().config.namespace)

    def test_a_key_bound_to_another_host_is_refused_in_plain_words_and_nothing_is_sent(self) -> None:
        self.keys.add("example-cluster-token", source="encrypted", hosts=["cluster.example.test"], value=TOKEN, actor="admin", entered_via="command-line", presence="workstation")
        with self.assertRaises(KubeError) as caught:
            self.gateway().call(lambda api, namespace: api.request("GET", "/version"))
        self.assertIn("bound to cluster.example.test", str(caught.exception))
        self.assertNotIn(TOKEN, str(caught.exception))
        self.assertEqual([], self.kube.requests)

    def test_a_missing_key_is_a_plain_error(self) -> None:
        with self.assertRaises(KubeError) as caught:
            self.gateway().call(lambda api, namespace: api.request("GET", "/version"))
        self.assertIn("does not exist", str(caught.exception))

    def test_after_a_failure_the_cluster_is_not_asked_again_for_a_moment(self) -> None:
        self.keys.add("example-cluster-token", source="encrypted", hosts=["localhost"], value="a-wrong-token-value", actor="admin", entered_via="command-line", presence="workstation")
        now = [100.0]
        gateway = self.gateway(clock=lambda: now[0])
        with self.assertRaises(KubeError):
            gateway.call(lambda api, namespace: api.request("GET", "/version"))
        asked = len(self.kube.requests)
        self.assertTrue(gateway.is_down)
        with self.assertRaises(KubeError) as caught:
            gateway.call(lambda api, namespace: api.request("GET", "/version"))
        self.assertEqual("paused", caught.exception.reason)
        self.assertEqual(asked, len(self.kube.requests), "no request was made while the pause lasted")
        now[0] += 60
        self.assertFalse(gateway.is_down)

    def test_a_new_configuration_version_builds_a_new_client(self) -> None:
        self.keys.add("example-cluster-token", source="encrypted", hosts=["localhost"], value=TOKEN, actor="admin", entered_via="command-line", presence="workstation")
        gateway = self.gateway()
        first = gateway.api()
        self.assertIs(first, gateway.api())
        body = json.loads(json.dumps(self.store.current("example-cluster").config.body))
        body["namespace"] = "another-namespace"
        self.store.change("example-cluster", parse_config(body), actor="admin", reason="move")
        self.assertIsNot(first, gateway.api())


if __name__ == "__main__":
    unittest.main()
