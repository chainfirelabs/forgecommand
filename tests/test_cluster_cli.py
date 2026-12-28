"""Stage 18b: the cluster commands at the workstation (`cluster example|add|change|check|show|rbac --print|policy --print`): plain English with the next exact command, the manifests printed as
pure JSON for the cluster's operator, JSON additive and opt-in.  A real cluster check runs against the fake Kubernetes API with a real stored key and the real worker listener."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.enrollment import Enrollment
from forgecommand.key_store import KeyStore
from forgecommand.kube_config import EXAMPLE
from forgecommand.kube_pod_spec import build_network_policy, build_rbac, policy_name
from forgecommand.worker.pod import PodSeams, run_probe
from forgecommand.worker_listener import WorkerListener
from forgecommand.worker_service import WorkerService
from tests import fast_fixtures
from tests.fake_kube import NAMESPACE, TOKEN, FakeKube
from tests.test_account_cli import CliWorld

IMAGE = "registry.example.test/forgecommand-worker@sha256:" + "a" * 64


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class ClusterCliWorld(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.kube = FakeKube(pod_runner=self.run_pod)
        self.addCleanup(self.kube.stop)
        self.reachable: set[tuple[str, int]] = set()
        self.service = WorkerService(self.controller.db, self.controller.enrollment, self.controller.settings.runtime_dir)
        self.listener = WorkerListener(self.service, self.controller.enrollment, self.controller.enrollment.authority, listen="127.0.0.1:0", names=["worker.example.test"]).start()
        self.addCleanup(self.listener.stop)
        offered = patch("forgecommand.machine_test.MachineTest.begin", lambda self, machine_id: "mt-offered-by-the-test")
        offered.start()
        self.addCleanup(offered.stop)
        self.directory = Path(tempfile.mkdtemp(prefix="cluster-cli-"))
        self.addCleanup(shutil.rmtree, self.directory, True)

    def run_pod(self, context) -> int:
        root = self.directory / context.pod["metadata"]["name"]
        environ = {key: value.replace("/work", str(root), 1) if key == "FORGECOMMAND_POD_ROOT" else value for key, value in context.environ.items()}
        environ["KUBERNETES_SERVICE_HOST"], environ["KUBERNETES_SERVICE_PORT"] = "10.96.0.1", "443"
        seams = PodSeams(reachable=lambda host, port, timeout: (host, port) in self.reachable, tripwire_wait=0.2, nameservers=lambda: [("10.96.0.10", 53)], say=context.say, emit=context.say)
        return run_probe(environ, seams=seams)

    def config(self, **changes) -> Path:
        body = json.loads(json.dumps(EXAMPLE))
        body.update({"access": {"mode": "outside", "server": self.kube.url, "ca_certificate_pem": self.kube.ca_pem, "key": "example-cluster-token"}, "namespace": NAMESPACE, "image": IMAGE,
                     "agent_executable": "/opt/agent/bin/agent", "controller": {"address": "127.0.0.1", "port": self.listener.port, "server_name": "worker.example.test"}})
        body.update(changes)
        path = self.directory / "cluster.json"
        path.write_text(json.dumps(body))
        return path

    def store_key(self, hosts=("localhost",)) -> None:
        KeyStore(self.db, state_dir=self.state_dir).add("example-cluster-token", source="encrypted", hosts=list(hosts), value=TOKEN, actor="admin", entered_via="command-line", presence="workstation")


class ExampleAndAddTests(ClusterCliWorld):
    def test_the_example_is_pure_json_with_nothing_that_is_a_default_for_any_environment(self) -> None:
        code, out, _err = self.cli("cluster", "example", json_output=False)
        self.assertEqual(0, code)
        body = json.loads(out)
        self.assertEqual("sandbox", body["isolation"])
        self.assertIn("cluster.example.test", out)
        self.assertNotIn("What to do next", out)
        self.assertNotIn("Result of", out)

    def test_adding_a_cluster_says_what_it_is_and_the_exact_commands_to_go_on(self) -> None:
        code, out, err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config()), "--reason", "a new cluster", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Cluster example-cluster is added (configuration version 1, sandbox isolation). It is quarantined", out)
        self.assertIn("forgecommand cluster rbac --print --cluster-id example-cluster", out)
        self.assertIn("forgecommand cluster policy --print --cluster-id example-cluster", out)
        self.assertIn("forgecommand cluster check --cluster-id example-cluster", out)
        self.assertEqual("KUBERNETES", self.db.query("SELECT kind FROM machine_identities WHERE machine_id='example-cluster'")[0][0])
        audit = self.audit("CLUSTER_ADDED")[0]
        self.assertRegex(audit["actor"], r"^local:uid:\d+$", "the workstation's own identity, never a typed label")
        # JSON is opt-in and additive
        code, out, _err = self.cli("cluster", "show")
        self.assertEqual(0, code)
        self.assertEqual(["example-cluster"], [item["cluster_id"] for item in json.loads(out)["clusters"]])

    def test_a_pod_only_cluster_is_said_to_be_lower_trust_when_it_is_added(self) -> None:
        code, out, _err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config(isolation="pod-only")), json_output=False)
        self.assertEqual(0, code)
        self.assertIn("lower trust: no user namespace", out)
        self.assertIn("Only an administrator can approve it", out)

    def test_a_bad_configuration_is_refused_in_plain_words_and_nothing_is_added(self) -> None:
        for change, words in (({"image": "registry.example.test/forgecommand-worker:latest"}, "pinned by its digest"), ({"isolation": "maybe"}, "isolation must be sandbox"),
                              ({"controller": {"address": "worker.example.test", "port": 9443, "server_name": "worker.example.test"}}, "literal IP address")):
            code, out, _err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config(**change)), json_output=False)
            self.assertEqual(1, code, words)
            self.assertIn(words, out)
            self.assertIn("Nothing was changed", out)
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_identities WHERE kind='KUBERNETES'"))
        code, out, _err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.directory / "missing.json"), json_output=False)
        self.assertEqual(1, code)
        self.assertIn("could not be read", out)

    def test_an_existing_id_and_a_bad_id_are_refused(self) -> None:
        self.assertEqual(0, self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config()))[0])
        code, out, _err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config()), json_output=False)
        self.assertEqual(1, code)
        self.assertIn("already exists", out)
        code, out, _err = self.cli("cluster", "add", "--cluster-id", "Local Cluster", "--config", str(self.config()), json_output=False)
        self.assertEqual(1, code)
        self.assertIn("lower-case letters, digits and dashes", out)

    def test_a_change_is_a_new_version_that_has_to_be_checked(self) -> None:
        self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config()))
        code, out, _err = self.cli("cluster", "change", "--cluster-id", "example-cluster", "--config", str(self.config(active_deadline_seconds=1800)), "--reason", "shorter", json_output=False)
        self.assertEqual(0, code, out)
        self.assertIn("now has configuration version 2", out)
        self.assertIn("forgecommand cluster check --cluster-id example-cluster", out)
        code, out, _err = self.cli("cluster", "change", "--cluster-id", "example-cluster", "--config", str(self.config(active_deadline_seconds=1800)), json_output=False)
        self.assertIn("already has exactly this configuration (version 2)", out)

    def test_the_configuration_can_be_read_from_standard_input(self) -> None:
        import io
        with patch("sys.stdin", io.StringIO(self.config().read_text())):
            code, _out, _err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", "-")
        self.assertEqual(0, code)

    def test_an_oversized_or_irregular_configuration_is_refused_plainly_before_anything_is_read_whole(self) -> None:
        import io
        import os
        big = self.directory / "big.json"
        big.write_text(" " * 40_000 + self.config().read_text())
        folder = self.directory / "a-folder"
        folder.mkdir()
        fifo = self.directory / "a-pipe"
        os.mkfifo(fifo)  # opening it for reading would block: the refusal must come before any read
        for path, words in ((big, "larger than 40,000 characters"), (folder, "not a regular file"), (fifo, "not a regular file")):
            code, out, _err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(path), json_output=False)
            self.assertEqual(1, code, words)
            self.assertIn(words, out)
            self.assertIn("Nothing was changed", out)
        with patch("sys.stdin", io.StringIO(big.read_text())):
            code, out, _err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", "-", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("larger than 40,000 characters", out)
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_identities WHERE kind='KUBERNETES'"))


class NoClusterTests(ClusterCliWorld):
    def test_with_no_cluster_added_kubernetes_is_off_and_the_command_says_how_to_add_one(self) -> None:
        code, out, _err = self.cli("cluster", "show", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("No Kubernetes cluster has been added. Kubernetes stays off until an administrator adds one.", out)
        self.assertIn("forgecommand cluster example > cluster.json", out)
        code, out, _err = self.cli("cluster", "show")
        self.assertEqual({"clusters": []}, json.loads(out))
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_identities WHERE kind='KUBERNETES'"))
        self.assertEqual([], self.db.query("SELECT 1 FROM cluster_configs"))


class ShowAndPrintTests(ClusterCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config()))

    def test_show_says_where_each_cluster_stands(self) -> None:
        code, out, _err = self.cli("cluster", "show", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("example-cluster: quarantined, sandbox isolation, configuration version 1", out)
        self.assertIn("last check: none yet; test job: none yet for this version", out)
        self.assertIn("pods: 0 running", out)
        code, out, _err = self.cli("cluster", "show", "--cluster-id", "example-cluster", json_output=False)
        self.assertIn("network policy to apply: fc-egress-example-cluster", out)
        self.assertIn("forgecommand cluster check --cluster-id example-cluster", out)
        code, out, _err = self.cli("cluster", "show", "--cluster-id", "absent-cluster", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("No cluster called 'absent-cluster'", out)

    def test_the_role_is_printed_as_pure_json_for_the_clusters_operator_and_applies_nothing(self) -> None:
        code, out, _err = self.cli("cluster", "rbac", "--print", "--cluster-id", "example-cluster", json_output=False)
        self.assertEqual(0, code)
        document = json.loads(out)
        self.assertEqual(("List", ["Role", "RoleBinding"]), (document["kind"], [item["kind"] for item in document["items"]]))
        self.assertEqual(build_rbac(NAMESPACE, "forgecommand-controller"), document["items"])
        self.assertEqual([], [path for method, path in self.kube.requests], "printing contacts nothing")
        code, out, _err = self.cli("cluster", "rbac", "--print", "--cluster-id", "example-cluster", "--subject", "example-user", "--subject-kind", "User", json_output=False)
        self.assertEqual("User", json.loads(out)["items"][1]["subjects"][0]["kind"])

    def test_the_network_policy_is_printed_as_pure_json(self) -> None:
        code, out, err = self.cli("cluster", "policy", "--print", "--cluster-id", "example-cluster", json_output=False)
        self.assertEqual(0, code)
        stored = self.controller.clusters.current("example-cluster")
        self.assertEqual(build_network_policy(stored.config, "example-cluster"), json.loads(out))
        self.assertIn("ForgeCommand never applies it", err)
        self.assertEqual("NetworkPolicy", json.loads(out)["kind"])

    def test_printing_needs_the_print_flag_so_nothing_is_changed_by_accident(self) -> None:
        with self.assertRaises(SystemExit):
            import contextlib
            import io
            with contextlib.redirect_stderr(io.StringIO()):
                self.cli("cluster", "rbac", "--cluster-id", "example-cluster")


class CheckCommandTests(ClusterCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.store_key()
        self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(self.config()))

    def test_a_check_that_fails_says_what_failed_why_and_the_exact_command_and_exits_1(self) -> None:
        code, out, _err = self.cli("cluster", "check", "--cluster-id", "example-cluster", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("did NOT pass", out)
        self.assertIn("FAILED: Network policy: The cluster has no network policy fc-egress-example-cluster", out)
        self.assertIn("What to do next:", out)
        self.assertIn("forgecommand cluster policy --print --cluster-id example-cluster", out)
        self.assertEqual("FAILED", self.db.query("SELECT outcome FROM cluster_checks")[0][0])

    def test_a_check_that_passes_names_the_approve_command(self) -> None:
        self.kube.policies[policy_name("example-cluster")] = build_network_policy(self.controller.clusters.current("example-cluster").config, "example-cluster")
        self.reachable = {("127.0.0.1", self.listener.port), ("10.0.0.20", 8000)}
        code, out, _err = self.cli("cluster", "check", "--cluster-id", "example-cluster", json_output=False)
        self.assertEqual(0, code, out)
        self.assertIn("(configuration version 1): passed.", out)
        self.assertIn("forgecommand machine approve --machine-id example-cluster --trust-zone restricted --repository REPOSITORY --concurrency 1", out)
        code, out, _err = self.cli("cluster", "check", "--cluster-id", "example-cluster")
        result = json.loads(out)
        self.assertTrue(result["passed"])
        self.assertEqual("CHECK", self.db.query("SELECT kind FROM cluster_checks ORDER BY check_id DESC")[0][0])
        self.assertIn("check_id", result)

    def test_the_stored_key_is_what_reaches_the_cluster_and_a_key_for_another_host_is_a_plain_failure(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("DELETE FROM api_key_versions")
            connection.execute("DELETE FROM api_keys")
        self.store_key(hosts=("cluster.example.test",))
        code, out, _err = self.cli("cluster", "check", "--cluster-id", "example-cluster", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("bound to cluster.example.test", out)
        self.assertNotIn(TOKEN, out)

    def test_a_pod_only_cluster_is_approved_with_the_untrusted_zone_and_the_pending_list_says_why(self) -> None:
        self.cli("cluster", "add", "--cluster-id", "example-lower", "--config", str(self.config(isolation="pod-only")))
        code, out, _err = self.cli("machine", "pending", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Kubernetes cluster (pod-only)", out)
        self.assertIn("--trust-zone untrusted", out)
        self.assertIn("lower trust", out)
        code, out, _err = self.cli("machine", "approve", "--machine-id", "example-lower", "--trust-zone", "untrusted", "--repository", "example/forgecommand", "--concurrency", "1",
                                   "--actor", "operator", "--reason", "x", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Check it first", out)


if __name__ == "__main__":
    unittest.main()
