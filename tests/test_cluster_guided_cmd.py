"""`forgecommand cluster add|change` guided form: options instead of JSON, a plan and a digest first (exit 4), then the same stored result `--config` gives."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.kube_config import EXAMPLE
from tests import fast_fixtures
from tests.test_account_cli import CliWorld
from tests.test_cluster_endpoint_cmd import IMAGE, STATEMENT, make_pem


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class GuidedWorld(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.directory = Path(tempfile.mkdtemp(prefix="cluster-guided-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.pem = make_pem("10.0.0.31")
        self.ca = self.directory / "ca.pem"
        self.ca.write_text(self.pem)

    def versions(self, cluster_id: str) -> int:
        return self.db.query("SELECT COUNT(*) FROM cluster_configs WHERE cluster_id=?", (cluster_id,))[0][0]

    def stored(self, cluster_id: str) -> dict:
        rows = self.db.query("SELECT version,config_json FROM cluster_configs WHERE cluster_id=? ORDER BY version DESC LIMIT 1", (cluster_id,))
        return {"version": rows[0]["version"], **json.loads(rows[0]["config_json"])}

    def flags(self) -> list[str]:
        return ["--access", "outside", "--server", "https://cluster.example.test:6443", "--ca-certificate", str(self.ca), "--key", "example-cluster-token",
                "--namespace", "example-namespace", "--image", IMAGE, "--architecture", "x86_64", "--agent-executable", "/opt/agent/bin/agent",
                "--cpu-request", "1", "--memory-request", "2Gi", "--cpu-limit", "2", "--memory-limit", "4Gi", "--active-deadline-seconds", "3600", "--start-window-seconds", "300",
                "--work-volume-size", "2Gi", "--tmp-size", "64Mi", "--controller-address", "10.0.0.10", "--controller-port", "9443", "--controller-server-name", "worker.example.test",
                "--canary", "10.0.0.99:443", "--isolation", "sandbox",
                "--endpoint-name", "example-model", "--endpoint-address", "10.0.0.20", "--endpoint-port", "8000", "--endpoint-model-identity", "example-provider/example-model",
                "--endpoint-served-model-id", "example-model", "--plain-http-statement", STATEMENT]

    def add(self, cluster_id: str = "guided-cluster") -> None:
        code, out, err = self.cli("cluster", "add", "--cluster-id", cluster_id, *self.flags())
        self.assertEqual(4, code, out + err)
        code, out, err = self.cli("cluster", "add", "--cluster-id", cluster_id, *self.flags(), "--confirm", json.loads(out)["digest"])
        self.assertEqual(0, code, out + err)


class GuidedAddTests(GuidedWorld):
    def test_plan_writes_nothing_hides_the_pem_and_confirm_equals_the_config_result(self) -> None:
        code, out, err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", *self.flags())
        self.assertEqual(4, code, out + err)
        self.assertEqual(0, self.versions("guided-cluster"))
        self.assertNotIn("BEGIN CERTIFICATE", out)
        self.assertIn("sha256", out)
        self.assertIn("cluster endpoint add", out)
        self.add()
        body = json.loads(json.dumps(EXAMPLE))
        body.update({"access": {"mode": "outside", "server": "https://cluster.example.test:6443", "ca_certificate_pem": self.pem.strip() + "\n", "key": "example-cluster-token"},
                     "namespace": "example-namespace", "image": IMAGE, "insecure_network": True})
        path = self.directory / "c.json"
        path.write_text(json.dumps(body))
        code, out, err = self.cli("cluster", "add", "--cluster-id", "config-cluster", "--config", str(path))
        self.assertEqual(0, code, out + err)
        a, b = self.stored("guided-cluster"), self.stored("config-cluster")
        self.assertEqual({k: v for k, v in b.items() if k != "access"}, {k: v for k, v in a.items() if k != "access"})
        self.assertEqual(b["access"]["server"], a["access"]["server"])

    def test_stale_digest_is_refused(self) -> None:
        code, out, _err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", *self.flags())
        digest = json.loads(out)["digest"]
        flags = self.flags()
        flags[flags.index("--namespace") + 1] = "other-namespace"
        code, out, err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", *flags, "--confirm", digest)
        self.assertEqual(1, code)
        self.assertIn("not for the present plan", out + err)
        self.assertEqual(0, self.versions("guided-cluster"))

    def test_off_a_terminal_every_missing_option_is_named(self) -> None:
        with patch("forgecommand.cluster_endpoint_cli._at_a_terminal", lambda: False):
            code, out, err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", "--access", "in-cluster", "--namespace", "example-namespace")
        self.assertEqual(1, code)
        for flag in ("--image", "--architecture", "--controller-port", "--isolation", "--endpoint-address", "--certificate"):
            self.assertIn(flag, out + err)
        self.assertNotIn("--server", out + err)
        self.assertEqual(0, self.versions("guided-cluster"))

    def test_at_a_terminal_missing_values_are_asked(self) -> None:
        flags = self.flags()
        index = flags.index("--namespace")
        del flags[index:index + 2]
        with patch("forgecommand.cluster_endpoint_cli._at_a_terminal", lambda: True), patch("forgecommand.cluster_endpoint_cli._ask", lambda question: "asked-namespace"):
            code, out, err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", *flags)
        self.assertEqual(4, code, out + err)
        self.assertIn("asked-namespace", out)

    def test_config_and_options_cannot_be_mixed(self) -> None:
        code, out, err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", "--config", str(self.ca), "--namespace", "x")
        self.assertEqual(1, code)
        self.assertIn("cannot be combined", out + err)

    def test_a_bad_value_is_refused_at_plan_in_the_configuration_words(self) -> None:
        flags = self.flags()
        flags[flags.index("--canary") + 1] = "not-an-address:443"
        code, out, err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", *flags)
        self.assertEqual(1, code)
        self.assertIn("canary", out + err)
        self.assertNotIn("digest", out)


    def test_an_id_already_taken_is_refused_at_plan_not_only_at_confirm(self) -> None:
        self.add()
        code, out, err = self.cli("cluster", "add", "--cluster-id", "guided-cluster", *self.flags())
        self.assertEqual(1, code, out + err)
        self.assertIn("already exists", out + err)
        self.assertIn("guided-cluster-2", out + err)
        self.assertNotIn("digest", out)
        self.assertEqual(1, self.versions("guided-cluster"))


class GuidedChangeTests(GuidedWorld):
    def test_one_setting_changes_and_everything_else_carries_forward(self) -> None:
        self.add()
        old = self.stored("guided-cluster")
        args = ["cluster", "change", "--cluster-id", "guided-cluster", "--start-window-seconds", "400"]
        code, out, err = self.cli(*args)
        self.assertEqual(4, code, out + err)
        plan = json.loads(out)
        self.assertEqual(old["version"], plan["based_on_version"])
        self.assertNotIn("BEGIN CERTIFICATE", out)
        self.assertEqual(old["version"], self.stored("guided-cluster")["version"])
        code, out, err = self.cli(*args, "--confirm", plan["digest"])
        self.assertEqual(0, code, out + err)
        new = self.stored("guided-cluster")
        self.assertEqual(old["version"] + 1, new["version"])
        self.assertEqual(400, new["start_window_seconds"])
        for key in set(old) - {"version", "start_window_seconds"}:
            self.assertEqual(old[key], new[key], key)
        self.assertIn("BEGIN CERTIFICATE", new["access"]["ca_certificate_pem"])

    def test_nothing_different_is_refused(self) -> None:
        self.add()
        code, out, err = self.cli("cluster", "change", "--cluster-id", "guided-cluster", "--start-window-seconds", "300")
        self.assertEqual(1, code)
        self.assertIn("already has", out + err)

    def test_no_setting_named_is_refused(self) -> None:
        self.add()
        code, out, err = self.cli("cluster", "change", "--cluster-id", "guided-cluster")
        self.assertEqual(1, code)
        self.assertIn("No setting", out + err)

    def test_stale_digest_after_another_change_is_refused(self) -> None:
        self.add()
        args = ["cluster", "change", "--cluster-id", "guided-cluster", "--start-window-seconds", "400"]
        digest = json.loads(self.cli(*args)[1])["digest"]
        other = ["cluster", "change", "--cluster-id", "guided-cluster", "--tmp-size", "128Mi"]
        self.assertEqual(0, self.cli(*other, "--confirm", json.loads(self.cli(*other)[1])["digest"])[0])
        code, out, err = self.cli(*args, "--confirm", digest)
        self.assertEqual(1, code)
        self.assertIn("not for the present plan", out + err)


    def test_the_pods_reach_statement_can_be_set_and_taken_back(self) -> None:
        self.add()
        self.assertNotIn("pods_reach_listener_unchanged", self.stored("guided-cluster"))
        for flag, expected in (("--pods-reach-listener-unchanged", True), ("--no-pods-reach-listener-unchanged", None)):
            args = ["cluster", "change", "--cluster-id", "guided-cluster", flag]
            code, out, err = self.cli(*args)
            self.assertEqual(4, code, out + err)
            code, out, err = self.cli(*args, "--confirm", json.loads(out)["digest"])
            self.assertEqual(0, code, out + err)
            self.assertEqual(expected, self.stored("guided-cluster").get("pods_reach_listener_unchanged"), flag)
        code, out, err = self.cli("cluster", "change", "--cluster-id", "guided-cluster", "--no-pods-reach-listener-unchanged")
        self.assertEqual(1, code, out + err)
        self.assertIn("already has", out + err)

    def test_the_no_form_cannot_be_mixed_with_config(self) -> None:
        code, out, err = self.cli("cluster", "change", "--cluster-id", "guided-cluster", "--config", str(self.ca), "--no-pods-reach-listener-unchanged")
        self.assertEqual(1, code)
        self.assertIn("cannot be combined", out + err)

if __name__ == "__main__":
    unittest.main()
