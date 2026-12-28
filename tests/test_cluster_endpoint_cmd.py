"""`forgecommand cluster endpoint list|add|remove`: a plan and a digest first (exit 4), then a confirmed new configuration version through the same path as `cluster change`."""
from __future__ import annotations

import datetime
import ipaddress
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from forgecommand.kube_config import EXAMPLE, MAX_ENDPOINTS
from tests import fast_fixtures
from tests.test_account_cli import CliWorld

IMAGE = "registry.example.test/forgecommand-worker@sha256:" + "a" * 64
STATEMENT = "I accept unencrypted traffic to this server on my own network"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def make_pem(ip: str = "10.0.0.31") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example model")])
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False).sign(key, hashes.SHA256()))
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class EndpointWorld(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.directory = Path(tempfile.mkdtemp(prefix="cluster-endpoint-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        body = json.loads(json.dumps(EXAMPLE))
        body.update({"image": IMAGE, "pods_reach_listener_unchanged": True})
        path = self.directory / "cluster.json"
        path.write_text(json.dumps(body))
        code, out, err = self.cli("cluster", "add", "--cluster-id", "example-cluster", "--config", str(path))
        self.assertEqual(0, code, out + err)

    def stored(self) -> dict:
        rows = self.db.query("SELECT version,config_json FROM cluster_configs WHERE cluster_id=? ORDER BY version DESC LIMIT 1", ("example-cluster",))
        return {"version": rows[0]["version"], **json.loads(rows[0]["config_json"])}

    def versions(self) -> int:
        return self.db.query("SELECT COUNT(*) FROM cluster_configs WHERE cluster_id=?", ("example-cluster",))[0][0]

    def args(self, verb: str, *extra: str, name: str = "model-server-1") -> list[str]:
        base = ["cluster", "endpoint", verb, "--cluster-id", "example-cluster", "--name", name]
        if verb == "add":
            base += ["--address", "10.0.0.31", "--port", "8001", "--model-identity", "example-provider/example-model", "--served-model-id", "example-model"]
        return base + list(extra)

    def plan_then_confirm(self, verb: str, *extra: str, name: str = "model-server-1") -> tuple[int, str, str]:
        code, out, err = self.cli(*self.args(verb, *extra, name=name), "--plan")
        self.assertEqual(4, code, out + err)
        digest = json.loads(out)["digest"]
        return self.cli(*self.args(verb, *extra, name=name), "--confirm", digest)


class EndpointTests(EndpointWorld):
    def test_list_shows_each_endpoint_and_how_it_is_reached(self) -> None:
        code, out, _err = self.cli("cluster", "endpoint", "list", "--cluster-id", "example-cluster")
        self.assertEqual(0, code)
        listing = json.loads(out)
        self.assertEqual([("example-model", "plain http")], [(item["name"], item["transport"]) for item in listing["endpoints"]])

    def test_plan_exits_4_and_writes_nothing_then_confirm_stores_one_new_version(self) -> None:
        before = self.versions()
        code, out, _err = self.cli(*self.args("add", "--plain-http-statement", STATEMENT), "--plan")
        self.assertEqual(4, code)
        self.assertEqual(before, self.versions())
        self.assertIn("Nothing was changed", out)
        code, out, err = self.plan_then_confirm("add", "--plain-http-statement", STATEMENT)
        self.assertEqual(0, code, out + err)
        self.assertEqual(before + 1, self.versions())
        stored = self.stored()
        self.assertEqual(["example-model", "model-server-1"], [item["name"] for item in stored["model_endpoints"]])
        self.assertTrue(stored["insecure_network"])

    def test_no_other_key_is_touched(self) -> None:
        old = self.stored()
        code, out, err = self.plan_then_confirm("add", "--plain-http-statement", STATEMENT)
        self.assertEqual(0, code, out + err)
        new = self.stored()
        for key in set(old) - {"version", "model_endpoints", "insecure_network"}:
            self.assertEqual(old[key], new[key], key)
        self.assertEqual(old["model_endpoints"][0], new["model_endpoints"][0])
        self.assertTrue(new["pods_reach_listener_unchanged"])

    def test_a_stale_digest_is_refused_and_nothing_is_written(self) -> None:
        code, out, _err = self.cli(*self.args("add", "--plain-http-statement", STATEMENT), "--plan")
        digest = json.loads(out)["digest"]
        changed = self.stored()
        changed.pop("version")
        changed["start_window_seconds"] = 400
        path = self.directory / "changed.json"
        path.write_text(json.dumps(changed))
        self.assertEqual(0, self.cli("cluster", "change", "--cluster-id", "example-cluster", "--config", str(path))[0])
        before = self.versions()
        code, out, err = self.cli(*self.args("add", "--plain-http-statement", STATEMENT), "--confirm", digest)
        self.assertEqual(1, code)
        self.assertIn("not for the present plan", out + err)
        self.assertEqual(before, self.versions())

    def test_a_wrong_digest_is_refused(self) -> None:
        code, out, err = self.cli(*self.args("add", "--plain-http-statement", STATEMENT), "--confirm", "0" * 64)
        self.assertEqual(1, code)
        self.assertIn("not for the present plan", out + err)
        self.assertEqual(1, self.versions())

    def test_plain_http_is_refused_without_a_statement(self) -> None:
        with patch("forgecommand.cluster_endpoint_cli._at_a_terminal", lambda: False):
            code, out, err = self.cli(*self.args("add"), "--plan")
        self.assertEqual(1, code)
        self.assertIn("--certificate", out + err)
        with patch("forgecommand.cluster_endpoint_cli._at_a_terminal", lambda: False):
            code, out, err = self.cli("cluster", "endpoint", "add", "--cluster-id", "example-cluster", "--address", "10.0.0.31", "--port", "8001", "--model-identity", "x", "--served-model-id", "y",
                                      "--name", "m", "--plain-http-statement", "   ", "--plan")
        self.assertEqual(1, code)
        self.assertIn("needs your written statement", out + err)

    def test_no_terminal_names_every_missing_flag(self) -> None:
        with patch("forgecommand.cluster_endpoint_cli._at_a_terminal", lambda: False):
            code, out, err = self.cli("cluster", "endpoint", "add", "--cluster-id", "example-cluster")
        self.assertEqual(1, code)
        for flag in ("--name", "--address", "--port", "--model-identity", "--served-model-id", "--certificate"):
            self.assertIn(flag, out + err)

    def test_at_a_terminal_each_missing_value_is_asked(self) -> None:
        answers = iter(["model-server-1", "10.0.0.31", "8001", "example-provider/example-model", "example-model", "", STATEMENT])
        with patch("forgecommand.cluster_endpoint_cli._at_a_terminal", lambda: True), patch("forgecommand.cluster_endpoint_cli._ask", lambda question: next(answers)):
            code, out, err = self.cli("cluster", "endpoint", "add", "--cluster-id", "example-cluster", "--plan")
        self.assertEqual(4, code, out + err)

    def test_a_certificate_is_pinned_and_all_tls_makes_insecure_network_false(self) -> None:
        pem = make_pem()
        path = self.directory / "server.pem"
        path.write_text(pem)
        code, out, err = self.plan_then_confirm("add", "--certificate", str(path))
        self.assertEqual(0, code, out + err)
        stored = self.stored()
        added = next(item for item in stored["model_endpoints"] if item["name"] == "model-server-1")
        self.assertEqual(sorted(["pin_sha256", "certificate_pem"]), sorted(added["tls"]))
        self.assertTrue(stored["insecure_network"])   # example-model is still plain
        code, out, err = self.plan_then_confirm("remove", name="example-model")
        self.assertEqual(0, code, out + err)
        stored = self.stored()
        self.assertEqual(["model-server-1"], [item["name"] for item in stored["model_endpoints"]])
        self.assertIs(False, stored["insecure_network"])
        code, out, err = self.cli(*self.args("add", "--plain-http-statement", STATEMENT, "--port", "8002", name="model-server-2"), "--plan")
        self.assertEqual(4, code, out + err)
        self.assertTrue(json.loads(out)["insecure_network"])   # a plain endpoint flips it back to true
        self.assertIs(False, self.stored()["insecure_network"])  # the plan wrote nothing

    def test_the_last_endpoint_cannot_be_removed(self) -> None:
        code, out, err = self.cli(*self.args("remove", "--plan", name="example-model"))
        self.assertEqual(1, code)
        self.assertIn("last model endpoint", out + err)

    def test_duplicate_names_and_unknown_names_are_refused(self) -> None:
        code, out, err = self.cli(*self.args("add", "--plain-http-statement", STATEMENT, "--plan", name="example-model"))
        self.assertEqual(1, code)
        self.assertIn("already has a model endpoint", out + err)
        code, out, err = self.cli(*self.args("remove", "--plan", name="nope"))
        self.assertEqual(1, code)
        self.assertIn("no model endpoint called nope", out + err)

    def test_too_many_endpoints_are_refused(self) -> None:
        stored = self.stored()
        stored.pop("version")
        stored["model_endpoints"] = [{**stored["model_endpoints"][0], "name": f"m{index}", "port": 8000 + index} for index in range(MAX_ENDPOINTS)]
        path = self.directory / "full.json"
        path.write_text(json.dumps(stored))
        self.assertEqual(0, self.cli("cluster", "change", "--cluster-id", "example-cluster", "--config", str(path))[0])
        code, out, err = self.cli(*self.args("add", "--plain-http-statement", STATEMENT, "--plan"))
        self.assertEqual(1, code)
        self.assertIn(f"{MAX_ENDPOINTS} model endpoints", out + err)


if __name__ == "__main__":
    unittest.main()
