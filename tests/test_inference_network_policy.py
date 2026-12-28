"""Stage 15b Part E: declared private inference endpoints (D-021).

The matrix: loopback default unchanged, declared IP/CIDR/DNS allowed, undeclared/public/credentialed refused, plain HTTP without
acknowledgement refused, a DNS answer outside the policy refused (connect to the checked address), activation demands
LAN_HTTP_DATA_BOUNDARY, and doctor reports the policy in words.
"""
import copy
import http.server
import json
import socket
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand import __version__
from forgecommand import inference_policy
from forgecommand.config import Settings, require_allowed_inference_url
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import Database
from forgecommand.doctor import run_doctor
from forgecommand.environment_contracts import FleetManifest
from forgecommand.errors import ConfigurationError, PolicyBlocked
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.inference_policy import (
    CheckedHTTPConnection, InferenceNetworkPolicy, InferenceTargetRefused, checked_addresses, connect_checked,
)
from forgecommand.network import endpoint_healthy
from forgecommand.qualification_run import QualificationRefusal, default_http, draft_fleet_manifest
from forgecommand.runtime.acp import OMPACPLaunch, write_omp_acp_configuration
from forgecommand.runtime.herdr import HerdrSnapshot
from forgecommand.runtime.inference_relay import BridgeError, InferenceForwarder
from tests import fast_fixtures
from tests import test_config, test_operator_api
from tests import test_setup_endpoint_pinning as pinning

ACK = "a" * 64
DIGEST = "b" * 64


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def policy_body(**changes):
    body = {"private_targets": ["10.42.0.0/16", "192.168.100.32", "models.example.svc"], "allow_plain_http": True, "acknowledgement": ACK,
            "insecure_network": True}
    body.update(changes)
    return body


def pre_h05_body(**changes):
    """A controller.json policy as written before h05b1: the acknowledgement alone, no insecure_network."""
    body = policy_body(**changes)
    del body["insecure_network"]
    return body


def make_policy(**changes):
    return InferenceNetworkPolicy.from_body(policy_body(**changes))


def endpoint_entry(url, endpoint_id="private-model"):
    return {
        "endpoint_id": endpoint_id, "url": url, "harness": "openai-compatible", "model_identity": "vendor/model", "served_model_id": "model",
        "model_roles": ["complex"], "context_capacity": 8192, "slots": 1, "capability_tier": "terra", "cost_rank": 1, "max_risk": "HIGH", "optional": False,
        "supports_developer_role": True, "supports_multiple_system_messages": True, "max_output_tokens": 1024,
        "provider": "vendor", "build": "build-1", "catalog_digest": DIGEST, "config_digest": DIGEST, "harness_digest": DIGEST, "resource_profile": "local",
    }


class ConfigCase(unittest.TestCase):
    """Write controller.json variants with the same helper the configuration tests use."""

    def settings(self, overrides):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            test_config.SettingsTests.write_config(None, root, overrides)
            return Settings.from_root(root)

    def private_settings(self, url="http://10.42.1.5:8000", policy=None, **extra):
        overrides = {
            "inference_primary_endpoint_id": "private-model", "inference_primary_url": url, "inference_utility_enabled": False,
            "inference_endpoints": {"schema_version": "1.2", "endpoints": [endpoint_entry(url)]},
            **extra,
        }
        if policy is not None:
            overrides["inference_network_policy"] = policy
        return self.settings(overrides)


class EndpointUrlsTests(ConfigCase):
    def test_the_settings_hand_over_the_endpoint_map_the_grant_check_reads(self) -> None:
        loaded = self.private_settings("http://10.42.1.5:8000", policy_body())
        self.assertEqual({endpoint.endpoint_id: endpoint.url for endpoint in loaded.inference_endpoints}, loaded.endpoint_urls())
        self.assertEqual("http://10.42.1.5:8000", loaded.endpoint_urls()["private-model"])
        self.assertNotIn("endpoint_urls", loaded.network_policy_options())


class PolicyParsingTests(unittest.TestCase):
    def test_valid_policy_round_trips_and_describes_itself_in_words(self):
        policy = make_policy()
        self.assertEqual(("10.42.0.0/16", "192.168.100.32", "models.example.svc"), policy.targets)
        self.assertEqual(policy_body(), policy.to_body())
        words = policy.describe()
        self.assertIn("10.42.0.0/16", words)
        self.assertIn("unencrypted", words)
        self.assertIn("models.example.svc", words)

    def test_link_local_cgnat_and_unique_local_are_accepted(self):
        policy = make_policy(private_targets=["169.254.10.0/24", "100.64.0.0/10", "fd00::/8", "fe80::/10", "172.16.0.0/12"])
        self.assertTrue(policy.allows_address("100.100.1.1"))
        self.assertTrue(policy.allows_address("fd12::1"))

    def test_public_wide_and_malformed_targets_are_refused(self):
        for target in ("0.0.0.0/0", "::/0", "8.8.8.8", "1.2.3.0/24", "11.0.0.0/8", "10.0.0.0/7", "172.32.0.0/16", "100.0.0.0/8", "2001:db8::/32",
                       "10.42.0.1/16", "10.42", "999.1.1.1", "http://10.42.0.1", "10.42.0.1:8000", "bad host", "", "user@models.example.svc",
                       "localhost", "127.0.0.1", "127.0.0.0/8", "169.254.0.0/15", "::ffff:10.0.0.1"):
            with self.subTest(target=target), self.assertRaises(ConfigurationError):
                make_policy(private_targets=[target])

    def test_shape_errors_are_plain_and_unknown_fields_refused(self):
        for body in ({}, [], None, "10.0.0.1", {"private_targets": []}, {"private_targets": "10.0.0.1"}, {"private_targets": [7]},
                     policy_body(extra=True), policy_body(allow_plain_http="yes"), policy_body(acknowledgement="short"),
                     policy_body(acknowledgement="A" * 64), policy_body(acknowledgement=7), {"allow_plain_http": True},
                     policy_body(insecure_network="yes"), policy_body(insecure_network=1), policy_body(insecure_network=None)):
            with self.subTest(body=body), self.assertRaises(ConfigurationError):
                InferenceNetworkPolicy.from_body(body)

    def test_matching_is_exact(self):
        policy = make_policy()
        for host, expected in (("10.42.9.9", True), ("192.168.100.32", True), ("192.168.100.33", False), ("10.43.0.1", False), ("models.example.svc", True),
                               ("MODELS.EXAMPLE.SVC", True), ("other.example.svc", False), ("10.42.0.1%eth0", False), ("::ffff:10.42.0.1", True),
                               ("2130706433", False), ("", False)):
            with self.subTest(host=host):
                self.assertIs(expected, policy.declares_host(host))


class SettingsMatrixTests(ConfigCase):
    def test_absent_policy_keeps_loopback_only_and_the_old_message(self):
        self.assertIsNone(self.settings({}).inference_network_policy)
        self.assertEqual({}, self.settings({}).network_policy_options())
        for url in ("http://10.42.1.5:8000", "http://192.168.100.32:8000", "http://models.example.svc:8000", "https://127.0.0.1:8001", "http://198.51.100.7:80"):
            with self.subTest(url=url), self.assertRaisesRegex(ConfigurationError, "loopback HTTP"):
                self.settings({"inference_primary_url": url})
        with self.assertRaisesRegex(ConfigurationError, "loopback HTTP"):
            self.private_settings()

    def test_policy_with_loopback_urls_changes_nothing(self):
        settings = self.settings({"inference_network_policy": policy_body()})
        self.assertEqual("http://127.0.0.1:8000", settings.inference_primary_url)
        self.assertEqual(make_policy(), settings.inference_network_policy)
        self.assertEqual({"policy": make_policy()}, settings.network_policy_options())

    def test_declared_ip_cidr_and_dns_endpoints_are_allowed(self):
        for url in ("http://10.42.1.5:8000", "http://192.168.100.32:8000", "http://models.example.svc:8000", "http://MODELS.example.svc:8000/v1"):
            with self.subTest(url=url):
                settings = self.private_settings(url, policy_body())
                self.assertEqual(url, settings.endpoint("private-model").url)

    def test_undeclared_public_and_credentialed_urls_are_refused(self):
        cases = {
            "undeclared private ip": ("http://10.43.0.1:8000", "not declared"),
            "undeclared name": ("http://other.example.svc:8000", "not declared"),
            "public ip": ("http://203.0.113.9:8000", "not declared"),
            "https": ("https://10.42.1.5:8000", "HTTPS"),
            "credentials": ("http://user:pw@10.42.1.5:8000", "embed credentials"),
            "token only": ("http://token@10.42.1.5:8000", "embed credentials"),
            "userinfo hides host": ("http://10.42.1.5@203.0.113.9:8000", "not declared|embed credentials"),
        }
        for label, (url, message) in cases.items():
            with self.subTest(label), self.assertRaisesRegex(ConfigurationError, message):
                self.private_settings(url, policy_body())

    def test_plain_http_without_the_full_authorization_loads_disabled(self):
        # h05b1: the file still loads; the endpoint is kept but disabled, and Settings says which and why.
        for policy in (policy_body(allow_plain_http=False), {"private_targets": ["10.42.0.0/16"], "allow_plain_http": True},
                       {"private_targets": ["10.42.0.0/16"]}, policy_body(allow_plain_http=False, acknowledgement=None),
                       policy_body(acknowledgement=None), policy_body(allow_plain_http=False, insecure_network=False)):
            with self.subTest(policy=policy):
                settings = self.private_settings("http://10.42.1.5:8000", policy)
                self.assertEqual(["private-model", "inference_primary_url"], sorted((name for name, _ in settings.disabled_endpoints), reverse=True))
                self.assertEqual("http://10.42.1.5:8000", settings.endpoint("private-model").url)
                self.assertFalse(settings.inference_network_policy.plain_http_acknowledged)

    def test_malformed_policy_stops_loading(self):
        for bad in (None, {}, [], "x", policy_body(private_targets=["0.0.0.0/0"])):
            with self.subTest(bad=bad), self.assertRaises(ConfigurationError):
                self.settings({"inference_network_policy": bad})

    def test_utility_url_and_schema_one_path_are_checked_too(self):
        settings = self.settings({"inference_network_policy": policy_body(), "inference_primary_url": "http://10.42.1.5:8000",
                                  "inference_utility_url": "http://192.168.100.32:1343"})
        self.assertEqual("http://10.42.1.5:8000", settings.endpoint(settings.inference_primary_endpoint_id).url)
        with self.assertRaisesRegex(ConfigurationError, "not declared"):
            self.settings({"inference_network_policy": policy_body(), "inference_utility_url": "http://10.99.0.1:1343"})

    def test_static_check_function_directly(self):
        policy = make_policy()
        require_allowed_inference_url("http://127.0.0.1:1", policy, "x")
        require_allowed_inference_url("http://10.42.0.2:1", policy, "x")
        with self.assertRaisesRegex(ConfigurationError, "x must be loopback HTTP"):
            require_allowed_inference_url("http://10.42.0.2:1", None, "x")
        with self.assertRaisesRegex(ConfigurationError, "non-empty"):
            require_allowed_inference_url("  ", policy, "x")


class FakeResolver:
    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, host, port):
        self.calls.append((host, port))
        return list(self.answers)


class ConnectTimeTests(unittest.TestCase):
    """E4: every outbound connection re-checks the target and connects to the checked address."""

    def test_every_resolved_address_must_be_declared(self):
        policy = make_policy()
        self.assertEqual(["10.42.0.9", "10.42.0.10"], checked_addresses("models.example.svc", 8000, policy, resolver=FakeResolver(["10.42.0.9", "10.42.0.10"])))
        for answers in (["10.42.0.9", "203.0.113.9"], ["127.0.0.1"], ["10.43.0.1"], ["169.254.169.254"], [], ["::1"]):
            with self.subTest(answers=answers), self.assertRaises(InferenceTargetRefused):
                checked_addresses("models.example.svc", 8000, policy, resolver=FakeResolver(answers))

    def test_literal_and_undeclared_hosts(self):
        policy = make_policy()
        self.assertEqual(["10.42.0.9"], checked_addresses("10.42.0.9", 1, policy, resolver=FakeResolver([])))
        for host in ("10.43.0.9", "other.example.svc", "203.0.113.9"):
            with self.subTest(host=host), self.assertRaises(InferenceTargetRefused):
                checked_addresses(host, 1, policy, resolver=FakeResolver(["10.42.0.9"]))
        with self.assertRaises(InferenceTargetRefused):
            checked_addresses("10.42.0.9", 1, None)
        with self.assertRaises(InferenceTargetRefused):
            checked_addresses("10.42.0.9", 1, make_policy(allow_plain_http=False))

    def test_connection_goes_to_the_checked_address_not_the_name(self):
        seen = []
        resolver = FakeResolver(["10.42.0.9"])
        connect_checked("models.example.svc", 8000, make_policy(), 3.0, resolver=resolver, connector=lambda address, timeout=None: seen.append(address) or object())
        self.assertEqual([("10.42.0.9", 8000)], seen)
        self.assertEqual([("models.example.svc", 8000)], resolver.calls)  # resolved once; the name is never used to connect

    def test_rebinding_between_calls_is_caught_each_time(self):
        policy = make_policy()
        answers = [["10.42.0.9"], ["127.0.0.1"]]
        resolver = lambda host, port: answers.pop(0)  # noqa: E731
        connect_checked("models.example.svc", 1, policy, 1.0, resolver=resolver, connector=lambda *a, **k: object())
        with self.assertRaises(InferenceTargetRefused):
            connect_checked("models.example.svc", 1, policy, 1.0, resolver=resolver, connector=lambda *a, **k: self.fail("connected"))

    def test_loopback_is_always_allowed_and_unchanged(self):
        seen = []
        connect_checked("127.0.0.1", 8001, None, 2.0, connector=lambda address, timeout=None: seen.append((address, timeout)) or object())
        self.assertEqual([(("127.0.0.1", 8001), 2.0)], seen)

    def test_refusal_is_an_oserror_so_existing_handlers_fail_closed(self):
        self.assertTrue(issubclass(InferenceTargetRefused, OSError))
        self.assertTrue(issubclass(InferenceTargetRefused, ConfigurationError))

    def test_system_resolver_failure_is_a_refusal(self):
        with patch.object(inference_policy.socket, "getaddrinfo", side_effect=socket.gaierror("nope")):
            with self.assertRaisesRegex(InferenceTargetRefused, "could not be resolved"):
                checked_addresses("models.example.svc", 80, make_policy())


class ModelServer:
    """A real local HTTP server that answers /v1/models; tests redirect declared private addresses to it."""

    def __init__(self):
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer.hosts.append(self.headers.get("Host"))
                body = json.dumps({"data": [{"id": "model"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                outer.hosts.append(self.headers.get("Host"))
                body = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.hosts = []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class OutboundClientTests(unittest.TestCase):
    def setUp(self):
        self.server = ModelServer()
        self.addCleanup(self.server.close)
        self.connected = []
        real = socket.create_connection

        def redirect(address, timeout=None, *args, **kwargs):
            self.connected.append(address)
            return real(("127.0.0.1", self.server.port), timeout) if timeout is not None else real(("127.0.0.1", self.server.port))

        patcher = patch.object(inference_policy.socket, "create_connection", redirect)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.policy = make_policy()

    def test_health_probe_off_loopback_needs_the_policy_and_connects_to_the_checked_address(self):
        url = "http://models.example.svc:8000"
        with patch.object(inference_policy, "_system_resolve", return_value=["10.42.0.9"]):
            self.assertTrue(endpoint_healthy(url, expected_model_id="model", policy=self.policy))
        self.assertEqual([("10.42.0.9", 8000)], self.connected)
        self.assertEqual(["models.example.svc:8000"], self.server.hosts)  # the Host header keeps the name
        self.connected.clear()
        self.assertFalse(endpoint_healthy(url, expected_model_id="model"))  # no policy: never fetched
        self.assertEqual([], self.connected)

    def test_health_probe_refuses_a_dns_answer_outside_the_policy(self):
        with patch.object(inference_policy, "_system_resolve", return_value=["10.42.0.9", "203.0.113.9"]):
            self.assertFalse(endpoint_healthy("http://models.example.svc:8000", policy=self.policy))
        self.assertEqual([], self.connected)

    def test_health_probe_ignores_proxy_environment(self):
        with patch.dict("os.environ", {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"}):
            self.assertTrue(endpoint_healthy("http://10.42.0.9:8000", policy=self.policy))
        self.assertEqual([("10.42.0.9", 8000)], self.connected)

    def test_qualification_http_client_is_policy_checked(self):
        status, body = default_http("GET", "http://192.168.100.32:8000/v1/models", None, 3.0, self.policy)
        self.assertEqual(200, status)
        self.assertEqual([("192.168.100.32", 8000)], self.connected)
        with self.assertRaises(ConfigurationError):
            default_http("GET", "http://192.168.100.99:8000/v1/models", None, 3.0, self.policy)
        with self.assertRaisesRegex(ConfigurationError, "loopback HTTP"):
            default_http("GET", "http://192.168.100.32:8000/v1/models", None, 3.0)

    def test_checked_connection_class_directly(self):
        connection = CheckedHTTPConnection("10.42.0.9", 8000, policy=self.policy, timeout=3.0)
        try:
            connection.request("POST", "/v1/chat/completions", body=b"{}", headers={"Content-Type": "application/json"})
            self.assertEqual(200, connection.getresponse().status)
        finally:
            connection.close()
        with self.assertRaises(InferenceTargetRefused):
            CheckedHTTPConnection("10.43.0.9", 8000, policy=self.policy).connect()

    def test_structured_adapters_use_the_checked_opener_only_with_a_policy(self):
        from forgecommand.job_routes import checked_opener as _checked_opener_option
        # With no policy the adapters get the direct opener: no proxy, no redirect, no checked connect (P9-03).
        direct = _checked_opener_option(type("S", (), {"inference_network_policy": None})())
        self.assertEqual({"opener"}, set(direct))
        self.assertEqual("open", direct["opener"].__name__)
        opener = _checked_opener_option(type("S", (), {"inference_network_policy": self.policy})())["opener"]
        from urllib.request import Request
        with opener(Request("http://10.42.0.9:8000/v1/models"), timeout=3) as response:
            self.assertEqual(200, response.status)
        self.assertEqual([("10.42.0.9", 8000)], self.connected)


class RelayAndLaunchTests(unittest.TestCase):
    def test_forwarder_accepts_a_declared_target_only_with_the_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            sock = str(Path(directory) / "f.sock")
            with self.assertRaises(BridgeError):
                InferenceForwarder(socket_path=sock, upstream_host="10.42.0.9", upstream_port=8000)
            with self.assertRaises(BridgeError):
                InferenceForwarder(socket_path=sock, upstream_host="10.43.0.9", upstream_port=8000, policy=make_policy())
            with self.assertRaises(BridgeError):
                InferenceForwarder(socket_path=sock, upstream_host="127.0.0.2", upstream_port=8000, policy=make_policy())
            forwarder = InferenceForwarder(socket_path=sock, upstream_host="models.example.svc", upstream_port=8000, policy=make_policy())
            self.assertEqual(("models.example.svc", 8000), forwarder.upstream)

    def test_forwarder_rechecks_at_connect_time_and_connects_to_the_checked_address(self):
        server = ModelServer()
        self.addCleanup(server.close)
        connected = []
        real = socket.create_connection

        def redirect(address, timeout=None, *args, **kwargs):
            connected.append(address)
            return real(("127.0.0.1", server.port), timeout)

        with tempfile.TemporaryDirectory() as directory, patch.object(inference_policy.socket, "create_connection", redirect):
            sock = str(Path(directory) / "f.sock")
            forwarder = InferenceForwarder(socket_path=sock, upstream_host="models.example.svc", upstream_port=8000, policy=make_policy())
            with patch.object(inference_policy, "_system_resolve", return_value=["10.42.0.9"]):
                upstream = forwarder._connect()
                upstream.close()
            self.assertEqual([("10.42.0.9", 8000)], connected)
            with patch.object(inference_policy, "_system_resolve", return_value=["10.42.0.9", "127.0.0.1"]), self.assertRaises(OSError):
                forwarder._connect()
            self.assertEqual(1, len(connected))

    def test_loopback_forwarder_is_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            forwarder = InferenceForwarder(socket_path=str(Path(directory) / "f.sock"), upstream_host="127.0.0.1", upstream_port=8001)
            self.assertIsNone(forwarder._policy)

    def test_bridge_description_carries_the_policy_only_for_declared_targets(self):
        socket_path = Path("/tmp/fc-inf.sock")
        loopback = OMPACPLaunch.inference_bridge("http://127.0.0.1:8001", socket_path)
        self.assertEqual({"socket_path": str(socket_path), "upstream_host": "127.0.0.1", "upstream_port": 8001}, loopback)
        self.assertEqual(loopback, OMPACPLaunch.inference_bridge("http://127.0.0.1:8001", socket_path, make_policy()))
        declared = OMPACPLaunch.inference_bridge("http://models.example.svc:8000", socket_path, make_policy())
        self.assertEqual(("models.example.svc", 8000, policy_body()), (declared["upstream_host"], declared["upstream_port"], declared["network_policy"]))
        for url, policy in (("http://10.42.0.9:8000", None), ("http://10.43.0.9:8000", make_policy()), ("http://10.42.0.9", make_policy()),
                            ("http://10.42.0.9:80", make_policy()), ("https://10.42.0.9:8000", make_policy())):
            with self.subTest(url=url, policy=policy), self.assertRaises(PolicyBlocked):
                OMPACPLaunch.inference_bridge(url, socket_path, policy)

    def test_worker_configuration_names_only_the_loopback_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "config"
            common = dict(model_identity="vendor/model", supports_developer_role=True, supports_multiple_system_messages=True, context_capacity=8192,
                          max_output_tokens=1024)
            write_omp_acp_configuration(root=root, inference_url="http://10.42.0.9:8000", policy=make_policy(), **common)
            text = (root / "models.yml").read_text()
            self.assertIn("baseUrl: http://127.0.0.1:8000/v1", text)
            self.assertNotIn("10.42.0.9", text)
            for url, policy in (("http://10.42.0.9:8000", None), ("http://10.43.0.9:8000", make_policy()), ("http://10.42.0.9:80", make_policy())):
                with self.subTest(url=url), self.assertRaises(PolicyBlocked):
                    write_omp_acp_configuration(root=Path(directory) / ("c" + str(abs(hash(url + str(policy))))), inference_url=url, policy=policy, **common)

    def test_host_network_workers_never_get_a_private_target(self):
        with tempfile.TemporaryDirectory() as directory:
            omp = Path(directory) / "omp"
            omp.write_text("x")
            bwrap = Path(directory) / "bwrap"
            bwrap.write_text("x")
            with self.assertRaisesRegex(PolicyBlocked, "isolated"):
                OMPACPLaunch.build(omp_executable=omp, worktree=Path(directory), configuration_root=Path(directory), state_dir=Path(directory), model_identity="m",
                                   runtime_limit=10, read_scope=(), workspace_view=Path(directory) / "views" / "v", bwrap=str(bwrap), network="host", inference_url="http://10.42.0.9:8000", policy=make_policy())


class FleetPostureTests(ConfigCase):
    def draft(self, settings):
        return draft_fleet_manifest(settings, fleet_id="fleet-private", deployment_profile_id="profile-private", endpoint_ids=["private-model"])

    def test_default_all_loopback_draft_is_unchanged(self):
        settings = self.settings({"inference_endpoints": {"schema_version": "1.2", "endpoints": [endpoint_entry("http://127.0.0.1:8001")]},
                                  "inference_primary_endpoint_id": "private-model", "inference_utility_enabled": False})
        payload = self.draft(settings)[0]["payload"]
        self.assertEqual(("LOOPBACK", False, "LOCAL_ADMIN", None, False), (payload["network"], payload["tls"], payload["auth"],
                                                                         payload["lan_http_acknowledgement_digest"], payload["activation_policy"]["allow_lan_http"]))
        with_policy = self.private_settings("http://127.0.0.1:8001", policy_body())
        self.assertEqual(payload, self.draft(with_policy)[0]["payload"])  # a policy alone changes nothing for a loopback Fleet

    def test_declared_private_endpoint_drafts_a_private_acknowledged_fleet(self):
        envelope, notes = self.draft(self.private_settings("http://10.42.1.5:8000", policy_body()))
        payload = envelope["payload"]
        self.assertEqual(("PRIVATE", False, ACK, True), (payload["network"], payload["tls"], payload["lan_http_acknowledgement_digest"],
                                                         payload["activation_policy"]["allow_lan_http"]))
        self.assertEqual("http://10.42.1.5:8000", payload["endpoints"][0]["url"])
        self.assertTrue(any("LAN_HTTP_DATA_BOUNDARY" in note for note in notes))
        FleetManifest.from_object(envelope)

    def test_draft_without_policy_refuses_a_private_endpoint_through_the_contract(self):
        settings = self.private_settings("http://10.42.1.5:8000", policy_body())
        without = replace(settings, inference_network_policy=None)
        with self.assertRaisesRegex(QualificationRefusal, "declare the private target"):
            self.draft(without)

    def test_activation_demands_the_lan_http_data_boundary_confirmation(self):
        envelope, _ = self.draft(self.private_settings("http://10.42.1.5:8000", policy_body()))
        loopback_envelope, _ = self.draft(self.settings({"inference_endpoints": {"schema_version": "1.2", "endpoints": [endpoint_entry("http://127.0.0.1:8001")]},
                                                           "inference_primary_endpoint_id": "private-model", "inference_utility_enabled": False}))
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "fleet.sqlite3")
            db.migrate()
            ledger = ContractLedger(db, audit=db.audit, controller_version=__version__, policy_version="test")
            life = FleetLifecycle(db, ledger, audit=db.audit, controller_version=__version__, policy_version="test")
            private = ledger.append_fleet(FleetManifest.from_object(envelope), actor="tester", reason="import")
            plain = ledger.append_fleet(FleetManifest.from_object(loopback_envelope), actor="tester", reason="import")
            def needed(manifest):
                plan = {"fleet_id": manifest.envelope.object_id, "manifest_digest": manifest.digest, "controller_head": None}
                with db.transaction() as connection:
                    return sorted(life._required_confirmation_types(connection, plan))

            self.assertEqual(["FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY"], needed(private))
            self.assertEqual(["FLEET_ACTIVATION"], needed(plain))

    def test_manifest_contract_refuses_unsafe_private_postures(self):
        envelope, _ = self.draft(self.private_settings("http://10.42.1.5:8000", policy_body()))

        def rebuilt(mutate):
            body = copy.deepcopy(envelope)
            mutate(body["payload"])
            from forgecommand.environment_contracts import payload_sha256
            body["payload_sha256"] = payload_sha256(body["payload"])
            return FleetManifest.from_object(body)

        rebuilt(lambda p: None)
        with self.assertRaisesRegex(ConfigurationError, "acknowledged LAN HTTP"):
            rebuilt(lambda p: p["activation_policy"].update(allow_lan_http=False))
        with self.assertRaisesRegex(ConfigurationError, "acknowledged LAN HTTP"):
            rebuilt(lambda p: p.update(lan_http_acknowledgement_digest=None))
        with self.assertRaisesRegex(ConfigurationError, "loopback endpoint must be loopback"):
            rebuilt(lambda p: p.update(network="LOOPBACK"))
        with self.assertRaisesRegex(ConfigurationError, "not a public one"):
            rebuilt(lambda p: p["endpoints"][0].update(url="http://203.0.113.9:8000"))
        with self.assertRaisesRegex(ConfigurationError, "TLS posture requires HTTPS"):
            rebuilt(lambda p: p.update(tls=True))
        rebuilt(lambda p: p["endpoints"][0].update(url="http://models.example.svc:8000"))
        rebuilt(lambda p: p["endpoints"][0].update(url="http://100.64.3.4:8000"))


class OtherClientTests(ConfigCase):
    def test_supervisor_accepts_the_policy_bearing_bridge_and_nothing_else(self):
        import os
        from forgecommand.runtime.acp_supervisor import ACPProtocolError, _load_config

        def config(forward):
            return {**{key: "x" for key in ("runner_id", "database", "token_path", "control_socket_path", "prompt", "worktree", "worker_identity", "model_identity",
                                            "omp_executable", "omp_version", "agent_tool_sha256")},
                    "launch_arguments": ["a"], "launch_environment": {}, "task_packet": {}, "inference_forward": forward}

        base = {"socket_path": "/tmp/s", "upstream_host": "models.example.svc", "upstream_port": 8000}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "c.json"
            for forward, ok in ((None, True), ({**base}, True), ({**base, "network_policy": policy_body()}, True), ({**base, "extra": 1}, False),
                                ({**base, "network_policy": policy_body(), "extra": 1}, False)):
                path.write_text(json.dumps(config(forward)))
                os.chmod(path, 0o600)
                with self.subTest(forward=forward):
                    if ok:
                        self.assertEqual(forward, _load_config(path)["inference_forward"])
                    else:
                        with self.assertRaises(ACPProtocolError):
                            _load_config(path)

    def test_endpoint_catalog_targets_must_be_ip_literals(self):
        from forgecommand.endpoints import _selected_endpoint
        from forgecommand.errors import ConductorError
        manifest = type("M", (), {"envelope": type("E", (), {"payload": {"endpoints": [{"endpoint_id": "e", "target": "http://models.example.svc:8000"}]}})()})()
        with self.assertRaisesRegex(ConductorError, "IP address"):
            _selected_endpoint(manifest, "e", private_cidrs=("10.0.0.0/8",))

    def test_model_change_observation_checks_the_policy_and_hands_it_to_the_fetch(self):
        from forgecommand import model_change as mc
        settings = self.private_settings("http://10.42.1.5:8000", policy_body())
        endpoint = settings.endpoint("private-model")
        calls = []

        def fetch(url, timeout, limit, **options):
            calls.append((url, options))
            return json.dumps({"data": [{"id": "model"}]}).encode()

        seams = mc.Seams(fetch=fetch)
        mc.observe(endpoint, {}, seams, policy=settings.inference_network_policy)
        self.assertEqual([("http://10.42.1.5:8000/v1/models", {"policy": settings.inference_network_policy})], calls)
        calls.clear()
        observation = mc.observe(endpoint, {}, seams)  # no policy: refused before any fetch
        self.assertEqual([], calls)
        self.assertIsNone(observation.identity)
        calls.clear()
        loopback = replace(endpoint, url="http://127.0.0.1:8001")
        mc.observe(loopback, {}, seams, policy=settings.inference_network_policy)
        self.assertEqual([("http://127.0.0.1:8001/v1/models", {})], calls)  # loopback keeps the unchanged call


class QualificationPostureTests(ConfigCase):
    def test_posture_is_recorded_only_off_loopback_and_must_match_the_manifest(self):
        from forgecommand.qualification_run import _network_posture
        settings = self.private_settings("http://10.42.1.5:8000", policy_body())
        endpoint = settings.endpoint("private-model")
        private = FleetManifest.from_object(draft_fleet_manifest(settings, fleet_id="fleet-private", deployment_profile_id="p", endpoint_ids=["private-model"])[0])
        posture = _network_posture(settings, endpoint, private)
        self.assertEqual(("PRIVATE", True, ACK, "plain-http"), (posture["network"], posture["allow_lan_http"], posture["lan_http_acknowledgement_digest"], posture["transport"]))
        self.assertNotIn("mismatch", posture)
        self.assertIn("10.42.0.0/16", posture["policy_in_words"])
        other = replace(settings, inference_network_policy=make_policy(acknowledgement="c" * 64))
        self.assertIn("acknowledgment", _network_posture(other, endpoint, private)["mismatch"])
        loopback_settings = self.settings({"inference_endpoints": {"schema_version": "1.2", "endpoints": [endpoint_entry("http://127.0.0.1:8001")]},
                                           "inference_primary_endpoint_id": "private-model", "inference_utility_enabled": False})
        loopback_manifest = FleetManifest.from_object(draft_fleet_manifest(loopback_settings, fleet_id="fleet-lo", deployment_profile_id="p", endpoint_ids=["private-model"])[0])
        self.assertIsNone(_network_posture(loopback_settings, loopback_settings.endpoint("private-model"), loopback_manifest))
        self.assertIn("LOOPBACK", _network_posture(settings, endpoint, loopback_manifest)["mismatch"])


class DoctorTests(unittest.TestCase):
    def setUp(self):
        test_operator_api.OperatorAPITests.setUp(self)
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=())

    def tearDown(self):
        self.temp.cleanup()

    def report(self, settings):
        self.controller.settings = settings
        with patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "ok")), patch("forgecommand.doctor.shutil.which", return_value="/usr/bin/omp"), \
                patch("forgecommand.doctor.endpoint_healthy", return_value=True):
            return next(check for check in run_doctor(self.controller)["checks"] if check["check_id"] == "inference.network_policy")

    def test_absent_policy_reports_loopback_only(self):
        check = self.report(self.controller.settings)
        self.assertEqual("HEALTHY", check["status"])
        self.assertIn("limited to loopback", check["reason"])
        self.assertIsNone(check["evidence"]["policy"])

    def test_policy_with_only_loopback_endpoints_is_healthy_and_explained(self):
        check = self.report(replace(self.controller.settings, inference_network_policy=make_policy()))
        self.assertEqual("HEALTHY", check["status"])
        self.assertIn("10.42.0.0/16", check["reason"])

    def test_plain_http_leaving_loopback_is_degraded_in_words(self):
        settings = self.controller.settings
        moved = replace(settings.inference_endpoints[0], url="http://10.42.1.5:8000")
        check = self.report(replace(settings, inference_network_policy=make_policy(), inference_endpoints=(moved, *settings.inference_endpoints[1:])))
        self.assertEqual("DEGRADED", check["status"])
        self.assertIn("unencrypted", check["reason"])
        self.assertIn(moved.endpoint_id, check["reason"])
        self.assertIsNotNone(check["remediation"])

    def moved(self, url, **policy):
        settings = self.controller.settings
        endpoint = replace(settings.inference_endpoints[0], url=url)
        return replace(settings, inference_network_policy=make_policy(**policy), inference_endpoints=(endpoint, *settings.inference_endpoints[1:])), endpoint

    def test_plain_http_under_insecure_network_is_degraded_and_says_unauthenticated(self):
        settings, endpoint = self.moved("http://10.42.1.5:8000")
        check = self.report(settings)
        self.assertEqual("DEGRADED", check["status"])
        self.assertIn("unauthenticated", check["reason"])
        self.assertEqual([endpoint.endpoint_id], check["evidence"]["insecure_endpoints"])

    def test_off_host_https_with_a_tls_entry_is_ok(self):
        tls = [{"address": "10.42.1.5", "port": 8443, "mode": "machine", "machine_id": "model-host"}]
        settings, endpoint = self.moved("https://10.42.1.5:8443", tls=tls, allow_plain_http=False, acknowledgement=None, insecure_network=False)
        check = self.report(settings)
        self.assertEqual("HEALTHY", check["status"], check)
        self.assertEqual([endpoint.endpoint_id], check["evidence"]["verified_tls_endpoints"])
        self.assertEqual([], check["evidence"]["insecure_endpoints"])

    def pinned(self, leaf, *, write=True):
        """An off-host https endpoint pinned to ``leaf``; the pin file goes in the controller's trust folder unless ``write`` is false."""
        tls = [{"address": "10.42.1.5", "port": 8443, "mode": "pinned", "pin_sha256": leaf.digest}]
        settings, endpoint = self.moved("https://10.42.1.5:8443", tls=tls, allow_plain_http=False, acknowledgement=None, insecure_network=False)
        folder = Path(settings.database).parent / "inference-trust"
        folder.mkdir(parents=True, exist_ok=True)
        if write:
            (folder / f"{leaf.digest}.pem").write_bytes(leaf.pem)
        return settings, endpoint, folder / f"{leaf.digest}.pem"

    def assert_replace_pin(self, check, endpoint, leaf, state):
        self.assertEqual("DEGRADED", check["status"], check)
        self.assertIn(endpoint.endpoint_id, check["reason"])
        self.assertIn(f"pin:{leaf.digest}", check["reason"])
        self.assertIn(f"certificates replace pin:{leaf.digest} --plan", check["remediation"])
        self.assertEqual([{"endpoint": endpoint.endpoint_id, "certificate": f"pin:{leaf.digest}", "state": state}], check["evidence"]["trust_problems"])
        self.assertEqual([], check["evidence"]["verified_tls_endpoints"])

    def test_a_pinned_https_endpoint_with_a_valid_pin_is_healthy(self):
        leaf = pinning.make_leaf("model-server")
        settings, endpoint, _path = self.pinned(leaf)
        check = self.report(settings)
        self.assertEqual("HEALTHY", check["status"], check)
        self.assertEqual([endpoint.endpoint_id], check["evidence"]["verified_tls_endpoints"])
        self.assertEqual([], check["evidence"]["trust_problems"])

    def test_an_expired_pin_is_degraded_naming_the_certificate_and_the_replace_command(self):
        leaf = pinning.make_leaf("model-server", expired=True)
        settings, endpoint, _path = self.pinned(leaf)
        check = self.report(settings)
        self.assert_replace_pin(check, endpoint, leaf, "EXPIRED")
        self.assertIn("expired", check["reason"])

    def test_a_missing_pin_file_is_degraded_naming_the_certificate_and_the_replace_command(self):
        leaf = pinning.make_leaf("model-server")
        settings, endpoint, _path = self.pinned(leaf, write=False)
        check = self.report(settings)
        self.assert_replace_pin(check, endpoint, leaf, "MISSING")
        self.assertIn("missing", check["reason"])

    def test_a_symlinked_pin_file_is_degraded_and_doctor_writes_nothing(self):
        leaf = pinning.make_leaf("model-server")
        settings, endpoint, path = self.pinned(leaf, write=False)
        target = path.with_name("elsewhere.txt")
        target.write_bytes(leaf.pem)
        path.symlink_to(target)

        def files():
            return sorted(str(item) for item in path.parent.parent.rglob("*") if "controller.sqlite3" not in item.name)
        before = files()
        check = self.report(settings)
        self.assert_replace_pin(check, endpoint, leaf, "UNREADABLE")
        self.assertIn("unreadable", check["reason"])
        self.assertEqual(before, files())

    def test_trust_files_that_cannot_be_listed_are_degraded_never_healthy_or_a_crash(self):
        leaf = pinning.make_leaf("model-server")
        settings, endpoint, _path = self.pinned(leaf)
        with patch("forgecommand.certificates_cli.list_certificates", side_effect=OSError("boom")):
            check = self.report(settings)
        self.assertEqual("DEGRADED", check["status"], check)
        self.assertIn("trust files could not be read", check["reason"])
        self.assertEqual(endpoint.endpoint_id, check["evidence"]["trust_problems"][0]["endpoint"])

    def test_absent_policy_still_names_a_refused_or_remote_server(self):
        settings = self.controller.settings
        remote = replace(settings.inference_endpoints[0], endpoint_id="remote-1", url="http://10.42.1.9:8000")
        check = self.report(replace(settings, inference_endpoints=(*settings.inference_endpoints, remote)))
        self.assertEqual("DEGRADED", check["status"])
        self.assertEqual(["remote-1"], check["evidence"]["disabled_endpoint_names"])
        self.assertEqual(["remote-1"], [row["name"] for row in check["evidence"]["disabled_endpoints"]])
        self.assertIn("remote-1", check["reason"])
        check = self.report(replace(settings, disabled_endpoints=(("inference_primary_url", "must be loopback HTTP"),)))
        self.assertEqual(["inference_primary_url"], check["evidence"]["disabled_endpoint_names"])

    def test_a_kube_pod_policy_with_insecure_network_is_degraded_like_any_other(self):
        settings, _endpoint = self.moved("http://10.42.1.5:8000", insecure_network=True)
        self.assertEqual("DEGRADED", self.report(settings)["status"])

    def test_disabled_endpoints_are_named_with_both_fixes_and_a_duplicate_url_is_one_row(self):
        settings, endpoint = self.moved("http://10.42.1.5:8000", insecure_network=False)
        reason = "http://10.42.1.5:8000 needs insecure_network"
        settings = replace(settings, inference_primary_url="http://10.42.1.5:8000",
                           disabled_endpoints=(("inference_primary_url", reason), (endpoint.endpoint_id, reason), ("other-model", "http://10.42.1.6:8000 needs insecure_network")))
        settings = replace(settings, inference_endpoints=(*settings.inference_endpoints, replace(settings.inference_endpoints[0], endpoint_id="other-model", url="http://10.42.1.6:8000")))
        check = self.report(settings)
        self.assertEqual("DEGRADED", check["status"])
        names = [row["name"] for row in check["evidence"]["disabled_endpoints"]]
        self.assertEqual(["inference_primary_url", "other-model"], names)       # the primary URL and its pool endpoint are one URL: one row
        self.assertEqual(sorted(["inference_primary_url", endpoint.endpoint_id, "other-model"]), check["evidence"]["disabled_endpoint_names"])    # every name, none dropped
        self.assertIn("other-model", check["reason"])
        for text in ("--plain-http-statement", "https://", "--fingerprint"):
            self.assertIn(text, check["remediation"])



class CleartextAuthorizationTests(ConfigCase):
    """SOL-MAX H-05 h05b1: off-host plain HTTP needs allow_plain_http, the acknowledgement AND insecure_network; otherwise the endpoint is disabled, never a load refusal."""

    URL = "http://10.42.1.5:8000"

    def setUp(self):
        self.server = ModelServer()
        self.addCleanup(self.server.close)
        self.connected = []
        real = socket.create_connection

        def redirect(address, timeout=None, *args, **kwargs):
            self.connected.append(address)
            return real(("127.0.0.1", self.server.port), timeout) if timeout is not None else real(("127.0.0.1", self.server.port))

        patcher = patch.object(inference_policy.socket, "create_connection", redirect)
        patcher.start()
        self.addCleanup(patcher.stop)

    def request_through_opener(self, policy):
        from urllib.request import Request
        with inference_policy.checked_opener(policy).open(Request("http://10.42.0.9:8000/v1/models"), timeout=3) as response:
            return response.status

    def relay_connect(self, policy):
        with tempfile.TemporaryDirectory() as directory:
            forwarder = InferenceForwarder(socket_path=str(Path(directory) / "f.sock"), upstream_host="10.42.0.9", upstream_port=8000, policy=policy)
            upstream = forwarder._connect()
            upstream.close()

    def assert_nothing_sent(self):
        self.assertEqual([], self.connected)
        self.assertEqual([], self.server.hosts)

    def test_a_pre_h05_file_loads_with_both_endpoints_disabled_and_nothing_is_sent(self):
        settings = self.private_settings(self.URL, pre_h05_body())
        self.assertEqual({"private-model", "inference_primary_url"}, {name for name, _ in settings.disabled_endpoints})
        for _, reason in settings.disabled_endpoints:
            self.assertIn("plain-http-statement", reason)
            self.assertIn("https://", reason)
            self.assertIn("setup endpoint add", reason)
            self.assertIn("nothing is sent", reason)
        self.assertEqual(self.URL, settings.endpoint("private-model").url)            # kept, so Fleet references stay valid
        policy = settings.inference_network_policy
        self.assertFalse(policy.plain_http_acknowledged)
        with self.assertRaisesRegex(OSError, "plain-http-statement"):          # urllib wraps the refusal in a URLError
            self.request_through_opener(policy)
        with self.assertRaises(InferenceTargetRefused):
            connect_checked("10.42.0.9", 8000, policy, 3.0)
        with self.assertRaises(OSError):
            self.relay_connect(policy)
        with self.assertRaises(OSError):
            CheckedHTTPConnection("10.42.0.9", 8000, policy=policy, timeout=3.0).connect()
        self.assertFalse(endpoint_healthy("http://10.42.0.9:8000", expected_model_id="model", policy=policy))
        self.assert_nothing_sent()

    def test_the_same_file_with_insecure_network_loads_enabled_and_the_request_goes_through(self):
        settings = self.private_settings(self.URL, policy_body())
        self.assertEqual((), settings.disabled_endpoints)
        policy = settings.inference_network_policy
        self.assertTrue(policy.plain_http_acknowledged)
        self.assertEqual(200, self.request_through_opener(policy))
        self.relay_connect(policy)
        self.assertEqual([("10.42.0.9", 8000), ("10.42.0.9", 8000)], self.connected)

    def test_insecure_network_without_the_acknowledgement_is_still_disabled(self):
        for changes in ({"acknowledgement": None}, {"allow_plain_http": False}):
            with self.subTest(changes=changes):
                settings = self.private_settings(self.URL, policy_body(**changes))
                self.assertEqual(2, len(settings.disabled_endpoints))
                self.assertFalse(settings.inference_network_policy.plain_http_acknowledged)
                with self.assertRaisesRegex(OSError, "plain-http-statement"):
                    self.request_through_opener(settings.inference_network_policy)
        self.assert_nothing_sent()

    def test_a_non_boolean_insecure_network_is_a_load_error(self):
        for value in ("true", 1, "yes", [], None):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, "insecure_network must be true or false"):
                self.private_settings(self.URL, policy_body(insecure_network=value))

    def test_an_undeclared_host_is_still_a_load_error(self):
        for url in ("http://10.43.0.1:8000", "http://203.0.113.9:8000", "https://10.42.1.5:8443"):
            with self.subTest(url=url), self.assertRaisesRegex(ConfigurationError, "not declared|HTTPS"):
                self.private_settings(url, pre_h05_body())
        with self.assertRaisesRegex(ConfigurationError, "embed credentials"):
            self.private_settings("http://user:pw@10.42.1.5:8000", pre_h05_body())

    def test_a_picture_endpoint_is_never_disabled_it_is_a_load_refusal(self):
        entry = dict(endpoint_entry(self.URL), accepts_images=True, model_roles=["complex", "vision"])
        with self.assertRaisesRegex(ConfigurationError, "accepts_images"):
            self.settings({"inference_primary_endpoint_id": "private-model", "inference_primary_url": self.URL, "inference_utility_enabled": False,
                           "inference_endpoints": {"schema_version": "1.2", "endpoints": [entry]}, "inference_network_policy": pre_h05_body()})

    def test_https_with_a_tls_entry_needs_neither_flag(self):
        tls = {"address": "10.42.1.5", "port": 8443, "mode": "pinned", "pin_sha256": "a" * 64}
        settings = self.private_settings("https://10.42.1.5:8443/v1", {"private_targets": ["10.42.0.0/16"], "tls": [tls]})
        self.assertEqual((), settings.disabled_endpoints)
        self.assertFalse(settings.inference_network_policy.plain_http_acknowledged)

    def test_loopback_endpoints_are_never_disabled(self):
        self.assertEqual((), self.settings({"inference_network_policy": pre_h05_body()}).disabled_endpoints)
        self.assertEqual((), self.settings({}).disabled_endpoints)

    def test_adding_an_insecure_endpoint_is_still_refused_by_the_shared_check(self):
        # model_change, answer_model and qualification_run call require_allowed_inference_url without ``disabled``: every refusal raises.
        policy = InferenceNetworkPolicy.from_body(pre_h05_body())
        with self.assertRaisesRegex(ConfigurationError, "plain-http-statement"):
            require_allowed_inference_url(self.URL, policy, "inference endpoint URL")
        require_allowed_inference_url(self.URL, InferenceNetworkPolicy.from_body(policy_body()), "inference endpoint URL")
        recorded = []
        require_allowed_inference_url(self.URL, policy, "inference endpoint URL", disabled=recorded, name="x")
        self.assertEqual(["x"], [name for name, _ in recorded])
        with self.assertRaisesRegex(ConfigurationError, "not declared"):         # destination refusals raise even on the load path
            require_allowed_inference_url("http://10.43.0.1:8000", policy, "inference endpoint URL", disabled=recorded)

    def test_model_change_refuses_to_add_an_insecure_endpoint(self):
        from forgecommand.model_change import require_allowed_inference_url as model_change_check
        self.assertIs(require_allowed_inference_url, model_change_check)
        with self.assertRaisesRegex(ConfigurationError, "plain-http-statement"):
            model_change_check(self.URL, InferenceNetworkPolicy.from_body(pre_h05_body()), "inference endpoint URL")

    def test_the_cleartext_kind_is_told_apart_without_matching_text(self):
        ack_only = InferenceNetworkPolicy.from_body(pre_h05_body())
        full = make_policy()
        self.assertTrue(inference_policy.is_cleartext_refusal(ack_only, "10.42.1.5", "http", 8000))
        self.assertFalse(inference_policy.is_cleartext_refusal(full, "10.42.1.5", "http", 8000))             # allowed: no refusal at all
        for args in ((None, "10.42.1.5", "http", 8000), (ack_only, "10.42.1.5", "ftp", 8000), (ack_only, "10.43.0.1", "http", 8000),
                     (ack_only, "", "http", 8000), (ack_only, "10.42.1.5", "https", 8443)):
            with self.subTest(args=args):
                self.assertFalse(inference_policy.is_cleartext_refusal(*args))
        self.assertIsNone(inference_policy.static_host_refusal(full, "10.42.1.5", "http", 8000))
        refusal = inference_policy.static_host_refusal(ack_only, "10.42.1.5", "http", 8000)
        self.assertIn("unauthenticated", refusal)
        self.assertIn("https://", refusal)
        self.assertIn("forgecommand setup endpoint add model-server-1 --url https://10.42.1.5:8000/v1 --private-target 10.42.1.5 --fingerprint SHA256 --plan", refusal)      # P9-04: the guided command, not JSON keys
        self.assertIn("--plain-http-statement TEXT --plan", refusal)
        self.assertNotIn("insecure_network", refusal)
        self.assertNotIn("allow_plain_http", refusal)

    def test_refusals_name_the_guided_command_not_json_keys(self):
        policy = make_policy()
        undeclared = inference_policy.static_host_refusal(policy, "10.43.0.1", "https", 8443)
        self.assertIn("forgecommand setup endpoint add model-server-1 --url https://10.43.0.1:8443/v1 --private-target 10.43.0.1 --plan", undeclared)
        no_pin = inference_policy.static_host_refusal(policy, "10.42.1.5", "https", 8443)
        self.assertIn("--private-target 10.42.1.5 --fingerprint SHA256 --plan", no_pin)
        named = inference_policy.static_host_refusal(policy, "models.example.test", "https", 8443)
        self.assertIn("SERVER-IP", named)
        for text in (undeclared, no_pin, named):
            self.assertNotIn("inference_network_policy.", text)

    def test_describe_covers_none_acknowledged_and_fully_authorized(self):
        none = make_policy(allow_plain_http=False, acknowledgement=None, insecure_network=False).describe()
        half = InferenceNetworkPolicy.from_body(pre_h05_body()).describe()
        both = make_policy().describe()
        self.assertIn("not allowed", none)
        self.assertIn("insecure_network is not set", half)
        self.assertIn("disabled", half)
        self.assertIn("allowed under the written acknowledgment", both)
        self.assertNotIn("insecure_network is not set", both)

    def test_insecure_network_is_always_written_and_round_trips(self):
        for flag in (True, False):
            policy = make_policy(insecure_network=flag)
            self.assertIs(flag, policy.to_body()["insecure_network"])
            self.assertEqual(policy, InferenceNetworkPolicy.from_body(policy.to_body()))
        self.assertIs(False, InferenceNetworkPolicy.from_body(pre_h05_body()).to_body()["insecure_network"])


if __name__ == "__main__":
    unittest.main()
