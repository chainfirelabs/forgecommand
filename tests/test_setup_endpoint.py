"""``setup endpoint add | list`` (FC-41.1 slice d1): a temporary controller root, no network (the model list is a fake), no live controller."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, model_change as mc
from forgecommand.config import Settings
from forgecommand.qualification_run import draft_fleet_manifest

STATEMENT = "I accept unencrypted traffic to this server on my own network"
LAN = "192.168.50.10"
BASE_CONFIG = {
    "schema_version": "1.0", "rollout_mode": "SHADOW", "repository_registry": "config/repositories.json", "policy_profiles": "config/policies.json",
    "retry_policy": "config/retry-policy.json", "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
    "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"},
}


def seams(models: tuple[str, ...] = ("example-model",), calls: list[str] | None = None) -> mc.Seams:
    def fetch(url: str, timeout: float, limit: int, **kwargs: object) -> bytes:
        if calls is not None:
            calls.append(url)
        return json.dumps({"data": [{"id": name} for name in models]}).encode()
    return mc.Seams(fetch=fetch)


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.config = self.root / "config" / "controller.json"
        self.config.parent.mkdir(parents=True)
        self.write(BASE_CONFIG)

    def write(self, body: dict) -> None:
        self.config.write_text(json.dumps(body, indent=2) + "\n")

    def body(self) -> dict:
        return json.loads(self.config.read_text())

    def run_cli(self, *words: str, fake: mc.Seams | None = None) -> tuple[int, dict]:
        out, err = io.StringIO(), io.StringIO()
        with patch.object(mc, "default_seams", lambda: fake or seams()), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--root", str(self.root), "--json", *words])
        text = out.getvalue()
        return status, (json.loads(text) if text.strip().startswith("{") else {"raw": text})

    def add(self, endpoint_id: str, url: str, *extra: str, fake: mc.Seams | None = None) -> tuple[int, dict]:
        # The server's limits are always given (FC-46l); a test that needs other values passes its own.
        limits = [] if "--context-capacity" in extra else ["--context-capacity", "65536", "--max-output-tokens", "8192", "--developer-role", "yes"]
        return self.run_cli("setup", "endpoint", "add", endpoint_id, "--url", url, *limits, *extra, fake=fake)

    def plan_then_confirm(self, endpoint_id: str, url: str, *extra: str) -> tuple[int, dict]:
        status, plan = self.add(endpoint_id, url, *extra, "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        return self.add(endpoint_id, url, *extra, "--confirm", plan["digest"])

    def refused(self, code: str, endpoint_id: str, url: str, *extra: str) -> dict:
        before = self.config.read_bytes()
        status, result = self.add(endpoint_id, url, *extra, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        return result

    def lan(self, endpoint_id: str = "lan-model") -> None:
        status, result = self.plan_then_confirm(endpoint_id, f"http://{LAN}:8000/v1", "--private-target", LAN, "--plain-http-statement", STATEMENT)
        self.assertEqual(0, status, result)


class Accepted(World):
    def test_loopback_add_plans_then_confirms_and_the_result_loads_and_drafts(self) -> None:
        before = self.config.read_bytes()
        status, plan = self.add("model-server-1", "http://127.0.0.1:8000/v1", "--plan")
        self.assertEqual(4, status)
        self.assertEqual(before, self.config.read_bytes())          # a plan changes nothing
        self.assertNotIn("inference_network_policy", plan["changes"])
        status, done = self.add("model-server-1", "http://127.0.0.1:8000/v1", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("ADDED", done["status"])
        body = self.body()
        self.assertNotIn("inference_network_policy", body)
        entry = body["inference_endpoints"]["endpoints"][0]
        self.assertEqual("example-model", entry["served_model_id"])
        self.assertEqual("unspecified", entry["provider"])
        self.assertEqual(hashlib.sha256(b'{"model_ids":["example-model"]}').hexdigest(), entry["catalog_digest"])
        settings = Settings.from_root(self.root)
        self.assertEqual("model-server-1", settings.endpoint("model-server-1").endpoint_id)
        manifest, _notes = draft_fleet_manifest(settings, fleet_id="fleet-1", deployment_profile_id="profile-1", endpoint_ids=["model-server-1"])
        self.assertIn("model-server-1", json.dumps(manifest))
        self.assertTrue(Path(done["backup"]).read_bytes() == before)
        self.assertTrue(Path(done["record"]).is_file())
        self.assertEqual(0o600, Path(done["backup"]).stat().st_mode & 0o777)

    def test_lan_address_with_exact_target_and_statement(self) -> None:
        self.lan()
        policy = self.body()["inference_network_policy"]
        self.assertEqual({"private_targets": [LAN], "allow_plain_http": True, "acknowledgement": hashlib.sha256(STATEMENT.encode()).hexdigest(), "insecure_network": True}, policy)
        settings = Settings.from_root(self.root)
        self.assertEqual(f"http://{LAN}:8000/v1", settings.endpoint("lan-model").url)
        manifest, _notes = draft_fleet_manifest(settings, fleet_id="fleet-1", deployment_profile_id="profile-1", endpoint_ids=["lan-model"])
        self.assertIn("lan-model", json.dumps(manifest))

    def test_a_pre_h05_file_with_a_disabled_endpoint_is_repaired_by_the_command(self) -> None:
        self.lan("first")
        body = self.body()
        del body["inference_network_policy"]["insecure_network"]
        self.write(body)
        self.assertEqual("first", Settings.from_root(self.root).disabled_endpoints[0][0])
        status, plan = self.add("second", f"http://{LAN}:9000/v1", "--private-target", LAN, "--plain-http-statement", STATEMENT, "--plan")
        self.assertEqual(4, status, plan)
        self.assertIn("unauthenticated", plan["network_notice"])
        self.assertIn("insecure_network", json.dumps(plan["changes"]["inference_network_policy"]["after"]))
        status, result = self.plan_then_confirm("second", f"http://{LAN}:9000/v1", "--private-target", LAN, "--plain-http-statement", STATEMENT)
        self.assertEqual(0, status, result)
        self.assertTrue(self.body()["inference_network_policy"]["insecure_network"])
        self.assertEqual((), Settings.from_root(self.root).disabled_endpoints)

    def test_a_second_server_at_a_covered_address_does_not_add_the_target_twice(self) -> None:
        self.lan("first")
        status, result = self.plan_then_confirm("second", f"http://{LAN}:9000/v1", "--private-target", LAN, "--plain-http-statement", STATEMENT)
        self.assertEqual(0, status, result)
        self.assertEqual([LAN], self.body()["inference_network_policy"]["private_targets"])
        self.assertEqual(2, len(self.body()["inference_endpoints"]["endpoints"]))

    def test_an_existing_covering_range_is_kept_and_the_address_is_not_added(self) -> None:
        body = dict(BASE_CONFIG)
        body["inference_network_policy"] = {"private_targets": ["10.42.0.0/16"], "allow_plain_http": False}
        self.write(body)
        status, result = self.plan_then_confirm("lan-model", "http://10.42.0.5:8000/v1", "--private-target", "10.42.0.5", "--plain-http-statement", STATEMENT)
        self.assertEqual(0, status, result)
        self.assertEqual(["10.42.0.0/16"], self.body()["inference_network_policy"]["private_targets"])

    def test_list_shows_endpoints_and_policy_without_contacting_anything(self) -> None:
        status, empty = self.run_cli("setup", "endpoint", "list")
        self.assertEqual(0, status)
        self.assertEqual([], empty["endpoints"])
        calls: list[str] = []
        self.plan_then_confirm("model-server-1", "http://127.0.0.1:8000/v1")
        status, shown = self.run_cli("setup", "endpoint", "list", fake=seams(calls=calls))
        self.assertEqual(0, status)
        self.assertEqual(["model-server-1"], [row["endpoint_id"] for row in shown["endpoints"]])
        self.assertEqual("this machine", shown["endpoints"][0]["where"])
        self.assertTrue(shown["endpoints"][0]["model_identity"].startswith("unspecified/"))      # FC-46h: a machine's worker.json copies it
        self.assertEqual([], calls)


class NormalisedAddress(World):
    """FC-47e1: an address typed as .../v1/models is stored as .../v1, and the person is told."""

    def test_the_helper_rewrites_only_v1_models_and_v1_slash(self) -> None:
        from forgecommand.setup_endpoint import normalise_server_url
        said = "You typed {}; ForgeCommand will use http://192.0.2.10:8000/v1."
        for typed in ("http://192.0.2.10:8000/v1/models", "http://192.0.2.10:8000/v1/models/", "http://192.0.2.10:8000/v1/"):
            self.assertEqual(("http://192.0.2.10:8000/v1", said.format(typed)), normalise_server_url(typed))
        for same in ("http://192.0.2.10:8000/v1", "http://192.0.2.10:8000", "http://192.0.2.10:8000/", "http://192.0.2.10:8000/api/v2", "http://192.0.2.10:8000/v1/other"):
            self.assertEqual((same, None), normalise_server_url(same))

    def test_a_cli_plan_echoes_the_normalised_address_and_binds_it(self) -> None:
        status, plain = self.add("model-server-1", "http://127.0.0.1:8791/v1", "--plan")
        self.assertEqual(4, status)
        self.assertNotIn("url_note", plain)
        status, plan = self.add("model-server-1", "http://127.0.0.1:8791/v1/models", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual("http://127.0.0.1:8791/v1", plan["url"])
        self.assertEqual("You typed http://127.0.0.1:8791/v1/models; ForgeCommand will use http://127.0.0.1:8791/v1.", plan["url_note"])
        self.assertIn("--url http://127.0.0.1:8791/v1 ", plan["next"][0])
        self.assertNotIn("/v1/models", plan["next"][0])
        self.assertEqual(plain["digest"], plan["digest"])           # the digest covers the normalised address
        status, done = self.add("model-server-1", "http://127.0.0.1:8791/v1/models", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("http://127.0.0.1:8791/v1", self.body()["inference_endpoints"]["endpoints"][0]["url"])

    def test_the_plain_text_plan_prints_the_note(self) -> None:
        out = io.StringIO()
        with patch.object(mc, "default_seams", lambda: seams()), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["--root", str(self.root), "setup", "endpoint", "add", "m1", "--url", "http://127.0.0.1:8791/v1/models/", "--context-capacity", "65536",
                      "--max-output-tokens", "8192", "--developer-role", "yes", "--plan"])
        self.assertIn("ForgeCommand will use http://127.0.0.1:8791/v1.", out.getvalue())


class Roles(World):
    URL = "http://127.0.0.1:8000/v1"

    def test_roles_are_stored_deduplicated_in_the_fixed_order_and_change_the_digest(self) -> None:
        _status, plain = self.add("model-server-1", self.URL, "--plan")
        self.assertEqual(["implementation"], plain["cautious_settings"]["model_roles"])
        status, plan = self.add("model-server-1", self.URL, "--role", "reviewer", "--role", "planner", "--role", "reviewer", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(["implementation", "planner", "reviewer"], plan["cautious_settings"]["model_roles"])
        self.assertNotEqual(plain["digest"], plan["digest"])
        self.assertIn("--role reviewer", plan["next"][0])
        status, done = self.add("model-server-1", self.URL, "--role", "reviewer", "--role", "planner", "--role", "reviewer", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(["implementation", "planner", "reviewer"], self.body()["inference_endpoints"]["endpoints"][0]["model_roles"])

    def test_a_confirm_with_other_roles_than_the_plan_is_stale(self) -> None:
        _status, plan = self.add("model-server-1", self.URL, "--role", "planner", "--plan")
        status, result = self.add("model-server-1", self.URL, "--role", "answer", "--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"])

    def test_all_four_job_roles_are_accepted_and_listed(self) -> None:
        extra = [word for role in ("planner", "reviewer", "approval_recommender", "answer") for word in ("--role", role)]
        status, done = self.plan_then_confirm("model-server-1", self.URL, *extra)
        self.assertEqual(0, status, done)
        _status, listed = self.run_cli("setup", "endpoint", "list")
        self.assertEqual([["implementation", "planner", "reviewer", "approval_recommender", "answer"]], [row["model_roles"] for row in listed["endpoints"]])

    def test_an_unknown_role_is_refused_in_plain_words(self) -> None:
        for role in ("vision", "nonsense"):
            result = self.refused("ROLE", "model-server-1", self.URL, "--role", role)
            self.assertIn("use one of: implementation, test, documentation, refactor, verification, planner, reviewer, approval_recommender, answer", json.dumps(result))

    def test_without_a_role_only_implementation_is_declared(self) -> None:
        status, done = self.plan_then_confirm("model-server-1", self.URL)
        self.assertEqual(0, status, done)
        self.assertEqual(["implementation"], self.body()["inference_endpoints"]["endpoints"][0]["model_roles"])


class ServerLimits(World):
    URL = "http://127.0.0.1:8000/v1"

    def test_the_defaults_are_basic_low_and_one_slot_and_are_listed(self) -> None:
        _status, plan = self.add("local-server-1", self.URL, "--plan")
        for key, value in (("capability_tier", "basic"), ("max_risk", "LOW"), ("slots", 1)):
            self.assertEqual(value, plan["cautious_settings"][key])
            self.assertNotIn(key, plan["given_settings"])
        self.assertNotIn("--max-risk", plan["next"][0])
        status, done = self.plan_then_confirm("local-server-1", self.URL)
        self.assertEqual(0, status, done)
        _status, listed = self.run_cli("setup", "endpoint", "list")
        self.assertEqual(("basic", "LOW", 1), (listed["endpoints"][0]["capability_tier"], listed["endpoints"][0]["max_risk"], listed["endpoints"][0]["slots"]))

    def test_the_flags_set_the_entry_and_change_the_digest(self) -> None:
        _status, plain = self.add("local-server-1", self.URL, "--plan")
        status, plan = self.add("local-server-1", self.URL, "--tier", "standard", "--max-risk", "medium", "--slots", "3", "--plan")
        self.assertEqual(4, status, plan)
        self.assertNotEqual(plain["digest"], plan["digest"])
        self.assertEqual({"capability_tier": "standard", "max_risk": "MEDIUM", "slots": 3}, {key: plan["given_settings"][key] for key in ("capability_tier", "max_risk", "slots")})
        self.assertNotIn("max_risk", plan["cautious_settings"])
        for flag in ("--tier standard", "--max-risk MEDIUM", "--slots 3"):
            self.assertIn(flag, plan["next"][0])
        status, done = self.add("local-server-1", self.URL, "--tier", "standard", "--max-risk", "MEDIUM", "--slots", "3", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        entry = self.body()["inference_endpoints"]["endpoints"][0]
        self.assertEqual(("standard", "MEDIUM", 3), (entry["capability_tier"], entry["max_risk"], entry["slots"]))
        endpoint = Settings.from_root(self.root).endpoint("local-server-1")
        self.assertEqual(3, endpoint.slots)

    def test_a_confirm_with_other_limits_than_the_plan_is_stale(self) -> None:
        _status, plan = self.add("local-server-1", self.URL, "--slots", "2", "--plan")
        status, result = self.add("local-server-1", self.URL, "--slots", "4", "--confirm", plan["digest"])
        self.assertEqual(1, status)
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"])

    def test_bad_values_are_refused_in_plain_words(self) -> None:
        for code, words in (("SLOTS", ("--slots", "0")), ("SLOTS", ("--slots", "-2"))):
            result = self.refused(code, "local-server-1", self.URL, *words)
            self.assertIn("whole number above zero", json.dumps(result))
        with self.assertRaises(SystemExit) as stopped:          # the parser itself lists the four risks
            self.add("local-server-1", self.URL, "--max-risk", "EXTREME", "--plan")
        self.assertEqual(2, stopped.exception.code)

    def test_bounded_repair_is_offered_only_at_tier_advanced(self) -> None:
        result = self.refused("ROLE", "local-server-1", self.URL, "--role", "bounded_repair")
        self.assertIn("needs --tier advanced", json.dumps(result))
        status, done = self.plan_then_confirm("local-server-1", self.URL, "--tier", "advanced", "--role", "bounded_repair")
        self.assertEqual(0, status, done)
        self.assertEqual(["implementation", "bounded_repair"], self.body()["inference_endpoints"]["endpoints"][0]["model_roles"])


class Refused(World):
    def test_hostname(self) -> None:
        self.refused("HOSTNAME", "m", "http://models.example.test:8000/v1")
        self.refused("HOSTNAME", "m", "http://localhost:8000/v1")

    def test_addresses_that_are_not_one_private_machine(self) -> None:
        for host, extra in (("203.0.113.9", ()), ("8.8.8.8", ()), ("224.0.0.1", ()), ("0.0.0.0", ()), ("169.254.1.1", ()), ("[fe80::1]", ()), ("[ff02::1]", ()), ("[::]", ())):
            with self.subTest(host=host):
                self.refused("ADDRESS", "m", f"http://{host}:8000/v1", "--private-target", host.strip("[]"), "--plain-http-statement", STATEMENT)

    def test_cidr_or_another_address_as_target(self) -> None:
        self.refused("TARGET", "m", f"http://{LAN}:8000/v1", "--private-target", "192.168.50.0/24", "--plain-http-statement", STATEMENT)
        self.refused("TARGET", "m", f"http://{LAN}:8000/v1", "--private-target", "192.168.50.11", "--plain-http-statement", STATEMENT)
        self.refused("TARGET", "m", f"http://{LAN}:8000/v1", "--plain-http-statement", STATEMENT)

    def test_plain_http_off_loopback_needs_the_statement(self) -> None:
        self.refused("STATEMENT", "m", f"http://{LAN}:8000/v1", "--private-target", LAN)

    def test_a_different_existing_acknowledgement_is_not_replaced(self) -> None:
        self.lan("first")
        before = self.body()["inference_network_policy"]
        result = self.refused("ACKNOWLEDGEMENT", "second", "http://192.168.50.20:8000/v1", "--private-target", "192.168.50.20", "--plain-http-statement", "a different statement")
        self.assertIn("setup endpoint network --statement", result["error"]["message"])
        self.assertNotIn("by hand", result["error"]["message"])
        self.assertEqual(before, self.body()["inference_network_policy"])

    def test_https_without_a_tls_entry_is_refused_with_what_to_do(self) -> None:
        result = self.refused("HTTPS", "m", f"https://{LAN}:8000/v1")
        text = json.dumps(result)
        self.assertIn("TLS pin", text)
        self.assertIn("--fingerprint", text)
        self.assertIn("insecure_network", text)
        self.refused("HTTPS", "m", "https://127.0.0.1:8000/v1")

    def test_https_with_a_tls_entry_for_that_address_and_port_is_accepted(self) -> None:
        body = dict(BASE_CONFIG)
        body["inference_network_policy"] = {"private_targets": [LAN], "tls": [{"address": LAN, "port": 8443, "mode": "machine", "machine_id": "model-host"}]}
        self.write(body)
        self.refused("HTTPS", "m", f"https://{LAN}:9443/v1")                      # a different port has no pin
        status, result = self.plan_then_confirm("secure-model", f"https://{LAN}:8443/v1")
        self.assertEqual(0, status, result)
        self.assertEqual(body["inference_network_policy"], self.body()["inference_network_policy"])      # nothing in the policy changed
        self.assertEqual(f"https://{LAN}:8443/v1", Settings.from_root(self.root).endpoint("secure-model").url)

    def test_loopback_takes_no_policy_arguments(self) -> None:
        self.refused("NOT_NEEDED", "m", "http://127.0.0.1:8000/v1", "--private-target", "127.0.0.1")

    def test_existing_id(self) -> None:
        self.plan_then_confirm("model-server-1", "http://127.0.0.1:8000/v1")
        before = self.config.read_bytes()
        self.refused("EXISTS", "model-server-1", "http://127.0.0.1:8001/v1")
        self.assertEqual(before, self.config.read_bytes())

    def test_unreachable_server_invents_nothing(self) -> None:
        def down(url: str, timeout: float, limit: int, **kwargs: object) -> bytes:
            raise OSError("connection refused")
        before = self.config.read_bytes()
        status, result = self.add("m", "http://127.0.0.1:8000/v1", "--plan", fake=mc.Seams(fetch=down))
        self.assertEqual(1, status)
        self.assertEqual("SETUP_ENDPOINT_UNREACHABLE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())

    def test_confirm_after_the_file_changed(self) -> None:
        status, plan = self.add("m", "http://127.0.0.1:8000/v1", "--plan")
        self.assertEqual(4, status)
        body = self.body()
        body["worker_limit"] = 3
        self.write(body)
        changed = self.config.read_bytes()
        status, result = self.add("m", "http://127.0.0.1:8000/v1", "--confirm", plan["digest"])
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"])
        self.assertEqual(changed, self.config.read_bytes())

    def test_confirm_with_different_inputs_or_a_malformed_digest(self) -> None:
        status, plan = self.add("m", "http://127.0.0.1:8000/v1", "--plan")
        self.assertEqual(4, status)
        status, result = self.add("other", "http://127.0.0.1:8000/v1", "--confirm", plan["digest"])
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"])
        status, result = self.add("m", "http://127.0.0.1:8000/v1", "--confirm", "abc")
        self.assertEqual("SETUP_ENDPOINT_DIGEST", result["error"]["code"])
        self.assertNotIn("inference_endpoints", self.body())

    def test_older_single_model_keys_are_not_shadowed(self) -> None:
        body = dict(BASE_CONFIG)
        body["inference_primary_url"] = "http://127.0.0.1:8000/v1"
        self.write(body)
        self.refused("LEGACY", "m", "http://127.0.0.1:8001/v1")


class Telemetry(World):
    """FC-46g: ``setup endpoint telemetry`` names the enrolled machine and service qualification reads for an endpoint."""

    def telemetry(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "telemetry", *words)

    def declared(self) -> None:
        status, result = self.plan_then_confirm("lan-model", f"http://{LAN}:8000/v1", "--private-target", LAN, "--plain-http-statement", STATEMENT)
        self.assertEqual(0, status, result)

    def test_plan_changes_nothing_and_confirm_sets_the_machine_form_which_loads(self) -> None:
        self.declared()
        before = self.config.read_bytes()
        status, plan = self.telemetry("lan-model", "--machine", "example-machine", "--service", "model-a", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        self.assertEqual(before, self.config.read_bytes())
        status, done = self.telemetry("lan-model", "--machine", "example-machine", "--service", "model-a", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("TELEMETRY_SET", done["status"])
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        self.assertTrue(all(f"forgecommand --root {self.root} " in line for line in done["next"]), done["next"])      # NF1a: the root given is carried into the next commands
        self.assertEqual({"lan-model": {"machine": "example-machine", "service": "model-a"}}, self.body()["qualification_service_units"])
        settings = Settings.from_root(self.root)
        self.assertEqual("example-machine", settings.telemetry_source("lan-model").machine)
        self.assertEqual("model-a", settings.telemetry_source("lan-model").service)

    def test_it_replaces_a_local_entry_for_the_endpoint_and_keeps_others(self) -> None:
        self.declared()
        body = self.body()
        body["qualification_service_units"] = {"lan-model": {"unit": "model-server.service", "system": True}}
        self.write(body)
        status, plan = self.telemetry("lan-model", "--machine", "example-machine", "--service", "model-a", "--plan")
        self.assertEqual({"unit": "model-server.service", "system": True}, plan["changes"]["qualification_service_units"]["before"])
        status, done = self.telemetry("lan-model", "--machine", "example-machine", "--service", "model-a", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual({"lan-model": {"machine": "example-machine", "service": "model-a"}}, self.body()["qualification_service_units"])

    def test_unknown_endpoint_and_bad_ids_are_refused_and_nothing_changes(self) -> None:
        self.declared()
        before = self.config.read_bytes()
        for code, words in (("UNKNOWN", ("no-such", "--machine", "example-machine", "--service", "model-a")),
                            ("MACHINE", ("lan-model", "--machine", "Example_Machine", "--service", "model-a")),
                            ("MACHINE", ("lan-model", "--machine", "example-machine:model-a", "--service", "model-a")),
                            ("SERVICE", ("lan-model", "--machine", "example-machine", "--service", "model-server.service")),
                            ("ID", ("Bad Id", "--machine", "example-machine", "--service", "model-a"))):
            status, result = self.telemetry(*words, "--plan")
            self.assertEqual(1, status, result)
            self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
            self.assertEqual(before, self.config.read_bytes())

    def test_a_changed_file_or_other_inputs_make_the_digest_stale(self) -> None:
        self.declared()
        status, plan = self.telemetry("lan-model", "--machine", "example-machine", "--service", "model-a", "--plan")
        status, result = self.telemetry("lan-model", "--machine", "other-machine", "--service", "model-a", "--confirm", plan["digest"])
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"])
        body = self.body()
        body["retry_policy"] = "config/retry-policy.json"
        body["note_changed"] = True
        self.write(body)
        before = self.config.read_bytes()
        status, result = self.telemetry("lan-model", "--machine", "example-machine", "--service", "model-a", "--confirm", plan["digest"])
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())

    def test_it_contacts_nothing(self) -> None:
        self.declared()
        calls: list[str] = []
        with patch.object(mc, "default_seams", lambda: seams(calls=calls)), contextlib.redirect_stdout(io.StringIO()):
            cli.main(["--root", str(self.root), "--json", "setup", "endpoint", "telemetry", "lan-model", "--machine", "example-machine", "--service", "model-a", "--plan"])
        self.assertEqual([], calls)


if __name__ == "__main__":
    unittest.main()
