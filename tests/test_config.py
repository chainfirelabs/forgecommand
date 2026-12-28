import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError


class SettingsTests(unittest.TestCase):
    def write_config(self, root, overrides):
        config = {
            "schema_version": "1.0",
            "rollout_mode": "SHADOW",
            "repository_registry": "config/repositories.json",
            "policy_profiles": "config/policies.json",
            "retry_policy": "config/retry-policy.json",
            "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
            "omp_execution": {
                "schema_version": "1.0", "transport": "acp", "protocol_version": 1,
                "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1",
            },
            **overrides,
        }
        path = root / "config" / "controller.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(config))

    def test_configured_paths_must_stay_inside_the_root(self):
        for key in ("runtime_dir", "repository_registry", "policy_profiles", "retry_policy"):
            for value in ("../escape", "/etc/forgecommand-x", "a/../../escape", ".", "", 7, None):
                with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self.write_config(root, {key: value})
                    with self.assertRaisesRegex(ConfigurationError, key):
                        Settings.from_root(root)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            outside = Path(directory) / "outside"
            outside.mkdir()
            self.write_config(root, {})
            (root / "link").symlink_to(outside)
            path = root / "config" / "controller.json"
            body = json.loads(path.read_text())
            body["runtime_dir"] = "link/state"
            path.write_text(json.dumps(body))
            with self.assertRaisesRegex(ConfigurationError, "runtime_dir"):
                Settings.from_root(root)
            body["runtime_dir"] = str(root.resolve() / "rt")  # absolute but inside the root is fine
            path.write_text(json.dumps(body))
            self.assertEqual(root.resolve() / "rt" / "state" / "controller.sqlite3", Settings.from_root(root).database)

    def test_urls_with_embedded_credentials_are_refused(self):
        for override in ({"inference_primary_url": "http://user:pw@127.0.0.1:8001"},
                         {"inference_primary_url": "http://token@127.0.0.1:8001"},
                         {"inference_utility_url": "http://u:p@127.0.0.1:8002"}):
            with self.subTest(override=override), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.write_config(root, override)
                with self.assertRaisesRegex(ConfigurationError, "embed credentials"):
                    Settings.from_root(root)

    def test_omp_paths_have_no_developer_machine_default(self):
        for key in ("omp_executable", "omp_configuration_root"):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.write_config(root, {})
                path = root / "config" / "controller.json"
                body = json.loads(path.read_text())
                del body[key]
                path.write_text(json.dumps(body))
                with self.assertRaisesRegex(ConfigurationError, rf"missing '{key}'.*no built-in default"):
                    Settings.from_root(root)
        for bad in (7, "", None, ["x"]):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as directory:
                self.write_config(Path(directory), {"omp_executable": bad})
                with self.assertRaisesRegex(ConfigurationError, "omp_executable"):
                    Settings.from_root(Path(directory))

    def test_every_endpoint_url_must_be_loopback_http_on_both_schema_paths(self):
        remote = "http://198.51.100.7:8080"
        cases = {
            "schema-1 primary": {"inference_primary_url": remote},
            "schema-1 utility": {"inference_utility_url": remote},
            "utility, https": {"inference_utility_url": "https://127.0.0.1:8002"},
            "utility, disabled but still validated": {"inference_utility_url": remote, "inference_utility_enabled": False},
            "legacy key utility": {"qwen_utility_url": remote},
        }
        for label, override in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                self.write_config(Path(directory), override)
                with self.assertRaisesRegex(ConfigurationError, "loopback HTTP"):
                    Settings.from_root(Path(directory))
        with tempfile.TemporaryDirectory() as directory:
            self.write_config(Path(directory), {})
            Settings.from_root(Path(directory))  # the default loopback URLs still load

    def test_non_string_and_non_integer_values_raise_configuration_errors_not_crashes(self):
        for override in ({"worker_limit": "two"}, {"inference_slots": 1.5}, {"herdr_session": 5}, {"inference_primary_url": 7},
                         {"inference_primary_endpoint_id": ["x"]}, {"inference_primary_served_model_id": {}}):
            with self.subTest(override=override), tempfile.TemporaryDirectory() as directory:
                self.write_config(Path(directory), override)
                with self.assertRaises(ConfigurationError):
                    Settings.from_root(Path(directory))

    def test_qualification_parallel_defaults_to_two_and_must_be_one_to_eight(self):
        with tempfile.TemporaryDirectory() as directory:
            self.write_config(Path(directory), {})
            self.assertEqual(2, Settings.from_root(Path(directory)).qualification_parallel)
        for value in (0, 9, "3", 2.5, True):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                self.write_config(Path(directory), {"qualification_parallel": value})
                with self.assertRaisesRegex(ConfigurationError, "qualification_parallel"):
                    Settings.from_root(Path(directory))
        with tempfile.TemporaryDirectory() as directory:
            self.write_config(Path(directory), {"qualification_parallel": 8})
            self.assertEqual(8, Settings.from_root(Path(directory)).qualification_parallel)

    def test_missing_omp_execution_block_fails_closed_naming_the_safe_value(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {})
            path = root / "config" / "controller.json"
            body = json.loads(path.read_text())
            del body["omp_execution"]
            path.write_text(json.dumps(body))
            with self.assertRaisesRegex(ConfigurationError, r"omp_execution.*forgecommand setup wizard"):
                Settings.from_root(root)

    def test_explicit_acp_and_explicit_herdr_tui_still_load(self):
        for transport in ("acp", "herdr-tui"):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                body = {"omp_execution": {"schema_version": "1.0", "transport": transport, "protocol_version": 1,
                                          "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"}}
                if transport == "herdr-tui":
                    body["legacy_pane_runtime"] = {"enabled": True, "session": "example-session"}   # Stage 17b.1 (D-030): the pane runtime is optional and off unless asked for
                self.write_config(root, body)
                self.assertEqual(Settings.from_root(root).omp_execution_transport, transport)

    def test_the_pane_runtime_is_off_by_default_and_herdr_tui_is_refused_without_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {})
            settings = Settings.from_root(root)
            self.assertEqual((False, None), (settings.legacy_pane_runtime_enabled, settings.herdr_session))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {"omp_execution": {"schema_version": "1.0", "transport": "herdr-tui", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"}})
            with self.assertRaisesRegex(Exception, "optional pane-based runtime"):
                Settings.from_root(root)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {"legacy_pane_runtime": {"enabled": True}})
            with self.assertRaisesRegex(Exception, "names no session"):
                Settings.from_root(root)

    def test_harness_and_model_are_data_driven(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {
                "inference_primary_url": "http://127.0.0.1:8001",
                "inference_primary_endpoint_id": "local-primary",
                "inference_primary_harness": "example-server",
                "inference_primary_model_identity": "example-provider/qwen3.8-flash-next",
                "inference_primary_served_model_id": "example-model",
                "inference_primary_model_roles": ["implementation", "test"],
                "inference_primary_context_capacity": 131072,
                "inference_utility_enabled": False,
                "omp_configuration_root": "/opt/example-omp-config",
            })

            settings = Settings.from_root(root)

            self.assertEqual(settings.inference_primary_url, "http://127.0.0.1:8001")
            self.assertEqual(settings.inference_primary_harness, "example-server")
            self.assertEqual(
                settings.inference_primary_model_identity, "example-provider/qwen3.8-flash-next",
            )
            self.assertEqual(settings.inference_primary_model_roles, ("implementation", "test"))
            self.assertEqual(settings.inference_primary_context_capacity, 131072)
            self.assertFalse(settings.inference_utility_enabled)
            self.assertEqual(settings.omp_configuration_root, Path("/opt/example-omp-config"))

    def test_legacy_qwen_keys_remain_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {
                "qwen_main_url": "http://127.0.0.1:8003",
                "qwen_utility_url": "http://127.0.0.1:8002",
                "qwen_main_model_identity": "legacy/qwen",
                "qwen_main_model_roles": ["implementation"],
                "qwen_main_context_capacity": 32768,
            })

            settings = Settings.from_root(root)

            self.assertEqual(settings.inference_primary_url, "http://127.0.0.1:8003")
            self.assertEqual(settings.inference_primary_model_identity, "legacy/qwen")
            self.assertEqual(settings.inference_primary_context_capacity, 32768)

    def test_invalid_interchangeable_model_contract_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {"inference_primary_model_roles": []})

            with self.assertRaisesRegex(ConfigurationError, "model_roles"):
                Settings.from_root(root)

    def test_utility_enabled_requires_a_boolean(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {"inference_utility_enabled": "false"})

            with self.assertRaisesRegex(ConfigurationError, "utility_enabled"):
                Settings.from_root(root)

    def test_codex_review_adapter_configuration_is_exact_and_versioned(self):
        adapter = {
            "schema_version": "1.1", "enabled": True, "transport": "codex_cli",
            "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
            "executable": "codex", "model": "gpt-5.6-sol",
            "reasoning_effort": "high", "timeout_seconds": 120,
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {"environment_review_adapter": adapter})
            self.assertEqual(Settings.from_root(root).environment_review_adapter, adapter)
            for field, value in (("model", "forged"), ("transport", "shell"),
                                 ("timeout_seconds", 301), ("executable", "relative/codex")):
                changed = dict(adapter); changed[field] = value
                config_path = root / "config" / "controller.json"
                body = json.loads(config_path.read_text())
                body["environment_review_adapter"] = changed
                config_path.write_text(json.dumps(body))
                with self.subTest(field=field), self.assertRaisesRegex(ConfigurationError, "Codex CLI form"):
                    Settings.from_root(root)
                body["environment_review_adapter"] = adapter
                config_path.write_text(json.dumps(body))

    def test_versioned_endpoint_pool_keeps_legacy_primary_and_validates_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def endpoint(endpoint_id, port, tier):
                return {
                            "endpoint_id": endpoint_id, "url": f"http://127.0.0.1:{port}",
                            "harness": "llama.cpp", "model_identity": f"local/{endpoint_id}",
                            "served_model_id": endpoint_id, "model_roles": ["implementation"],
                            "context_capacity": 65536, "supports_developer_role": True,
                            "supports_multiple_system_messages": True, "max_output_tokens": 4096,
                            "slots": 1, "capability_tier": tier,
                            "cost_rank": 10, "max_risk": "MEDIUM", "optional": True,
                        }
            self.write_config(root, {
                "inference_primary_url": "http://127.0.0.1:8001",
                "inference_primary_endpoint_id": "example-endpoint-a", "inference_primary_harness": "example-server",
                "inference_primary_model_identity": "local/example-model-a", "inference_primary_served_model_id": "example-model-a",
                "inference_primary_model_roles": ["implementation"], "inference_primary_context_capacity": 262144,
                "inference_endpoints": {"schema_version": "1.1", "endpoints": [
                    {**endpoint("example-endpoint-a", 8731, "advanced"), "harness": "example-server", "context_capacity": 262144},
                    {**endpoint("example-endpoint-b", 1343, "basic"), "context_capacity": 32768},
                    endpoint("example-endpoint-c", 1342, "standard"),
                ]},
            })
            settings = Settings.from_root(root)
            self.assertEqual([item.endpoint_id for item in settings.inference_endpoints], ["example-endpoint-a", "example-endpoint-b", "example-endpoint-c"])
            self.assertEqual(settings.endpoint("example-endpoint-b").context_capacity, 32768)
            self.assertEqual(settings.endpoint("example-endpoint-b").max_output_tokens, 4096)
            self.assertEqual(settings.endpoint("example-endpoint-c").capability_tier, "standard")
            self.assertFalse(settings.endpoint("example-endpoint-c").environment_eligible)
            body = json.loads((root / "config" / "controller.json").read_text())
            body["inference_endpoints"]["schema_version"] = "1.0"
            for item in body["inference_endpoints"]["endpoints"]:
                for field in ("supports_developer_role", "supports_multiple_system_messages", "max_output_tokens"):
                    item.pop(field)
            (root / "config" / "controller.json").write_text(json.dumps(body))
            self.assertFalse(Settings.from_root(root).endpoint("example-endpoint-c").environment_eligible)
            config_path = root / "config" / "controller.json"
            body = json.loads(config_path.read_text())
            body["inference_endpoints"]["endpoints"][1]["url"] = "https://example.invalid"
            config_path.write_text(json.dumps(body))
            with self.assertRaisesRegex(ConfigurationError, "loopback"):
                Settings.from_root(root)
            body["inference_endpoints"]["endpoints"][1]["url"] = "http://user:secret@127.0.0.1:8002"
            config_path.write_text(json.dumps(body))
            with self.assertRaisesRegex(ConfigurationError, "embed credentials"):
                Settings.from_root(root)

    def test_endpoint_pool_rejects_unknown_or_out_of_range_omp_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_config(root, {
                "inference_primary_url": "http://127.0.0.1:8001",
                "inference_primary_endpoint_id": "example-endpoint-a", "inference_primary_harness": "example-server",
                "inference_primary_model_identity": "example-provider/example-model-a",
                "inference_primary_served_model_id": "example-model-a",
                "inference_primary_model_roles": ["implementation"],
                "inference_primary_context_capacity": 262144,
                "inference_endpoints": {"schema_version": "1.1", "endpoints": [{
                    "endpoint_id": "example-endpoint-a", "url": "http://127.0.0.1:8001",
                    "harness": "example-server", "model_identity": "example-provider/example-model-a",
                    "served_model_id": "example-model-a", "model_roles": ["implementation"],
                    "context_capacity": 262144, "supports_developer_role": True,
                    "supports_multiple_system_messages": True, "max_output_tokens": 16384,
                    "slots": 1, "capability_tier": "terra", "cost_rank": 1,
                    "max_risk": "HIGH", "optional": True,
                }]},
            })
            config_path = root / "config" / "controller.json"
            body = json.loads(config_path.read_text())
            body["inference_endpoints"]["endpoints"][0]["max_output_tokens"] = 262145
            config_path.write_text(json.dumps(body))
            with self.assertRaisesRegex(ConfigurationError, "max_output_tokens"):
                Settings.from_root(root)
            body["inference_endpoints"]["endpoints"][0]["max_output_tokens"] = 16384
            body["inference_endpoints"]["endpoints"][0]["model_identity"] = 7
            config_path.write_text(json.dumps(body))
            with self.assertRaisesRegex(ConfigurationError, "types"):
                Settings.from_root(root)

    def test_endpoint_role_contract_keeps_deep_model_out_of_implementation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            endpoint = {
                "endpoint_id": "local-large", "url": "http://127.0.0.1:8003",
                "harness": "llama.cpp", "model_identity": "local-large/example-large",
                "served_model_id": "example-large",
                "model_roles": ["analysis", "diagnostic", "planning", "review"],
                "context_capacity": 65536, "supports_developer_role": True,
                "supports_multiple_system_messages": True, "max_output_tokens": 16384,
                "slots": 1, "capability_tier": "sol", "cost_rank": 20,
                "max_risk": "HIGH", "optional": True,
            }
            self.write_config(root, {
                "inference_primary_url": "http://127.0.0.1:8003",
                "inference_primary_endpoint_id": "local-large",
                "inference_primary_harness": "llama.cpp",
                "inference_primary_model_identity": "local-large/example-large",
                "inference_primary_served_model_id": "example-large",
                "inference_primary_model_roles": ["analysis", "diagnostic", "planning", "review"],
                "inference_primary_context_capacity": 65536,
                "inference_endpoints": {"schema_version": "1.1", "endpoints": [endpoint]},
            })
            settings = Settings.from_root(root)
            self.assertNotIn("implementation", settings.endpoint("local-large").model_roles)
            self.assertIn("planning", settings.endpoint("local-large").model_roles)

    def test_allow_unchecked_results_defaults_to_refusal_and_must_be_a_boolean(self):
        """FR-36: changed work with no declared checks is refused unless controller.json says true."""
        for overrides, expected in (({}, False), ({"allow_unchecked_results": False}, False), ({"allow_unchecked_results": True}, True)):
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.write_config(root, overrides)
                self.assertIs(expected, Settings.from_root(root).allow_unchecked_results)
        for bad in ("true", 1, 0, None, []):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.write_config(root, {"allow_unchecked_results": bad})
                with self.assertRaisesRegex(ConfigurationError, "allow_unchecked_results must be true or false"):
                    Settings.from_root(root)


if __name__ == "__main__":
    unittest.main()
