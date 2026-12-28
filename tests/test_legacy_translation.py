"""Legacy translation: what history and old configuration files still need, and nothing that routes (Stage 17b.1).

The persisted spellings, the old configuration key names and defaults, and the frozen values of the one explicitly configured environment-reviewer form are pinned on purpose.
The planner, reviewer, approval recommender and answerer are no longer defaults: a shipped or fresh configuration yields no job entry at all.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from forgecommand import legacy_translation as legacy
from tests import fast_fixtures
from forgecommand.config import CAPABILITY_TIERS, Settings
from forgecommand.controller import Controller
from forgecommand.errors import ConfigurationError
from forgecommand.run import RunService
from forgecommand.settings_store import SettingsStore

REPO = Path(__file__).resolve().parents[1]
MINIMAL = {"schema_version": "1.0", "rollout_mode": "SHADOW",
           "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
           "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"}}


class LegacyRoutingValueTests(unittest.TestCase):
    def test_the_frozen_reviewer_form_values_are_the_pre_stage_10_literals_and_route_nothing(self) -> None:
        routing = legacy.legacy_routing()
        self.assertEqual(("codex-default-v1", "codex-cli", "openai", "gpt-5.6-sol", "codex-cli"),
                         (routing.adapter_id, routing.adapter_kind, routing.provider, routing.model, routing.harness))
        self.assertEqual(("codex_cli", "high", "codex-cli://local/existing-account", ("codex-review",), "codex-environment-review-v2"),
                         (routing.reviewer_transport, routing.reviewer_reasoning_effort, routing.reviewer_endpoint_url, routing.reviewer_tools, routing.reviewer_v2_adapter_id))
        self.assertEqual({"codex": "environment-reviewer", "fallback": "human-only-v1"}, routing.reviewer_fallback_chain_digest_input())
        self.assertEqual("openai/", routing.reviewer_model_identity_prefix)
        for gone in ("fallback_endpoint_id", "fallback_model_identity", "planner_reason", "mode_identity", "primary_model_identity", "planner_fallback_chain_digest_input"):
            self.assertFalse(hasattr(routing, gone), gone)    # nothing of the old planner and local-fallback defaults is left
        for gone in ("default_planner_router", "default_review_router", "NoLocalFallback", "local_fallback_endpoint", "is_primary_planner_adapter"):
            self.assertFalse(hasattr(legacy, gone), gone)

    def test_persisted_values_keep_their_spelling(self) -> None:
        self.assertEqual(("basic", "standard", "advanced"), legacy.LEGACY_TIERS); self.assertEqual(legacy.LEGACY_TIERS, CAPABILITY_TIERS)
        self.assertEqual("advanced", legacy.LEGACY_DEFAULT_TIER); self.assertEqual(("standard", "advanced"), legacy.LEGACY_REVIEW_TIERS)
        self.assertEqual(("CODEX", "LOCAL_FALLBACK", "codex-overseer"), (legacy.PERSISTED_PRIMARY_MODE, legacy.PERSISTED_FALLBACK_MODE, legacy.LEGACY_OVERSEER_ACTOR))
        migration = (REPO / "src" / "forgecommand" / "migrations" / "015_endpoint_pool_and_agent_evidence.sql").read_text(encoding="utf-8")
        self.assertIn("mode IN ('CODEX','LOCAL_FALLBACK','LOCAL_ONLY')", migration)
        self.assertIn("DEFAULT 'terra'", (REPO / "src" / "forgecommand" / "database.py").read_text(encoding="utf-8"))
        self.assertEqual("codex-default-v1", legacy.LEGACY_ASSISTANT_ADAPTER_ID); self.assertEqual("omp-acp-default-v1", legacy.LEGACY_RUNTIME_ADAPTER_ID)

    def test_the_reviewer_form_check_matches_the_old_inline_comparison(self) -> None:
        good = {"transport": "codex_cli", "model": "gpt-5.6-sol", "reasoning_effort": "high"}
        self.assertTrue(legacy.validate_environment_reviewer_form(good))
        for field, value in (("transport", "other"), ("model", "gpt-5.5"), ("reasoning_effort", "low")):
            self.assertFalse(legacy.validate_environment_reviewer_form({**good, field: value}))


class ShippedConfigurationTests(unittest.TestCase):
    def test_the_shipped_controller_json_names_no_model_endpoint_or_repository(self) -> None:
        """S-O1: a fresh install starts empty; the example model pool and project live in examples/config."""
        with tempfile.TemporaryDirectory() as temp:
            shutil.copytree(REPO / "config", Path(temp) / "config")
            fast_fixtures.fill_agent_paths(Path(temp) / "config")      # (only the two required agent paths: the shipped placeholders are refused at load)
            settings = Settings.from_root(Path(temp))
        self.assertEqual("SHADOW", settings.rollout_mode)
        self.assertEqual((), settings.inference_endpoints)
        self.assertFalse(settings.inference_primary_configured)
        self.assertEqual({}, json.loads((REPO / "config" / "repositories.json").read_text())["repositories"])
        self.assertEqual("1.0", settings.environment_review_adapter["schema_version"]); self.assertFalse(settings.environment_review_adapter["enabled"])
        self.assertFalse(settings.legacy_pane_runtime_enabled)
        self.assertIsNone(settings.herdr_session)
        self.assertEqual((1, 1), (settings.worker_limit, settings.inference_slots), "the shipped limits are the conservative ones")

    def test_the_example_configuration_translates_to_its_three_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shutil.copytree(REPO / "config", root / "config")
            fast_fixtures.overlay_example_config(root / "config")
            settings = Settings.from_root(root)
        self.assertEqual(("local-primary", "local-small", "local-large"), tuple(endpoint.endpoint_id for endpoint in settings.inference_endpoints))
        self.assertEqual("local-primary", settings.inference_primary_endpoint_id)
        self.assertTrue(settings.inference_primary_configured)

    def test_a_configuration_shaped_like_an_existing_installation_keeps_loading_exactly_as_before(self) -> None:
        """An installation's explicit controller.json (reviewer adapter, endpoints, utility model off, service units, legacy session name) must load unchanged after the defaults moved."""
        body = json.loads((REPO / "examples" / "config" / "controller.json").read_text())
        body.update(omp_executable="/opt/test/bin/omp", omp_configuration_root="/opt/test/omp-config")      # (an installation names its own agent paths; the example's placeholders are refused)
        body.update(
            environment_review_adapter={"schema_version": "1.1", "enabled": True, "transport": "codex_cli", "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
                                        "executable": "codex", "model": "gpt-5.6-sol", "reasoning_effort": "high", "timeout_seconds": 120},
            herdr_session="example-session", inference_utility_enabled=False, inference_utility_url="http://127.0.0.1:8002", schema_upgrade="explicit", worker_limit=2,
            qualification_service_units={"local-primary": {"unit": "model-server.service"}})
        body["inference_endpoints"]["endpoints"][0]["model_roles"] = ["implementation", "test", "documentation", "verification", "refactor", "bounded_repair", "answer", "planner"]
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name); (root / "config").mkdir()
        (root / "config" / "controller.json").write_text(json.dumps(body), encoding="utf-8")
        settings = Settings.from_root(root)
        self.assertTrue(settings.inference_primary_configured)
        self.assertEqual(("local-primary", "example-provider/example-model", 262144), (settings.inference_primary_endpoint_id, settings.inference_primary_model_identity, settings.inference_primary_context_capacity))
        self.assertEqual((False, "http://127.0.0.1:8002"), (settings.inference_utility_enabled, settings.inference_utility_url))
        self.assertEqual(("codex_cli", "gpt-5.6-sol", True), tuple(settings.environment_review_adapter[key] for key in ("transport", "model", "enabled")))
        self.assertEqual(("explicit", 2, "example-session"), (settings.schema_upgrade, settings.worker_limit, settings.herdr_session))
        self.assertEqual(("local-primary", "local-small", "local-large"), tuple(endpoint.endpoint_id for endpoint in settings.inference_endpoints))
        self.assertEqual((("local-primary", "model-server.service", False),), settings.qualification_service_units)

    def test_a_fresh_controller_has_no_connection_and_no_job_entry_and_builds_empty_lists(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "controller"
            shutil.copytree(REPO / "config", root / "config")
            fast_fixtures.fill_agent_paths(root / "config")
            controller = Controller.from_root(root)
            record = SettingsStore(controller.db).current()
            self.assertEqual(([], {}), (record.connections, record.assignments))
            self.assertEqual([], controller._review_router().entries())
            service = RunService(controller)
            self.assertEqual([], service.router.entries())
            self.assertTrue(service._durable_tools)

class LegacyDefaultsEquivalenceTests(unittest.TestCase):
    def settings_for(self, body: dict) -> Settings:
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name); (root / "config").mkdir()
        (root / "config" / "controller.json").write_text(json.dumps(body), encoding="utf-8")
        return Settings.from_root(root)

    def test_a_configuration_without_inference_keys_has_no_model_configured_and_no_utility_model(self) -> None:
        """F-068, S-F3: no workstation model, address or port is a default; a configuration naming no model has none configured (neutral placeholders in the fields, no endpoint)."""
        settings = self.settings_for(MINIMAL)
        self.assertFalse(settings.inference_primary_configured)
        self.assertEqual((), settings.inference_endpoints)
        with self.assertRaises(ConfigurationError):
            settings.endpoint("local-primary")
        self.assertEqual(("local-primary", "example-server", "example-provider/example-model", "example-model", 65536),
                         (settings.inference_primary_endpoint_id, settings.inference_primary_harness, settings.inference_primary_model_identity,
                          settings.inference_primary_served_model_id, settings.inference_primary_context_capacity))
        self.assertEqual(("implementation", "test", "refactor", "documentation"), settings.inference_primary_model_roles)
        self.assertEqual(("http://127.0.0.1:8000", None, False), (settings.inference_primary_url, settings.inference_utility_url, settings.inference_utility_enabled))
        self.assertEqual(("/opt/test/bin/omp", Path("/opt/test/omp-config")), (settings.omp_executable, settings.omp_configuration_root))

    def test_any_primary_model_key_new_or_legacy_makes_it_configured_with_its_one_endpoint(self) -> None:
        for extra in ({"inference_primary_url": "http://127.0.0.1:9"}, {"inference_primary_model_identity": "x/y-1"}, {"qwen_main_url": "http://127.0.0.1:9"}, {"qwen_main_model_identity": "x/y-1"}):
            with self.subTest(extra):
                settings = self.settings_for({**MINIMAL, **extra})
                self.assertTrue(settings.inference_primary_configured)
                self.assertEqual(1, len(settings.inference_endpoints))
        endpoint = self.settings_for({**MINIMAL, "inference_primary_url": "http://127.0.0.1:9"}).endpoint("local-primary")
        self.assertEqual(("advanced", "1.0", 10, "HIGH"), (endpoint.capability_tier, endpoint.schema_version, endpoint.cost_rank, endpoint.max_risk))
        self.assertFalse(self.settings_for({**MINIMAL, "qwen_utility_url": "http://127.0.0.1:9"}).inference_primary_configured, "a utility address alone configures no primary model")

    def test_legacy_key_names_in_existing_configuration_are_still_honoured(self) -> None:
        settings = self.settings_for({**MINIMAL, "qwen_main_model_identity": "x/y-1", "qwen_main_model_roles": ["review"], "qwen_main_context_capacity": 4096,
                                      "qwen_main_url": "http://127.0.0.1:9", "qwen_utility_url": "http://127.0.0.1:10"})
        self.assertEqual(("x/y-1", "y-1", ("review",), 4096, "http://127.0.0.1:9", "http://127.0.0.1:10"),
                         (settings.inference_primary_model_identity, settings.inference_primary_served_model_id, settings.inference_primary_model_roles,
                          settings.inference_primary_context_capacity, settings.inference_primary_url, settings.inference_utility_url))
        self.assertEqual("http://127.0.0.1:9", settings.qwen_main_url)

    def test_qualified_environment_reviewer_block_keeps_its_exact_acceptance_rules(self) -> None:
        reviewer = {"schema_version": "2.0", "enabled": True, "transport": "codex_cli", "capability_id": "capability-review", "endpoint_id": "endpoint-review",
                    "executable": "codex", "model": "gpt-5.6-sol", "reasoning_effort": "high", "timeout_seconds": 120}
        accepted = self.settings_for({**MINIMAL, "environment_review_adapter": reviewer}).environment_review_adapter
        self.assertEqual(reviewer, accepted)
        for field, value in (("model", "other-model"), ("transport", "other_transport"), ("reasoning_effort", "low")):
            with self.subTest(field), self.assertRaisesRegex(ConfigurationError, "Codex CLI form is invalid"):
                self.settings_for({**MINIMAL, "environment_review_adapter": {**reviewer, field: value}})

    def test_unchanged_error_texts_are_still_produced_from_the_translation(self) -> None:
        self.assertEqual("Codex", legacy.legacy_routing().label); self.assertEqual("Codex CLI", legacy.legacy_routing().cli_label)
        self.assertRegex("repeated deterministic failure requires " + legacy.LEGACY_REPEATED_FAILURE_HINT, re.compile("requires an advanced-tier reviewer or human escalation"))
