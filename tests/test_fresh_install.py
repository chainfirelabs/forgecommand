"""A fresh install ships no example data (S-O1, S-F3): no model, no endpoint, no repository.  Doctor and the Status page say so in plain words and give the next steps.

The shipped config directory is copied exactly as an installer would copy it; nothing from examples/config is added.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand.controller import Controller
from forgecommand.doctor import run_doctor
from forgecommand.queries import QueryService
from tests import fast_fixtures

REPO = Path(__file__).resolve().parents[1]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FreshInstallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        shutil.copytree(REPO / "config", self.root / "config")
        fast_fixtures.fill_agent_paths(self.root / "config")      # (the two required agent paths: the shipped placeholders are refused at load)
        self.controller = Controller.from_root(self.root)

    def doctor(self) -> dict[str, dict]:
        with patch("forgecommand.doctor.shutil.which", return_value="/usr/bin/omp"), patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "ok")), \
                patch("forgecommand.doctor.endpoint_healthy", side_effect=AssertionError("a fresh install has no model server to probe")):
            return {check["check_id"]: check for check in run_doctor(self.controller)["checks"]}

    def test_the_shipped_files_name_no_model_endpoint_or_repository(self) -> None:
        body = json.loads((self.root / "config" / "controller.json").read_text())
        self.assertFalse([key for key in body if key.startswith("inference_primary_") or key in {"inference_endpoints", "inference_utility_url", "inference_utility_enabled"}])
        self.assertEqual({}, json.loads((self.root / "config" / "repositories.json").read_text())["repositories"])
        self.assertEqual(["workstation-v1.template.json"], sorted(path.name for path in (self.root / "config" / "deployment-profiles").iterdir()))
        self.assertEqual([], self.controller.refresh_capabilities(), "no endpoint, so no capability row is recorded")
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM worker_capabilities")[0][0])

    def test_doctor_says_no_model_is_configured_and_never_asks_to_restore_one(self) -> None:
        checks = self.doctor()
        primary = checks["inference.primary"]
        self.assertEqual(("DEGRADED", "No model is configured yet"), (primary["status"], primary["reason"]))
        self.assertIn("Add a model", primary["remediation"])
        self.assertIn("forgecommand models add", primary["remediation"])
        self.assertNotIn("Restore", json.dumps(primary))
        self.assertEqual({"configured": False}, primary["evidence"])
        self.assertEqual("HEALTHY", checks["inference.utility"]["status"])
        self.assertEqual("no utility model is configured (optional)", checks["inference.utility"]["reason"])

    def test_doctor_lists_the_next_steps_for_an_empty_registry_and_does_not_look_for_a_checkout(self) -> None:
        checks = self.doctor()
        row = checks["repositories.none"]
        self.assertEqual("HEALTHY", row["status"])
        self.assertIn("forgecommand repo add", row["remediation"])
        self.assertIn("forgecommand token issue", row["remediation"])
        self.assertFalse([name for name in checks if name.startswith("repository.")])

    def test_the_status_page_row_says_no_model_is_configured_yet(self) -> None:
        service = QueryService(self.controller.db.path, settings_provider=lambda: self.controller.settings)
        rows = {row["area"]: row for row in service.project("health-summary")["data"]["rows"]}
        row = rows["model_servers"]
        self.assertIn("No model is configured yet", row["sentence"])
        self.assertIn("Add a model", row["action"])
        self.assertNotIn("capabilities --refresh", json.dumps(row["action"]))

    def test_a_utility_model_that_is_enabled_without_an_address_is_a_degraded_row_not_a_failed_start(self) -> None:
        self.controller.settings = replace(self.controller.settings, inference_utility_enabled=True)
        utility = self.doctor()["inference.utility"]
        self.assertEqual("DEGRADED", utility["status"])
        self.assertIn("enabled but no address", utility["reason"])
        self.assertIn("inference_utility_url", utility["remediation"])


class ExistingInstallationShapeTests(unittest.TestCase):
    """An installation whose controller.json, policies.json and repositories.json are all explicit keeps loading and behaving as it did, whatever the shipped defaults now are."""

    OLD_POLICIES = {
        "schema_version": "1.0", "version": "2026-09-12.1",
        "check_catalog": {"schema_version": "1.0", "checks": {"forgecommand/controller": {"argv": ["/bin/true"]}, "herdr-conductor/controller": {"argv": ["/bin/true"]}}},
        "profiles": {
            "chainfire_internal": {"require_qualified_dispatch": True, "workers_can_push": False, "codex_can_push": False, "controller_can_push": True, "require_secret_scan": True,
                                   "require_full_verification": True, "require_codex_review": True, "direct_main_push": False, "allow_public_sync": False},
            "orchestrator_core": {"require_qualified_dispatch": True, "workers_can_push": False, "codex_can_push": False, "controller_can_push": False, "self_merge": False,
                                  "automatic_self_deployment": False, "codex_high_review": True, "human_approval_high": True, "human_approval": True, "restricted_parallelism": True,
                                  "simulation_required": True, "direct_main_push": False},
        },
    }

    def test_explicit_files_load_with_the_old_profile_names_legacy_flags_utility_off_and_the_registered_repository(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "controller"
        shutil.copytree(REPO / "config", root / "config")
        fast_fixtures.overlay_example_config(root / "config")
        config = root / "config"
        body = json.loads((config / "controller.json").read_text())
        body.update(inference_utility_enabled=False, inference_utility_url="http://127.0.0.1:8002", schema_upgrade="explicit",
                    environment_review_adapter={"schema_version": "1.1", "enabled": True, "transport": "codex_cli", "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
                                                "executable": "codex", "model": "gpt-5.6-sol", "reasoning_effort": "high", "timeout_seconds": 120})
        (config / "controller.json").write_text(json.dumps(body))
        (config / "policies.json").write_text(json.dumps(self.OLD_POLICIES))
        registry = json.loads((config / "repositories.json").read_text())
        registry["repositories"]["example/forgecommand"]["policy_profile"] = "chainfire_internal"
        (config / "repositories.json").write_text(json.dumps(registry))
        controller = Controller.from_root(root)
        self.assertEqual({"chainfire_internal", "orchestrator_core"}, set(controller.policy_body["profiles"]))
        self.assertEqual("chainfire_internal", controller.registry.get("example/forgecommand").policy_profile)
        self.assertTrue(controller.settings.inference_primary_configured)
        self.assertEqual((False, "http://127.0.0.1:8002"), (controller.settings.inference_utility_enabled, controller.settings.inference_utility_url))
        self.assertEqual("gpt-5.6-sol", controller.settings.environment_review_adapter["model"])
        with patch("forgecommand.doctor.shutil.which", return_value="/usr/bin/omp"), patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "ok")), \
                patch("forgecommand.doctor.endpoint_healthy", return_value=True):
            checks = {check["check_id"]: check for check in run_doctor(controller)["checks"]}
        self.assertEqual("HEALTHY", checks["inference.primary"]["status"])
        self.assertEqual("utility inference endpoint is disabled", checks["inference.utility"]["reason"])
        self.assertNotIn("repositories.none", checks)


if __name__ == "__main__":
    unittest.main()
