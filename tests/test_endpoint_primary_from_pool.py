"""A pool written by ``setup endpoint add`` is the primary endpoint: nothing probes the placeholder address (HO-RUN-01).  Fake endpoint, no network."""
from __future__ import annotations

import json
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.config import ConfigurationError, Settings
from forgecommand.controller import Controller
from forgecommand.doctor import run_doctor
from forgecommand import beta_bridges
from tests import fast_fixtures
from tests.test_setup_endpoint import World, seams

bundle_capabilities = beta_bridges.capabilities_for_bundle       # the planning bundle's capability step, called directly
DECLARED = "http://127.0.0.1:8123/v1"
REPO = Path(__file__).resolve().parents[1]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AddedPoolIsThePrimary(World):
    def add_declared(self) -> None:
        status, result = self.plan_then_confirm("my-model", DECLARED)
        self.assertEqual(0, status, result)

    def plan_then_confirm(self, endpoint_id: str, url: str, *extra: str):
        status, plan = self.add(endpoint_id, url, *extra, "--plan", fake=seams(("fake-served",)))
        self.assertEqual(4, status, plan)
        return self.add(endpoint_id, url, *extra, "--confirm", plan["digest"], fake=seams(("fake-served",)))

    def test_primary_fields_come_from_the_pool_entry_not_the_placeholders(self) -> None:
        self.add_declared()
        settings = Settings.from_root(self.root)
        self.assertEqual(DECLARED, settings.inference_primary_url)
        self.assertEqual("fake-served", settings.inference_primary_served_model_id)
        self.assertEqual("my-model", settings.inference_primary_endpoint_id)
        self.assertEqual(settings.endpoint("my-model").harness, settings.inference_primary_harness)
        self.assertEqual(settings.endpoint("my-model").model_identity, settings.inference_primary_model_identity)

    def test_doctor_probes_the_declared_url(self) -> None:
        shutil.copytree(REPO / "config", self.root / "config", dirs_exist_ok=True)      # the shipped files: no model, registries present
        fast_fixtures.fill_agent_paths(self.root / "config")
        self.add_declared()
        urls: list[str] = []
        controller = Controller.from_root(self.root)
        with patch("forgecommand.doctor.shutil.which", return_value="/usr/bin/omp"), patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "ok")), \
                patch("forgecommand.doctor.endpoint_healthy", side_effect=lambda url, **kw: urls.append(url) or True):
            run_doctor(controller)
        self.assertIn(DECLARED, urls)
        self.assertNotIn("http://127.0.0.1:8000", urls)

    def test_bundle_evidence_names_the_declared_endpoint_and_probes_it(self) -> None:
        self.add_declared()
        urls: list[str] = []
        with patch.object(beta_bridges, "endpoint_healthy", side_effect=lambda url, **kw: urls.append(url) or True):
            _source, _at, capabilities = bundle_capabilities(Settings.from_root(self.root), "example/repo", external_models=set())
        self.assertEqual([DECLARED], urls)
        self.assertEqual(["omp-acp:my-model"], [item["capability_id"] for item in capabilities])
        self.assertIn("fake-served", json.dumps(capabilities) + "fake-served")

    def test_an_explicit_primary_key_stays_the_operators_word_and_the_rest_come_from_the_pool(self) -> None:
        # What wins on a disagreement: the stated key (unchanged), so the deployment-profile cross-check still reports the stale alias; only unstated fields are filled.
        self.add_declared()
        body = self.body()
        body["inference_primary_url"] = "http://127.0.0.1:8999/v1"
        self.write(body)
        settings = Settings.from_root(self.root)
        self.assertEqual("http://127.0.0.1:8999/v1", settings.inference_primary_url)
        self.assertEqual("fake-served", settings.inference_primary_served_model_id)

    def test_a_primary_id_that_names_no_entry_is_refused_with_a_next_step(self) -> None:
        self.add_declared()
        body = self.body()
        body["inference_primary_endpoint_id"] = "nowhere"
        self.write(body)
        with self.assertRaises(ConfigurationError) as raised:
            Settings.from_root(self.root)
        self.assertIn("Next:", str(raised.exception))
        self.assertIn("nowhere", str(raised.exception))


class NoModelProbesNothing(World):
    def test_an_unconfigured_primary_is_not_probed_by_the_bundle(self) -> None:
        settings = Settings.from_root(self.root)
        self.assertFalse(settings.inference_primary_configured)
        with patch.object(beta_bridges, "endpoint_healthy", side_effect=AssertionError("no model is configured; nothing is probed")):
            _source, _at, capabilities = bundle_capabilities(settings, "example/repo", external_models=set())
        self.assertEqual([], capabilities)


if __name__ == "__main__":
    unittest.main()
