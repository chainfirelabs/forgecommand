"""The environment fixtures share one neutral model identity, and its served id follows the same suffix rule the controller applies."""
from __future__ import annotations

import json
import unittest

from tests import environment_advance_fixture as fixture
from tests import test_environment_eligibility, test_stage8a_environment_stall
from tests.test_environment_contracts import fleet_body


def setUpModule() -> None:
    from tests import fast_fixtures
    fast_fixtures.use_scratch_databases()


class SharedNeutralIdentityTests(fixture.EnvironmentAdvanceFixture):
    def test_served_id_is_the_suffix_of_the_identity(self) -> None:
        # Settings.from_body (src/forgecommand/config.py) takes the text after the last "/" when no served id is configured.
        self.assertEqual(fixture.MODEL_IDENTITY.rsplit("/", 1)[-1], fixture.SERVED_MODEL_ID)
        self.assertEqual(fixture.SERVED_MODEL_ID, json.loads(fixture.CATALOG)["data"][0]["id"])

    def test_identity_is_the_provider_and_model_the_fleet_manifest_names(self) -> None:
        endpoint = fleet_body()["payload"]["endpoints"][0]
        self.assertEqual(endpoint["provider"] + "/" + endpoint["model"], fixture.MODEL_IDENTITY)
        self.assertEqual(endpoint["model"], fixture.SERVED_MODEL_ID)

    def test_the_loaded_endpoint_uses_the_shared_identity(self) -> None:
        endpoint = self.controller.settings.inference_endpoints[0]
        self.assertEqual(fixture.MODEL_IDENTITY, endpoint.model_identity)
        self.assertEqual(fixture.SERVED_MODEL_ID, endpoint.served_model_id)

    def test_consumers_import_the_same_object(self) -> None:
        for module in (test_environment_eligibility, test_stage8a_environment_stall):
            self.assertIs(fixture.MODEL_IDENTITY, module.MODEL_IDENTITY, module.__name__)


if __name__ == "__main__":
    unittest.main()
