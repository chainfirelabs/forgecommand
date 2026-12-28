"""FC-29 tester gap probes (review of d3cb7d9..0d11a63 repairs)."""
from __future__ import annotations

import unittest

from tests.test_cloud_requests import CloudRequestWorld
from tests.test_request_flow import sorted_as


class ModelNamedNewProjectTests(CloudRequestWorld):
    # FC-29 tester finding (A1, HIGH): D-082 item 1 keeps a model-named new project on the person's tick, which the contract forbids.
    # The repair landed (project_named_by_person); this test now guards the regression.
    def test_a_new_project_the_model_named_is_not_granted_on_the_persons_tick(self) -> None:
        self.sort_content = sorted_as("WORK", new_project="model-invented")
        status, body = self.submit("Build a simple python script that shows how much memory an application is using", kind="AUTO", allow_cloud=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        view = self.view_as(body["result"]["request_id"])
        self.assertFalse(self.access.decision("local/model-invented", request_id=view["request_id"]).allowed,
                         "model-named new project received an ALLOW receipt")
