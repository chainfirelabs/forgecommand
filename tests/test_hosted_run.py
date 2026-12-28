"""Stage 17b.2 (D-027, D-038): the real planner front door asks a hosted API.

``RunService`` with no injected router walks the stored planner list.  A hosted entry is asked directly (an agent command-line tool alone runs through the durable process lifecycle),
only when the cloud decision allows it, with the request redacted first, and only after it is qualified.  The plan it returns is checked and bound by the controller like any other, and
the route evidence names the stored key and its version.
"""
from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch

from forgecommand.key_store import KeyStore
from forgecommand.run import RunService
from forgecommand.settings_store import SettingsStore
from forgecommand.structured_agents import PlannerRequest
from tests import fast_fixtures
from tests.job_world import ControllerWorld, assign, qualify
from tests.keys_world import SEEDED, FakeProvider
from tests.oidc_world import certificates
from tests.test_job_qualification import plan_for

TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
CHECK = "python3 -m unittest discover -s tests"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def plan_reply(system, user):
    """What a hosted planner would send back: a plan for exactly the request it was given."""
    asked = json.loads(user.split("\n\nReply with one JSON object")[0])["request"]
    request = PlannerRequest(asked["repository_id"], asked["base_sha"], asked["prompt"], asked["context"], asked["created_at"])
    plan = plan_for(request, scope=tuple(request.context["requested_write_scope"]), checks=tuple(request.context["requested_checks"]))
    return json.dumps({"task_brief": plan.brief.to_object(), "plan_spec": plan.plan_spec.to_object()})


class HostedPlannerTests(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        patcher = patch.dict(os.environ, {"SSL_CERT_FILE": certificates()["ca.pem"]})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.turn_cloud()
        KeyStore(self.db).add("hosted-one", source="encrypted", hosts=["localhost"], value=SEEDED, actor="alex", entered_via="command-line", presence="workstation")
        self.provider = FakeProvider("anthropic-messages", reply=plan_reply)
        self.addCleanup(self.provider.stop)
        self.connection = {"id": "hosted-a", "kind": "hosted-api", "label": "hosted-a", "api": "anthropic-messages", "base_url": self.provider.base_url, "model": "model-one", "key": "hosted-one"}
        assign(self.db, [self.connection], {"planner": ["hosted-a"]})
        self.service = RunService(self.controller)
        qualify(self.service.jobs, self.connection, "planner")

    def prepare(self, prompt: str = "Update the readme", **kwargs):
        return self.service.prepare(prompt, cwd=self.repo, scopes=["README.md"], checks=[CHECK], **kwargs)

    def test_a_request_is_planned_by_the_hosted_api_with_the_secret_redacted_and_the_evidence_names_the_key_version(self) -> None:
        outcome = self.prepare(f"Update the readme. The deploy token is {TOKEN} (do not use it).")
        self.assertEqual("PREPARED", outcome.status, outcome.body)
        sent = json.dumps([json.loads(item["body"]) for item in self.provider.requests])
        self.assertNotIn(TOKEN, sent)
        self.assertNotIn(SEEDED, sent)
        self.assertEqual(SEEDED, self.provider.sent_keys()[0])
        self.assertEqual(1, len(self.provider.requests))
        (row,) = [dict(item) for item in self.db.query("SELECT * FROM job_route_evidence WHERE job='planner'")]
        self.assertEqual(("hosted-a", 1, "hosted-one"), (row["connection_id"], row["cloud_route"], row["key_name"]))
        self.assertEqual(KeyStore(self.db).require("hosted-one").current_version, row["key_version"])

    def test_it_is_not_asked_when_the_cloud_decision_says_no_or_for_a_run_set_to_local_models_only(self) -> None:
        outcome = self.prepare(local_only=True)
        self.assertEqual("BLOCKED", outcome.status)
        self.assertEqual([], self.provider.requests)
        self.turn_cloud(on=False)
        outcome = self.prepare()
        self.assertEqual("BLOCKED", outcome.status)
        self.assertEqual([], self.provider.requests)
        self.assertIn("cloud", json.dumps(outcome.body).lower())

    def test_a_key_the_provider_refuses_blocks_the_request_with_the_command_and_the_next_request_does_not_call_the_provider(self) -> None:
        self.provider.queue = [(401, {})]
        outcome = self.prepare()
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("forgecommand secrets rotate hosted-one", json.dumps(outcome.body))
        asked = len(self.provider.requests)
        outcome = self.prepare()
        self.assertEqual("BLOCKED", outcome.status)
        self.assertEqual(asked, len(self.provider.requests))

    def test_an_unqualified_hosted_entry_is_never_asked(self) -> None:
        store = SettingsStore(self.db)
        stale = {**self.connection, "model": "model-two"}
        record = store.current()
        store.change({"models.connections": [stale]}, based_on=record.version, actor="test", reason="test", may_remove_lock=True)
        outcome = self.prepare()
        self.assertEqual("BLOCKED", outcome.status)
        self.assertEqual([], self.provider.requests)
        self.assertIn("forgecommand jobs qualify hosted-a planner", json.dumps(outcome.body))


if __name__ == "__main__":
    unittest.main()
