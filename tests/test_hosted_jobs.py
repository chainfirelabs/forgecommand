"""Stage 17b.2 (D-027, D-038, D-040): a hosted API connection in the job lists.

A real controller database and settings; a stored key; local HTTPS fakes of the three APIs.  Cloud is a decision read from durable state before every cloud entry; the hosted entry is
qualified for its job against its identity (API, host, model, effort - never the key); a failure falls through exactly as 17b.1 does for each typed error; the stored key refused by the
provider keeps the entry unavailable until a new version is in place; the route evidence names the key and the version, never the value.
"""
from __future__ import annotations

import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import agent_routing as routing
from forgecommand.agent_routing import NoRoute
from forgecommand.answer_model import AnswerModel, CallHandle
from forgecommand.job_routes import JobRoutes
from forgecommand.key_store import KeyStore
from forgecommand.settings_store import MODELS_CONNECTIONS, JOBS_ASSIGNMENTS, SettingsError, SettingsStore
from forgecommand.structured_agents import PlannerRequest, ReviewRequest, StructuredAgentUnavailable
from forgecommand import qualification_suite as suite
from tests import fast_fixtures
from tests.job_world import ControllerWorld, assign, local_connection
from tests.keys_world import SEEDED, SEEDED_NEW, FakeProvider
from tests.oidc_world import certificates
from tests.test_job_qualification import plan_for

CREATED = "2026-10-12T00:00:00+00:00"
REQUEST = PlannerRequest(**suite.planner_fixture(CREATED))
PLAN_REPLY = None


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def hosted_connection(connection_id: str, provider: FakeProvider, *, key: str = "hosted-one", model: str = "model-one", effort: str | None = None) -> dict:
    out = {"id": connection_id, "kind": "hosted-api", "label": connection_id, "api": provider.api, "base_url": provider.base_url, "model": model, "key": key}
    if effort:
        out["effort"] = effort
    return out


class Base(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        self.state = Path(self.db.path).parent
        self.keys = KeyStore(self.db, state_dir=self.state)
        self.keys.add("hosted-one", source="encrypted", hosts=["localhost"], value=SEEDED, actor="alex", entered_via="command-line", presence="workstation")
        self.providers: list[FakeProvider] = []
        plan = plan_for(REQUEST)
        self.plan_text = json.dumps({"task_brief": plan.brief.to_object(), "plan_spec": plan.plan_spec.to_object()})

    def provider(self, api: str = "openai-chat", **kwargs) -> FakeProvider:
        provider = FakeProvider(api, **kwargs)
        self.providers.append(provider)
        self.addCleanup(provider.stop)
        return provider

    def routes(self, provider: FakeProvider) -> JobRoutes:
        return JobRoutes(lambda: self.controller, hosted_seams={"context": provider.client_context()})

    def qualify(self, routes: JobRoutes, connection: dict, *jobs: str) -> None:
        from tests.job_world import qualify
        for job in jobs:
            qualify(routes, connection, job)

    def store_connections(self, *connections: dict) -> None:
        store = SettingsStore(self.db)
        store.change({MODELS_CONNECTIONS: list(connections)}, based_on=store.current().version, actor="test", reason="test", may_remove_lock=True)

    def evidence(self) -> list[dict]:
        return [dict(row) for row in self.db.query("SELECT * FROM job_route_evidence ORDER BY evidence_id")]


class HostBindingTests(Base):
    def test_a_connection_must_name_an_existing_key_that_allows_its_host(self) -> None:
        provider = self.provider()
        with self.assertRaises(SettingsError) as caught:
            self.store_connections(hosted_connection("hosted-a", provider, key="no-such-key"))
        self.assertIn("does not exist", str(caught.exception))
        self.assertIn("forgecommand secrets add no-such-key", str(caught.exception))
        self.keys.add("elsewhere", source="encrypted", hosts=["other.example.test"], value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")
        with self.assertRaises(SettingsError) as caught:
            self.store_connections(hosted_connection("hosted-a", provider, key="elsewhere"))
        message = str(caught.exception)
        self.assertIn("may be sent only to other.example.test", message)
        self.assertIn("forgecommand secrets rotate elsewhere --host localhost", message)
        self.assertEqual([], SettingsStore(self.db).current().connections)
        self.store_connections(hosted_connection("hosted-a", provider))                         # an allowed host is stored
        self.assertEqual(["hosted-a"], [item["id"] for item in SettingsStore(self.db).current().connections])

    def test_the_rule_holds_for_every_way_a_connection_is_changed(self) -> None:
        provider = self.provider()
        self.keys.add("elsewhere", source="encrypted", hosts=["other.example.test"], value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")
        self.store_connections(hosted_connection("hosted-a", provider))
        store = SettingsStore(self.db)
        record = store.current()
        changed = [{**item, "key": "elsewhere"} for item in record.connections]                  # a change of the key of an existing connection
        with self.assertRaises(SettingsError):
            store.change({MODELS_CONNECTIONS: changed}, based_on=record.version, actor="test", reason="test", may_remove_lock=True)
        moved = [{**item, "base_url": "https://moved.example.test/v1"} for item in record.connections]    # a change of the address: the key is not bound to the new host
        with self.assertRaises(SettingsError) as caught:
            store.change({MODELS_CONNECTIONS: moved}, based_on=record.version, actor="test", reason="test", may_remove_lock=True)
        self.assertIn("moved.example.test", str(caught.exception))
        document = store.export()                                                                # an import
        document["settings"]["models.connections"] = changed
        with self.assertRaises(SettingsError):
            store.import_document(document, actor="test", reason="test")
        self.assertEqual(record.version, store.current().version)

    def test_a_default_install_has_no_key_no_hosted_connection_and_no_key_store(self) -> None:
        from forgecommand.settings_store import defaults
        fresh = defaults()
        self.assertEqual(("off", None, []), (fresh["keys.admin_entry"], fresh["keys.openbao"], fresh["models.connections"]))
        self.assertEqual("off", SettingsStore(self.db).current().values["cloud.connections"])


class RoutingTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.turn_cloud()

    def test_every_job_of_a_hosted_connection_is_served_when_qualified_and_allowed_and_the_evidence_names_the_key_version(self) -> None:
        for api in ("openai-chat", "anthropic-messages", "google-gemini"):
            with self.subTest(api=api):
                self.db.query("SELECT 1")
                replies = {"planner": self.plan_text, "reviewer": json.dumps({"decision": "PASS", "summary": "ok", "findings": [], "rework_instructions": []}),
                           "approval_recommender": json.dumps({"recommendation": "approve", "reasons": ["fine"], "risks_checked": []}), "answerer": "An answer."}
                current = {"job": "planner"}
                provider = self.provider(api, reply=lambda system, user: replies[current["job"]])
                connection = hosted_connection(f"hosted-{api}", provider)
                routes = self.routes(provider)
                self.qualify(routes, connection, "planner", "reviewer", "approval_recommender", "answerer")
                record = SettingsStore(self.db).current()
                SettingsStore(self.db).change({JOBS_ASSIGNMENTS: {}}, based_on=record.version, actor="test", reason="test", may_remove_lock=True)
                assign(self.db, [connection], {job: [connection["id"]] for job in ("planner", "reviewer", "approval_recommender", "answerer")})
                gate = routes.cloud_gate(self.REPO_ID)
                outcome = routes.planner_router().complete(REQUEST, risk_class="LOW", gate=gate)
                routes.record_evidence(outcome.trace, "PLAN", f"plan-{api}", self.REPO_ID)
                current["job"] = "reviewer"
                review = routes.review_router().review(ReviewRequest(**suite.review_request_fields(suite.REVIEWER_CASES[1][1])), risk_class="LOW", gate=gate)
                self.assertEqual("PASS", review.value.decision)
                current["job"] = "approval_recommender"
                advised = routes.advice_router().advise(suite.advice_request_fields(suite.ADVISOR_CASES[1][1], suite.ADVISOR_CASES[1][2], True), executor_identity=None, gate=gate)
                self.assertEqual("approve", advised.value.recommendation)
                current["job"] = "answerer"
                answered = routes.answer_router().ask(lambda entry: entry.adapter.converse("Be brief.", "Why?", timeout_seconds=30), gate=gate)
                self.assertEqual("An answer.", answered.value)
                routes.record_evidence(answered.trace, "ANSWER", f"answer-{api}", self.REPO_ID)
                rows = [row for row in self.evidence() if row["connection_id"] == connection["id"]]
                version = self.keys.require("hosted-one").current_version
                self.assertEqual([("hosted-one", version)] * 2, [(row["key_name"], row["key_version"]) for row in rows])
                self.assertEqual({1}, {row["cloud_route"] for row in rows})
                self.assertNotIn(SEEDED, json.dumps(rows))

    def test_cloud_off_locked_or_not_granted_means_the_provider_is_never_asked(self) -> None:
        provider = self.provider(reply=lambda system, user: self.plan_text)
        connection = hosted_connection("hosted-a", provider)
        self.store_connections(connection)
        routes = self.routes(provider)
        self.qualify(routes, connection, "planner")
        assign(self.db, [connection], {"planner": ["hosted-a"]})
        self.turn_cloud(on=False)
        for label, repository in (("off", self.REPO_ID),):
            with self.subTest(label=label), self.assertRaises(NoRoute) as caught:
                routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(repository))
            self.assertEqual("CLOUD_NOT_ALLOWED", caught.exception.trace.skipped[0].code)
        self.turn_cloud(lock=True)
        with self.assertRaises(NoRoute):
            routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID))
        store = SettingsStore(self.db)
        store.change({"cloud.air_gapped_lock": False}, based_on=store.current().version, actor="test", reason="test", may_remove_lock=True)
        self.turn_cloud(on=True, grant=False)
        from forgecommand.cloud_access import CloudAccess
        CloudAccess(self.db).revoke([self.REPO_ID], actor="test")
        with self.assertRaises(NoRoute) as caught:
            routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID))
        self.assertIn("not granted", caught.exception.trace.skipped[0].words)
        self.assertEqual([], provider.requests)
        self.turn_cloud()
        self.assertEqual("hosted-a", routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID)).entry.connection_id)

    def test_an_unqualified_hosted_entry_is_skipped_and_a_changed_model_or_api_makes_it_stale_but_a_new_key_version_does_not(self) -> None:
        provider = self.provider(reply=lambda system, user: self.plan_text)
        connection = hosted_connection("hosted-a", provider, effort="high")
        self.store_connections(connection)
        routes = self.routes(provider)
        assign(self.db, [connection], {"planner": ["hosted-a"]})
        with self.assertRaises(NoRoute) as caught:
            routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID))
        self.assertEqual("NOT_QUALIFIED", caught.exception.trace.skipped[0].code)
        self.assertIn("forgecommand jobs qualify hosted-a planner", caught.exception.trace.skipped[0].words)
        self.assertEqual([], provider.requests)
        self.qualify(routes, connection, "planner")
        self.assertTrue(routes.status(connection, "planner").ok)
        self.assertFalse(routes.status(connection, "reviewer").ok, "a qualification belongs to one job")
        # a new version of the key: the qualification stays valid (D-040)
        _info, pending, _hosts = self.keys.begin_rotation("hosted-one", value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")
        self.keys.commit_rotation("hosted-one", pending, hosts=None, actor="alex")
        self.assertTrue(routes.status(connection, "planner").ok)
        self.assertTrue(routes.status({**connection, "base_url": provider.base_url + "/"}, "planner").ok, "a trailing slash is the same address")
        self.assertTrue(routes.status({**connection, "base_url": provider.base_url.replace("localhost", "LOCALHOST")}, "planner").ok, "the host is compared in lower case")
        for change in ({"model": "model-two"}, {"effort": "low"}, {"base_url": "https://other.example.test/v1"}, {"base_url": provider.base_url + "/x"}, {"api": "anthropic-messages"}):
            with self.subTest(change=change):
                self.assertEqual("STALE_IDENTITY", routes.status({**connection, **change}, "planner").state)

    def test_the_identity_read_for_a_hosted_connection_has_no_key_in_it(self) -> None:
        provider = self.provider()
        identity = self.routes(provider).tool_identity(hosted_connection("hosted-a", provider))
        self.assertNotIn("hosted-one", json.dumps(identity))
        self.assertEqual({"kind", "api", "host", "base_url", "model", "effort"}, set(identity))

    def test_429_falls_through_with_the_retry_after_recorded_and_a_valid_answer_is_never_second_guessed(self) -> None:
        first = self.provider(reply=lambda system, user: self.plan_text)
        second = self.provider("anthropic-messages", reply=lambda system, user: self.plan_text)
        one, two = hosted_connection("hosted-a", first), hosted_connection("hosted-b", second)
        self.store_connections(one, two)
        routes = self.routes(first)
        routes.hosted_seams = {"context": first.client_context()}
        context = first.client_context()
        context.load_verify_locations(cafile=certificates()["ca.pem"])
        routes.hosted_seams = {"context": context}
        self.qualify(routes, one, "planner")
        self.qualify(routes, two, "planner")
        assign(self.db, [one, two], {"planner": ["hosted-a", "hosted-b"]})
        first.queue = [(429, {"Retry-After": "45"})]
        outcome = routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID))
        self.assertEqual("hosted-b", outcome.entry.connection_id)
        (unavailable,) = outcome.trace.unavailable
        self.assertEqual(("hosted-a", "HostedRateLimited", 45), (unavailable.connection_id, unavailable.code, unavailable.retry_after))
        routes.record_evidence(outcome.trace, "PLAN", "plan-1", self.REPO_ID)
        (row,) = self.evidence()
        self.assertEqual(45, json.loads(row["unavailable_json"])[0]["retry_after_seconds"])
        self.assertEqual(("hosted-one", self.keys.require("hosted-one").current_version), (row["key_name"], row["key_version"]))

    def test_a_refused_key_makes_the_entry_unavailable_with_the_command_until_a_new_version_is_in_place(self) -> None:
        provider = self.provider(reply=lambda system, user: self.plan_text)
        local = local_connection("local-a", "local-large")
        connection = hosted_connection("hosted-a", provider)
        self.store_connections(connection)
        routes = self.routes(provider)
        self.qualify(routes, connection, "planner")
        assign(self.db, [connection], {"planner": ["hosted-a"]})
        provider.queue = [(401, {})]
        with self.assertRaises(NoRoute) as caught:
            routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID))
        self.assertIn("refused the stored key `hosted-one`", str(caught.exception))
        self.assertIn("forgecommand secrets rotate hosted-one", str(caught.exception))
        self.assertNotIn(SEEDED, str(caught.exception))
        asked = len(provider.requests)
        with self.assertRaises(NoRoute) as again:                     # now skipped without calling the provider
            routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID))
        self.assertEqual(asked, len(provider.requests))
        self.assertEqual("KEY_REFUSED", again.exception.trace.skipped[0].code)
        entry = routes.overview()["jobs"][0]["entries"][0]
        self.assertEqual(("KEY_REFUSED", False, "hosted-one"), (entry["state"], entry["usable"], entry["key"]))
        self.assertIn("forgecommand secrets rotate hosted-one", entry["words"])
        _info, pending, _hosts = self.keys.begin_rotation("hosted-one", value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")
        self.keys.commit_rotation("hosted-one", pending, hosts=None, actor="alex")
        provider.key = SEEDED_NEW
        self.assertEqual("hosted-a", routes.planner_router().complete(REQUEST, risk_class="LOW", gate=routes.cloud_gate(self.REPO_ID)).entry.connection_id)
        del local

    def test_high_risk_planning_uses_only_the_first_usable_hosted_entry_and_a_failure_ends_the_list(self) -> None:
        first = self.provider(reply=lambda system, user: self.plan_text)
        second = self.provider(reply=lambda system, user: self.plan_text)
        one, two = hosted_connection("hosted-a", first), hosted_connection("hosted-b", second)
        self.store_connections(one, two)
        routes = self.routes(first)
        context = first.client_context()
        context.load_verify_locations(cafile=certificates()["ca.pem"])
        routes.hosted_seams = {"context": context}
        self.qualify(routes, one, "planner")
        self.qualify(routes, two, "planner")
        assign(self.db, [one, two], {"planner": ["hosted-a", "hosted-b"]})
        first.queue = [(503, {})]
        with self.assertRaises(NoRoute) as caught:
            routes.planner_router().complete(REQUEST, risk_class="HIGH", gate=routes.cloud_gate(self.REPO_ID))
        self.assertIn("first usable planner only", str(caught.exception))
        self.assertEqual([], second.requests)

    def test_a_secret_in_a_question_is_redacted_before_a_hosted_answerer_sees_it(self) -> None:
        provider = self.provider(reply=lambda system, user: "An answer.")
        connection = hosted_connection("hosted-a", provider)
        self.store_connections(connection)
        routes = self.routes(provider)
        self.qualify(routes, connection, "answerer")
        assign(self.db, [connection], {"answerer": ["hosted-a"]})
        token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        completion = AnswerModel(lambda: self.controller, jobs=routes).answer(f"Why does {token} fail?", CallHandle(), repository_id=self.REPO_ID)
        self.assertEqual("An answer.", completion.content)
        sent = json.dumps([json.loads(item["body"]) for item in provider.requests])
        self.assertNotIn(token, sent)
        self.assertNotIn(SEEDED, sent)

    def test_with_the_system_trust_store_pointed_at_a_private_authority_the_default_path_serves_a_call(self) -> None:
        provider = self.provider(reply=lambda system, user: "An answer.")
        connection = hosted_connection("hosted-a", provider)
        self.store_connections(connection)
        routes = JobRoutes(lambda: self.controller)           # no test seam: the TLS settings are the process's own
        self.qualify(routes, connection, "answerer")
        assign(self.db, [connection], {"answerer": ["hosted-a"]})
        with patch.dict(os.environ, {"SSL_CERT_FILE": certificates()["ca.pem"]}):
            self.assertEqual("An answer.", AnswerModel(lambda: self.controller, jobs=routes).answer("Why?", CallHandle(), repository_id=self.REPO_ID).content)
        with self.assertRaises(Exception):
            AnswerModel(lambda: self.controller, jobs=routes).answer("Why?", CallHandle(), repository_id=self.REPO_ID)      # (the system's authorities do not vouch for the test authority)


class EnvironmentReviewTests(Base):
    def test_a_hosted_entry_never_stands_in_for_the_configured_agent_tool_when_environment_work_is_reviewed(self) -> None:
        provider = self.provider()
        connection = hosted_connection("hosted-a", provider)
        self.store_connections(connection)
        self.turn_cloud()
        routes = self.routes(provider)
        self.qualify(routes, connection, "reviewer")
        assign(self.db, [connection], {"reviewer": ["hosted-a"]})
        self.controller._job_routes = routes
        endpoints, tool_models, trace = self.controller._environment_reviewer_list({"repository_id": self.REPO_ID})
        self.assertEqual(({}, frozenset()), (endpoints, tool_models))
        self.assertEqual(["NOT_FOR_ENVIRONMENT_REVIEW"], [item.code for item in trace.skipped])


if __name__ == "__main__":
    unittest.main()
