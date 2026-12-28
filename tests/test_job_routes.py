"""Stage 17b.1 (D-027, D-028, D-038): the stored job lists as entries, their readiness, the cloud gate read fresh before each cloud entry, and the route evidence.

A real controller database and settings; the tool program is a fake file whose version comes from a fake runner, local models are judged by a fake Fleet verdict, and no process is
started and no model is called.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

from forgecommand import agent_routing as routing
from forgecommand.agent_routing import NoRoute
from forgecommand.cloud_access import CloudAccess
from forgecommand.connections import JOBS
from forgecommand.job_qualification import QUALIFIED
from forgecommand.job_routes import JobRoutes
from forgecommand.qualification_gate import NO_ACTIVE_FLEET_EPOCH, QualificationVerdict, RUNTIME_IDENTITY_MISMATCH
from forgecommand.structured_agents import Clarification, PlannerRequest, StructuredAgentUnavailable
from tests import fast_fixtures, job_world
from tests.job_world import ControllerWorld, assign, declare_roles, local_connection, qualify, tool_connection, tool_routes

REQUEST = PlannerRequest("example/repo", "a" * 40, "Improve tests", {}, "2026-09-23T00:00:00+00:00")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Base(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        self.tool = tool_connection("tool-a", self.tool_path, kind="claude-code-cli", effort="high")
        self.local = local_connection("local-a", "local-large")
        declare_roles(self.controller, "local-large", "planner", "reviewer", "approval_recommender", "answer")
        self.verdict = QualificationVerdict(True, QUALIFIED, "q-1", "a" * 64)
        self.qualifier = Mock(side_effect=lambda *args, **kwargs: self.verdict)
        self.clock_now = datetime(2026, 10, 11, tzinfo=UTC)
        self.routes = self.new_routes()

    def new_routes(self, **kwargs) -> JobRoutes:
        routes = tool_routes(self.controller, self.tool_path, qualifier=self.qualifier, **kwargs)
        routes._clock = lambda: self.clock_now
        return routes


class FreshInstallTests(Base):
    def test_nothing_is_assumed(self) -> None:
        for job in JOBS:
            self.assertEqual([], self.routes.entries(job))
        overview = self.routes.overview()
        self.assertEqual(([], False), (overview["connections"], any(item["assigned"] for item in overview["jobs"])))
        self.assertEqual([False] * 4, [item["usable"] for item in overview["jobs"]])
        self.assertIn("nobody assigned", overview["jobs"][0]["list_words"])
        with self.assertRaises(NoRoute) as raised:
            self.routes.planner_router().complete(REQUEST, risk_class="LOW")
        self.assertIn("no planner is assigned", str(raised.exception))

    def test_an_unreadable_settings_record_uses_no_model(self) -> None:
        assign(self.db, [self.local], {"planner": ["local-a"]})
        with sqlite3.connect(self.db.path) as connection:
            connection.execute("DROP TRIGGER controller_settings_versions_immutable_update")
            connection.execute("UPDATE controller_settings_versions SET document_digest=?", ("0" * 64,))
        with self.assertRaisesRegex(StructuredAgentUnavailable, "could not be read safely"):
            self.routes.entries("planner")


class ReadinessTests(Base):
    def setUp(self) -> None:
        super().setUp()
        assign(self.db, [self.tool, self.local], {"planner": ["tool-a", "local-a"]})

    def codes(self, job: str = "planner") -> list[tuple[str, str | None]]:
        return [(entry.connection_id, (entry.ready(entry) or (None,))[0]) for entry in self.routes.entries(job)]

    def test_a_tool_is_not_qualified_until_it_passes_and_then_is(self) -> None:
        self.assertEqual([("tool-a", "NOT_QUALIFIED"), ("local-a", None)], self.codes())
        qualify(self.routes, self.tool, "planner", passed=False)
        self.assertEqual("NOT_QUALIFIED", self.codes()[0][1])
        qualify(self.routes, self.tool, "planner")
        self.assertEqual([("tool-a", None), ("local-a", None)], self.codes())

    def test_a_qualification_belongs_to_one_job(self) -> None:
        qualify(self.routes, self.tool, "planner")
        assign(self.db, [self.tool, self.local], {"planner": ["tool-a"], "reviewer": ["tool-a"]})
        self.assertEqual("NOT_QUALIFIED", self.codes("reviewer")[0][1])
        self.assertIsNone(self.codes("planner")[0][1])

    def test_a_changed_model_effort_or_tool_version_makes_the_entry_stale(self) -> None:
        qualify(self.routes, self.tool, "planner")
        self.assertIsNone(self.codes()[0][1])
        self.routes = self.new_routes(version="example-tool 2.0")
        self.assertEqual("STALE_IDENTITY", self.codes()[0][1])
        self.routes = self.new_routes()
        self.assertIsNone(self.codes()[0][1])                                   # the same identity again counts again
        assign(self.db, [{**self.tool, "model": "another-model"}, self.local], {"planner": ["tool-a", "local-a"]})
        self.assertEqual("STALE_IDENTITY", self.codes()[0][1])
        assign(self.db, [{**self.tool, "effort": "low"}, self.local], {"planner": ["tool-a", "local-a"]})
        self.assertEqual("STALE_IDENTITY", self.codes()[0][1])

    def test_a_qualification_lasts_thirty_days(self) -> None:
        qualify(self.routes, self.tool, "planner")
        self.clock_now += timedelta(days=29)
        self.assertIsNone(self.codes()[0][1])
        status = self.routes.status(self.tool, "planner")
        self.assertTrue(status.ok and status.expiring)                          # Status warns in the last seven days
        self.clock_now += timedelta(days=2)
        self.assertEqual("EXPIRED", self.codes()[0][1])
        self.assertIn("expired", self.routes.status(self.tool, "planner").words)

    def test_a_tool_that_cannot_be_identified_is_never_qualified(self) -> None:
        qualify(self.routes, self.tool, "planner")
        from forgecommand import agent_tools
        gone = JobRoutes(lambda: self.controller, qualifier=self.qualifier, versions=agent_tools.VersionReader(runner=Mock(side_effect=OSError("cannot start")), which=lambda _name: self.tool_path))
        gone._clock = lambda: self.clock_now
        status = gone.status(self.tool, "planner")
        self.assertEqual("IDENTITY_UNREADABLE", status.state)

    def test_an_unreadable_identity_has_its_own_skip_code_and_stops_high_risk_planning_while_a_verdict_does_not(self) -> None:
        """F-074 S1: a missing program or a version that cannot be read is IDENTITY_UNREADABLE, which ends a high-risk walk; a durable verdict (not qualified, stale) is a plain skip."""
        from forgecommand import agent_tools
        qualify(self.routes, self.tool, "planner")
        gone = JobRoutes(lambda: self.controller, qualifier=self.qualifier, versions=agent_tools.VersionReader(runner=Mock(side_effect=OSError("cannot start")), which=lambda _name: self.tool_path),
                         tool_seams={"which": lambda _name: self.tool_path})
        gone._clock = lambda: self.clock_now
        entries = gone.entries("planner")
        self.assertEqual("IDENTITY_UNREADABLE", entries[0].ready(entries[0])[0])
        local_answer = Mock(complete=Mock(return_value=Clarification(("Which file?",))))
        entries[1] = routing.RouteEntry(**{**entries[1].__dict__, "adapter": local_answer})
        with self.assertRaises(NoRoute) as raised:
            routing.PlannerRouter(entries).complete(REQUEST, risk_class="HIGH")
        local_answer.complete.assert_not_called()
        self.assertIn("never falls through", str(raised.exception))
        outcome = routing.PlannerRouter(entries).complete(REQUEST, risk_class="LOW")      # lower risk moves on to the next entry
        self.assertEqual("local-a", outcome.entry.connection_id)

    def test_a_kind_that_cannot_be_isolated_is_never_qualified_or_used_and_says_why(self) -> None:
        """F-074 S5."""
        gemini = tool_connection("tool-g", self.tool_path, kind="gemini-cli", effort=None)
        assign(self.db, [gemini, self.local], {"planner": ["tool-g", "local-a"]})
        status = self.routes.status(gemini, "planner")
        self.assertEqual("NOT_QUALIFIED", status.state)
        self.assertIn("cannot make it a read-only model call", status.words)
        refusal = self.routes.assignment_refusal("planner", ["tool-g"])
        self.assertEqual("JOB_NOT_QUALIFIED", refusal[0])
        entries = self.routes.entries("planner")
        self.assertEqual("NOT_QUALIFIED", entries[0].ready(entries[0])[0])

    def test_a_local_model_is_judged_by_the_fleet_for_the_jobs_role(self) -> None:
        self.assertIsNone(self.codes()[1][1])
        self.assertEqual("planner", self.qualifier.call_args.kwargs["role"])
        self.verdict = QualificationVerdict(False, NO_ACTIVE_FLEET_EPOCH)
        self.assertEqual("NOT_QUALIFIED", self.codes()[1][1])
        self.assertIn("no Fleet has been activated", self.routes.status(self.local, "planner").words)
        self.verdict = QualificationVerdict(False, RUNTIME_IDENTITY_MISMATCH)
        self.assertEqual("STALE_IDENTITY", self.codes()[1][1])
        self.verdict = QualificationVerdict(True, QUALIFIED, "q-1", "a" * 64)
        assign(self.db, [self.tool, self.local], {"answerer": ["local-a"]})
        self.assertIsNone(self.codes("answerer")[0][1])
        self.assertEqual("answer", self.qualifier.call_args.kwargs["role"])       # the answerer's stored role name is unchanged

    def test_a_local_model_whose_endpoint_does_not_declare_the_role_or_is_not_configured_is_not_used(self) -> None:
        assign(self.db, [self.tool, local_connection("local-b", "endpoint-that-is-not-configured")], {"planner": ["local-b"]})
        self.assertEqual("UNKNOWN_CONNECTION", self.codes()[0][1])
        self.assertIn("not configured", self.routes.status(self.routes.record().connections[0], "planner").words)
        assign(self.db, [self.tool, local_connection("local-c", "local-small")], {"planner": ["local-c"]})
        self.assertIn("does not declare the 'planner' role", self.routes.status(self.routes.record().connections[0], "planner").words)

    def test_the_overview_marks_the_first_usable_entry_and_the_expiring_one(self) -> None:
        qualify(self.routes, self.tool, "planner")
        self.turn_cloud()
        overview = self.routes.overview()
        planner = overview["jobs"][0]
        self.assertEqual((0, True), (planner["in_use"], planner["usable"]))
        self.assertEqual([True, False], [item["in_use"] for item in planner["entries"]])
        self.assertEqual(QUALIFIED, planner["entries"][0]["state"])
        self.clock_now += timedelta(days=26)
        self.assertTrue(self.routes.overview()["jobs"][0]["entries"][0]["expiring"])

    def test_cloud_entries_are_unusable_in_the_overview_while_cloud_is_off_or_locked(self) -> None:
        qualify(self.routes, self.tool, "planner")
        planner = self.routes.overview()["jobs"][0]
        self.assertEqual((1, "CLOUD_OFF"), (planner["in_use"], planner["entries"][0]["state"]))     # the local model is the first usable entry
        self.assertIn("cloud connections are off", planner["entries"][0]["words"])
        self.turn_cloud(lock=True)
        self.assertIn("air-gapped lock is on", self.routes.overview()["jobs"][0]["entries"][0]["words"])


class CloudGateTests(Base):
    def setUp(self) -> None:
        super().setUp()
        assign(self.db, [self.tool, self.local], {"planner": ["tool-a", "local-a"]})
        qualify(self.routes, self.tool, "planner")

    def refused(self, repository: str | None = None) -> tuple[str, str] | None:
        gate = self.routes.cloud_gate(repository or self.REPO_ID)
        entry = self.routes.entries("planner")[0]
        return gate(entry)

    def test_every_reason_a_cloud_entry_is_refused_is_in_words_and_a_local_entry_is_never_refused(self) -> None:
        self.assertEqual("CLOUD_NOT_ALLOWED", self.refused()[0])
        self.assertIn("cloud connections are off", self.refused()[1])
        self.turn_cloud(grant=False)
        self.assertIn("not granted cloud access", self.refused()[1])
        self.assertIsNone(self.routes.cloud_gate(self.REPO_ID)(self.routes.entries("planner")[1]))
        CloudAccess(self.db).grant([self.REPO_ID], actor="test")
        self.assertIsNone(self.refused())
        self.assertIn("not granted", self.refused("unregistered/project")[1])
        self.turn_cloud(on=True, lock=True, grant=False)
        self.assertIn("air-gapped lock", self.refused()[1])

    def test_the_decision_is_read_again_before_every_cloud_entry(self) -> None:
        """Two cloud entries; the project's grant is withdrawn while the first is being asked, so the second is skipped without being asked."""
        second = tool_connection("tool-b", self.tool_path, kind="claude-code-cli", effort=None, model="other-model")
        assign(self.db, [self.tool, second, self.local], {"planner": ["tool-a", "tool-b", "local-a"]})
        qualify(self.routes, second, "planner")
        self.turn_cloud()
        calls = []

        def first_down(request):
            calls.append("tool-a")
            CloudAccess(self.db).revoke([self.REPO_ID], actor="test")
            raise StructuredAgentUnavailable("the first cloud entry is down")

        entries = self.routes.entries("planner")
        entries[0] = routing.RouteEntry(**{**entries[0].__dict__, "adapter": Mock(complete=Mock(side_effect=first_down))})
        entries[1] = routing.RouteEntry(**{**entries[1].__dict__, "adapter": Mock(complete=Mock(side_effect=AssertionError("must not be asked")))})
        entries[2] = routing.RouteEntry(**{**entries[2].__dict__, "adapter": Mock(complete=Mock(return_value=Clarification(("Which file?",))))})
        outcome = routing.PlannerRouter(entries).complete(REQUEST, risk_class="LOW", gate=self.routes.cloud_gate(self.REPO_ID))
        self.assertEqual("local-a", outcome.entry.connection_id)
        self.assertEqual(["tool-a"], calls)
        self.assertEqual([("tool-b", "CLOUD_NOT_ALLOWED")], [(item.connection_id, item.code) for item in outcome.trace.skipped])
        self.assertIn("not granted", outcome.trace.skipped[0].words)

    def test_a_request_that_chose_cloud_for_a_new_project_is_allowed_under_the_same_gate(self) -> None:
        self.turn_cloud(grant=False)
        gate = self.routes.cloud_gate("local/new-project", chosen=True)
        self.assertIsNone(gate(self.routes.entries("planner")[0]))

    def test_policy_and_local_only_gates(self) -> None:
        entry = self.routes.entries("planner")[0]
        self.assertEqual("LOCAL_ONLY", JobRoutes.local_only_gate()(entry)[0])
        self.assertIsNone(JobRoutes.local_only_gate()(self.routes.entries("planner")[1]))
        effective = Mock(allowlist_refusal=Mock(return_value="provider 'anthropic' is not in the allowlist"))
        refusal = JobRoutes.allowlist_gate(effective)(entry)
        self.assertEqual("POLICY_ALLOWLIST", refusal[0])
        effective.allowlist_refusal.assert_called_once_with({"provider": "anthropic", "model": "example-model", "runtime": "claude-code-cli-v1", "machine": "local"})
        self.assertIsNone(JobRoutes.allowlist_gate(None)(entry))
        first = JobRoutes.combine(None, JobRoutes.local_only_gate(), JobRoutes.allowlist_gate(effective))(entry)
        self.assertEqual("LOCAL_ONLY", first[0])


class EvidenceTests(Base):
    def test_which_entry_answered_and_who_was_skipped_is_recorded_and_cannot_be_edited(self) -> None:
        assign(self.db, [self.tool, self.local], {"planner": ["tool-a", "local-a"]})
        entries = self.routes.entries("planner")
        entries[1] = routing.RouteEntry(**{**entries[1].__dict__, "adapter": Mock(complete=Mock(return_value=Clarification(("Which file?",))))})
        outcome = routing.PlannerRouter(entries).complete(REQUEST, risk_class="LOW", gate=self.routes.cloud_gate(self.REPO_ID))
        self.routes.record_evidence(outcome.trace, "PLAN", "planner-abc", self.REPO_ID)
        row = self.db.query("SELECT * FROM job_route_evidence")[0]
        self.assertEqual(("planner", "PLAN", "planner-abc", "USED", "local-a", 1, 0), (row["job"], row["subject_kind"], row["subject_id"], row["outcome"], row["connection_id"], row["list_position"], row["cloud_route"]))
        self.assertEqual(64, len(row["list_digest"]))
        self.assertEqual(["tool-a"], [item["connection_id"] for item in json.loads(row["skipped_json"])])
        self.assertEqual(["NOT_QUALIFIED"], [item["reason_code"] for item in json.loads(row["skipped_json"])])

    def test_evidence_that_cannot_be_written_never_changes_a_call(self) -> None:
        trace = routing.Trace("planner", "0" * 64, 0)
        self.routes.record_evidence(trace, "NOT_A_KIND", "x")                     # refused by the table's own rule, silently
        self.assertEqual([], self.db.query("SELECT * FROM job_route_evidence"))


if __name__ == "__main__":
    unittest.main()
