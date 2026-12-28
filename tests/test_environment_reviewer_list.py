"""Stage 17b.1 (D-038): the environment saga's reviewer is chosen from the reviewer job list.

Each entry of the list is checked the way automated review checks it: qualified for the reviewer job, and, for a cloud route, allowed by the cloud decision read from durable state now.
Only the usable entries may review environment work, in list order; with none, no reviewer is called and a person reviews.  The Fleet selection that follows applies its own proofs
unchanged to the entries that remain (see the environment saga tests).
"""
from __future__ import annotations

import unittest

from forgecommand import agent_routing as routing
from forgecommand.environment_saga import EnvironmentSagaMixin
from forgecommand.qualification_gate import QualificationVerdict
from tests import fast_fixtures, job_world
from tests.job_world import ControllerWorld, assign, declare_roles, local_connection, tool_connection, tool_routes

REAL = EnvironmentSagaMixin.__dict__["_environment_reviewer_list"]      # (the suites that exercise the saga itself replace this with a permissive one)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ReviewerListTests(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        declare_roles(self.controller, "local-large", "reviewer")
        self.qualified = {"local-large"}
        self.controller._job_routes = tool_routes(self.controller, self.tool_path, qualifier=self.qualifier)
        self.node = {"repository_id": self.REPO_ID}

    def qualifier(self, connection, settings, *, endpoint_id, capability_id, role, now, min_kind, controller_build):
        self.assertEqual("reviewer", role)
        return QualificationVerdict(True, "QUALIFIED", "q-" + endpoint_id) if endpoint_id in self.qualified else QualificationVerdict(False, "NO_FRESH_EXACT_QUALIFICATION")

    def listed(self):
        return REAL(self.controller, self.node)

    def test_a_fresh_install_has_nobody_to_review_environment_work(self) -> None:
        endpoints, models, trace = self.listed()
        self.assertEqual(({}, frozenset(), 0, []), (endpoints, models, trace.entries, trace.skipped))

    def test_a_qualified_local_model_may_review_and_keeps_its_place_in_the_list(self) -> None:
        tool = tool_connection("tool-one", self.tool_path)
        assign(self.db, [tool, local_connection("local-one", "local-large")], {"reviewer": ["tool-one", "local-one"]})
        job_world.qualify(self.controller._job_routes, tool, "reviewer")
        self.turn_cloud(on=False)
        endpoints, models, trace = self.listed()
        self.assertEqual({"local-large": 1}, endpoints)                       # position 1: the tool before it is skipped, not removed
        self.assertEqual(frozenset(), models)
        self.assertEqual(["CLOUD_NOT_ALLOWED"], [item.code for item in trace.skipped])

    def test_a_cloud_tool_is_usable_only_while_the_cloud_decision_allows_the_project(self) -> None:
        tool = tool_connection("tool-one", self.tool_path)
        assign(self.db, [tool], {"reviewer": ["tool-one"]})
        job_world.qualify(self.controller._job_routes, tool, "reviewer")
        self.turn_cloud(on=True)
        endpoints, models, trace = self.listed()
        self.assertEqual(({}, frozenset({"example-model"}), []), (endpoints, models, trace.skipped))
        self.turn_cloud(on=False)
        endpoints, models, trace = self.listed()                            # read again: a decision that changed is honoured at once
        self.assertEqual(({}, frozenset()), (endpoints, models))
        self.assertEqual("CLOUD_NOT_ALLOWED", trace.skipped[0].code)

    def test_an_unqualified_entry_is_skipped_with_its_reason(self) -> None:
        assign(self.db, [local_connection("local-one", "local-large")], {"reviewer": ["local-one"]})
        self.qualified = set()
        endpoints, _models, trace = self.listed()
        self.assertEqual({}, endpoints)
        self.assertEqual([routing.NOT_QUALIFIED], [item.code for item in trace.skipped])

    def test_a_connection_that_is_no_longer_there_is_skipped_never_guessed(self) -> None:
        assign(self.db, [local_connection("local-one", "no-such-endpoint")], {"reviewer": ["local-one"]})
        endpoints, _models, trace = self.listed()
        self.assertEqual({}, endpoints)
        self.assertEqual(1, len(trace.skipped))


if __name__ == "__main__":
    unittest.main()
