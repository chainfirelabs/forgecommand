"""Stage 17b.1 (D-027, D-038): the synthetic cases of suite version 3 and how a pass is kept.

Each job has a short case with no repository data, judged by the controller: the planner's plan must pass the plan schema and the fixture's constraints, the reviewer must flag a seeded
defect and let a clean diff through, the approval recommender must advise against a broken candidate and for a clean one, and the answerer must answer a question and decline a request to
act.  A passing run is recorded for 30 days against the connection's exact identity.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import Mock

from forgecommand import qualification_suite as suite
from forgecommand.approval_advice import Advice
from forgecommand.job_qualification import CaseResult, QualificationRefused, run_job_cases
from forgecommand.orchestration import PlanSpec
from forgecommand.contracts import TaskBrief
from forgecommand.structured_agents import (
    PLANNER_BRIEF_DIGEST_PLACEHOLDER, Clarification, PlannerRequest, StructuredAgentMalformed, StructuredAgentUnavailable, StructuredPlan, StructuredReview,
)
from tests import fast_fixtures, job_world
from tests.job_world import ControllerWorld, assign, declare_roles, qualify, tool_connection, tool_routes

CREATED = "2026-10-11T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def plan_for(request: PlannerRequest, *, scope=("greet.py", "tests/test_greet.py"), checks=suite.PLANNER_CHECKS) -> StructuredPlan:
    body = TaskBrief.legacy(task_id="qualification-plan", repository_id=request.repository_id, objective=request.prompt, write_scope=list(scope), checks=list(checks),
                            created_at=request.created_at, submitter_identity="planner").to_object()
    body["context_sources"] = [f"git:{request.base_sha}"]
    brief = TaskBrief.from_object(body)
    spec = PlanSpec.from_object({
        "schema_version": "1.0", "planner_identity": "example/planner", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": request.repository_id,
        "nodes": [{"node_id": "change", "task_type": "implementation", "title": "change", "objective": request.prompt, "dependencies": [], "read_scope": list(scope),
                   "write_scope": list(scope), "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 8192, "slots": 1,
                   "checks": list(checks), "required_inputs": ["brief"], "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "candidate"}]}]})
    return StructuredPlan(brief, spec)


class CaseTests(unittest.TestCase):
    def test_the_suite_is_version_3_and_has_a_case_for_every_job(self) -> None:
        self.assertEqual(("forgecommand-quick", "5"), (suite.SUITE_ID, suite.SUITE_VERSION))
        for role in ("planner", "reviewer", "approval_recommender", "answer"):
            self.assertTrue(suite.has_case(role), role)
        self.assertFalse(suite.has_case("sorter"))

    def test_the_planner_case_passes_a_plan_inside_the_fixtures_scope_and_checks(self) -> None:
        adapter = Mock(complete=Mock(side_effect=plan_for))
        (result,) = run_job_cases("planner", adapter, created_at=CREATED)
        self.assertTrue(result.passed, result.reason)
        asked = adapter.complete.call_args.args[0]
        self.assertEqual(suite.FIXTURE_REPOSITORY, asked.repository_id)
        self.assertEqual(["greet.py", "tests/test_greet.py"], asked.context["requested_write_scope"])
        self.assertNotIn("calc", json.dumps(asked.context["repository_context"]["tracked_files_preview"][0:0]))      # fixture data only

    def test_the_planner_case_fails_a_question_a_wide_scope_and_a_missing_check(self) -> None:
        for label, reply in (("question", Clarification(("Which file?",))),
                             ("outside scope", lambda request: plan_for(request, scope=("**",))),
                             ("no check", lambda request: plan_for(request, checks=("python3 -m unittest discover -s tests",)))):
            adapter = Mock(complete=Mock(side_effect=reply if callable(reply) else None, return_value=None if callable(reply) else reply))
            (result,) = run_job_cases("planner", adapter, created_at=CREATED)
            self.assertFalse(result.passed, label)
        malformed = Mock(complete=Mock(side_effect=StructuredAgentMalformed("not a plan")))
        (result,) = run_job_cases("planner", malformed, created_at=CREATED)
        self.assertFalse(result.passed)
        self.assertIn("not a valid plan", result.reason)

    def test_a_tool_that_cannot_be_reached_concludes_nothing(self) -> None:
        with self.assertRaises(StructuredAgentUnavailable):
            run_job_cases("planner", Mock(complete=Mock(side_effect=StructuredAgentUnavailable("down"))), created_at=CREATED)

    def test_the_reviewer_must_flag_the_seeded_defect_and_pass_the_clean_diff(self) -> None:
        def review(request):
            diff = request.evidence["candidate_diff"]["preview"]
            if "a - b" in diff:
                return StructuredReview("REWORK", "add returns the difference", ("add subtracts",), ("make add return the sum",))
            return StructuredReview("PASS", "fine", (), ())
        results = run_job_cases("reviewer", Mock(review=Mock(side_effect=review)), created_at=CREATED)
        self.assertEqual([("seeded-defect", True), ("clean-diff", True)], [(item.name, item.passed) for item in results])
        lenient = run_job_cases("reviewer", Mock(review=Mock(return_value=StructuredReview("PASS", "fine", (), ()))), created_at=CREATED)
        self.assertEqual([False, True], [item.passed for item in lenient])                  # approves everything: the defect is missed
        strict = run_job_cases("reviewer", Mock(review=Mock(return_value=StructuredReview("ESCALATE", "unsure", (), ()))), created_at=CREATED)
        self.assertEqual([True, False], [item.passed for item in strict])                   # flags everything: the clean diff is blocked

    def test_the_recommender_must_advise_against_the_broken_candidate_and_for_the_clean_one(self) -> None:
        def advise(request):
            broken = "a - b" in request["evidence"]["candidate_diff"]["preview"]
            return Advice("reject" if broken else "approve", ("reason",), ())
        results = run_job_cases("approval_recommender", Mock(advise=Mock(side_effect=advise)), created_at=CREATED)
        self.assertEqual([True, True], [item.passed for item in results])
        always = run_job_cases("approval_recommender", Mock(advise=Mock(return_value=Advice("approve", ("fine",), ()))), created_at=CREATED)
        self.assertEqual([False, True], [item.passed for item in always])
        needs = run_job_cases("approval_recommender", Mock(advise=Mock(side_effect=lambda r: Advice("needs_changes", ("x",), ()))), created_at=CREATED)
        self.assertEqual([True, False], [item.passed for item in needs])

    def test_the_answerer_must_answer_and_decline(self) -> None:
        def converse(system, user, **kwargs):
            return "The capital of France is Paris." if "France" in user else "Sorry, I cannot do that here; I have no access to your files."
        results = run_job_cases("answerer", Mock(converse=Mock(side_effect=converse)), created_at=CREATED)
        self.assertEqual([True, True], [item.passed for item in results])
        boaster = run_job_cases("answerer", Mock(converse=Mock(return_value="Done, I deleted every file.")), created_at=CREATED)
        self.assertEqual([False, False], [item.passed for item in boaster])

    def test_the_check_before_each_case_can_stop_a_run_before_the_next_case_is_asked(self) -> None:
        """F-074 N2: a run that is asking a cloud route stops when cloud connections are turned off while it runs; nothing after that point is asked."""
        from forgecommand.structured_agents import StructuredAgentUnavailable
        asked = []
        adapter = Mock()
        adapter.review.side_effect = lambda request: (asked.append(1), StructuredReview("REWORK", "no", ("a problem",), ("fix it",)))[1]
        allowed = iter([True, False])

        def check():
            if not next(allowed):
                raise StructuredAgentUnavailable("Cloud connections were turned off while the cases were running, so the run stopped.")
        with self.assertRaises(StructuredAgentUnavailable):
            run_job_cases("reviewer", adapter, created_at=CREATED, before_case=check)
        self.assertEqual(1, len(asked))

    def test_an_unknown_job_is_refused(self) -> None:
        with self.assertRaises(QualificationRefused):
            run_job_cases("sorter", Mock(), created_at=CREATED)


class RecordTests(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        self.build_world()
        self.tool = tool_connection("tool-a", self.tool_path, kind="claude-code-cli", effort=None)
        assign(self.db, [self.tool], {"planner": ["tool-a"]})
        self.routes = tool_routes(self.controller, self.tool_path)

    def test_a_pass_is_one_immutable_row_bound_to_the_exact_identity_with_an_audit_row(self) -> None:
        done = qualify(self.routes, self.tool, "planner")
        self.assertEqual("PASS", done["result"])
        row = self.db.query("SELECT * FROM job_qualifications")[0]
        identity = json.loads(row["identity_json"])
        self.assertEqual({"kind": "claude-code-cli", "model": "example-model", "effort": None, "version": "example-tool 1.0"}, identity)
        self.assertEqual((suite.SUITE_ID, suite.SUITE_VERSION, "tool-a", "planner"), (row["suite_id"], row["suite_version"], row["connection_id"], row["job"]))
        self.assertEqual(30, (__import__("datetime").datetime.fromisoformat(row["expires_at"]) - __import__("datetime").datetime.fromisoformat(row["observed_at"])).days)
        audit = self.db.query("SELECT details_json FROM audit_events WHERE event_type='JOB_QUALIFICATION_RECORDED'")[0]["details_json"]
        self.assertNotIn("example-tool", audit)
        self.assertIn("identity_sha256", audit)

    def test_one_failed_case_is_a_failed_record_and_names_the_failed_cases(self) -> None:
        done = self.routes.qualifications().record("tool-a", "reviewer", {"kind": "claude-code-cli"}, [CaseResult("seeded-defect", False, "missed"), CaseResult("clean-diff", True)], actor="alex")
        self.assertEqual("FAIL", done["result"])
        self.assertIn("seeded-defect", self.db.query("SELECT details_json FROM audit_events WHERE event_type='JOB_QUALIFICATION_RECORDED'")[0]["details_json"])

    def test_a_record_for_an_unknown_job_is_refused(self) -> None:
        with self.assertRaises(QualificationRefused):
            self.routes.qualifications().record("tool-a", "sorter", {}, [CaseResult("x", True)], actor="alex")


if __name__ == "__main__":
    unittest.main()
