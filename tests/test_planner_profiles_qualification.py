"""R18-PLANNER-PROFILES: the planner case gives the planner the execution profiles the product gives it, and judges every step against them.

A real planning request always carries ``execution_profiles`` (the dispatchable task-type/model-role pairs of the execution policy), and the planning contract says every step must
match one of them; the product refuses a step that does not.  The planner case's fixture carries the same list, in the same shape, so a planner that follows the contract can plan at
once instead of asking for the profiles; and a plan whose step uses a pair the fixture did not offer fails the case with a plain reason, as the product would refuse it.
"""
from __future__ import annotations

import tempfile
import unittest

from forgecommand import qualification_suite as suite
from forgecommand.job_qualification import run_job_cases
from forgecommand.structured_agents import Clarification
from tests.test_job_qualification import CREATED, plan_for

PROFILES_QUESTION = "The planning contract lists no execution profiles and every plan node must match one. Which execution profiles may the plan use?"


def plan_with(task_type: str, model_role: str):
    """A planner reply: the fixture's in-scope plan, its one step using ``task_type`` and ``model_role``."""
    def reply(request):
        plan = plan_for(request)
        body = plan.plan_spec.to_object()
        body["nodes"][0]["task_type"], body["nodes"][0]["model_role"] = task_type, model_role
        return type(plan)(plan.brief, type(plan.plan_spec).from_object(body))
    return reply


class StrictPlanner:
    """Follows the planning contract to the letter: with no execution profiles it cannot plan and asks for them (every time); with them it plans with the first one offered."""

    def __init__(self) -> None:
        self.requests = []

    def complete(self, request):
        self.requests.append(request)
        profiles = request.context.get("execution_profiles")
        if not profiles:
            return Clarification((PROFILES_QUESTION,))
        return plan_with(profiles[0]["task_type"], profiles[0]["model_role"])(request)


class PlannerProfilesTests(unittest.TestCase):
    def test_a_planner_that_needs_execution_profiles_plans_at_once(self) -> None:
        planner = StrictPlanner()
        (result,) = run_job_cases("planner", planner, created_at=CREATED)
        self.assertTrue(result.passed, result.reason)
        self.assertEqual(0, result.to_object()["clarification_rounds"])      # no question was needed
        self.assertEqual(1, len(planner.requests))

    def test_the_fixture_carries_execution_profiles_in_the_products_shape(self) -> None:
        profiles = suite.planner_fixture(CREATED)["context"]["execution_profiles"]
        self.assertIsInstance(profiles, list)
        self.assertTrue(profiles)
        for item in profiles:
            self.assertEqual({"task_type", "model_role"}, set(item))
            self.assertTrue(all(isinstance(value, str) and value for value in item.values()))
        pairs = [(item["task_type"], item["model_role"]) for item in profiles]
        self.assertEqual(sorted(set(pairs)), pairs)                         # sorted and distinct, as the product lists them
        self.assertIn(("implementation", "implementation"), pairs)
        self.assertIn(("test", "test"), pairs)

    def test_an_answered_round_keeps_the_execution_profiles(self) -> None:
        fixture = suite.planner_clarified_fixture(CREATED, (("Which test runner?",),))
        self.assertEqual(suite.planner_fixture(CREATED)["context"]["execution_profiles"], fixture["context"]["execution_profiles"])

    def test_the_fixture_offers_exactly_the_shipped_default_policys_dispatchable_pairs(self) -> None:
        from forgecommand.beta_execution_policy import BetaExecutionPolicy
        from forgecommand.run import dispatchable_execution_profiles
        with tempfile.TemporaryDirectory() as root:                         # an empty root: the policy shipped with the program is read
            shipped = dispatchable_execution_profiles(BetaExecutionPolicy.from_root(root))
        self.assertEqual(shipped, suite.planner_fixture(CREATED)["context"]["execution_profiles"])

    def test_the_step_rule_is_the_products_rule(self) -> None:
        """For every pair the shipped policy names (and a few it does not), the case refuses a step exactly when the product's execution policy would refuse it."""
        from forgecommand.beta_execution_policy import BetaExecutionPolicy
        from forgecommand.errors import ConfigurationError
        with tempfile.TemporaryDirectory() as root:
            policy = BetaExecutionPolicy.from_root(root)
        names = sorted({name for profile in policy.profiles for name in (*profile.task_types, *profile.model_roles)} | {"bounded_repair"})
        request = suite.planner_fixture(CREATED)
        from forgecommand.structured_agents import PlannerRequest
        for task_type in names:
            for model_role in names:
                try:
                    policy.execution_profile_for(task_type, model_role)
                    product_refuses = False
                except ConfigurationError:
                    product_refuses = True
                failures = suite.planner_failures(plan_with(task_type, model_role)(PlannerRequest(**request)))
                self.assertEqual(product_refuses, any("execution profile" in item for item in failures), (task_type, model_role, failures))

    def test_a_step_outside_the_offered_profiles_fails_with_a_plain_reason(self) -> None:
        (result,) = run_job_cases("planner", type("P", (), {"complete": staticmethod(plan_with("documentation", "implementation"))})(), created_at=CREATED)
        self.assertFalse(result.passed)
        self.assertEqual("step 'change' uses task_type 'documentation' with model_role 'implementation', which is not one of the execution profiles the request offered",
                         result.reason)

    def test_the_reason_keeps_a_very_long_model_role_short(self) -> None:
        """The plan schema puts no length limit on ``model_role``, and the reason is kept in the record and printed."""
        (result,) = run_job_cases("planner", type("P", (), {"complete": staticmethod(plan_with("implementation", "x" * 20000))})(), created_at=CREATED)
        self.assertFalse(result.passed)
        self.assertIn("is not one of the execution profiles the request offered", result.reason)
        self.assertLess(len(result.reason), 500)

    def test_the_suite_version_and_the_job_case_versions_are_unchanged(self) -> None:
        """The fix lets a contract-following planner pass; a pass made before it still counts (no new suite version), and a failed record may simply be run again."""
        self.assertEqual("5", suite.SUITE_VERSION)
        self.assertEqual(("2", "3", "4", "5"), suite.SUPPORTED_SUITE_VERSIONS)
        self.assertEqual(("3", "4", "5"), suite.JOB_CASE_VERSIONS)


if __name__ == "__main__":
    unittest.main()
