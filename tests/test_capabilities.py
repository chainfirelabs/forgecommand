import unittest

from forgecommand.capabilities import (
    CapabilityRequirement, WorkerCapability, select_capability,
)
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID


NOW = "2026-09-18T12:00:00+00:00"


def capability(name: str, **overrides):
    values = {
        "capability_id": name,
        "runtime_adapter": PANE_ADAPTER_ID,
        "model_identity": name,
        "model_roles": ("implementation",),
        "availability": "AVAILABLE",
        "dispatchable": True,
        "slot_count": 2,
        "context_capacity": 65536,
        "tool_permissions": ("read", "edit", "write", "bash"),
        "repository_access": ("*",),
        "max_risk": "HIGH",
        "current_load": 0,
        "cost_rank": 10,
        "reliability_successes": 5,
        "reliability_failures": 0,
        "observed_at": NOW,
        "stale_after": "2026-09-18T12:10:00+00:00",
        "evidence": {},
    }
    values.update(overrides)
    return WorkerCapability(**values)


def requirement(**overrides):
    values = {
        "repository_id": "owner/repo",
        "model_role": "implementation",
        "required_tools": ("read", "edit"),
        "minimum_context": 32768,
        "risk_class": "MEDIUM",
    }
    values.update(overrides)
    return CapabilityRequirement(**values)


class CapabilitySelectionTests(unittest.TestCase):
    def test_selects_cheapest_capable_worker(self):
        selected = select_capability([
            capability("expensive", cost_rank=20),
            capability("cheap", cost_rank=5),
        ], requirement(), now=NOW)

        self.assertEqual(selected.selected.capability_id, "cheap")

    def test_falls_back_when_cheapest_worker_lacks_capability(self):
        selected = select_capability([
            capability("cheap", cost_rank=1, tool_permissions=("read",)),
            capability("fallback", cost_rank=20),
        ], requirement(), now=NOW)

        self.assertEqual(selected.selected.capability_id, "fallback")
        self.assertIn("missing_tools:edit", selected.exclusions["cheap"])

    def test_capacity_and_staleness_fail_closed(self):
        selected = select_capability([
            capability("full", current_load=2),
            capability("stale", stale_after=NOW),
        ], requirement(), now=NOW)

        self.assertIsNone(selected.selected)
        self.assertIn("capacity_exhausted", selected.exclusions["full"])
        self.assertIn("stale", selected.exclusions["stale"])

    def test_repository_context_and_risk_are_enforced(self):
        selected = select_capability([
            capability("wrong-repo", repository_access=("other/repo",)),
            capability("low-risk", max_risk="LOW"),
        ], requirement(risk_class="HIGH"), now=NOW)

        self.assertIsNone(selected.selected)
        self.assertIn("repository_access_denied", selected.exclusions["wrong-repo"])
        self.assertIn("risk_exceeds_capability", selected.exclusions["low-risk"])

    def test_tier_selection_allows_promotion_but_never_downgrade(self):
        selected = select_capability([
            capability("luna", capability_tier="luna", cost_rank=1),
            capability("terra", capability_tier="terra", cost_rank=20),
        ], requirement(minimum_tier="sol"), now=NOW)
        self.assertEqual(selected.selected.capability_id, "terra")
        self.assertEqual(selected.exclusions["luna"], ("tier_below_required",))
        self.assertIsNone(select_capability(
            [capability("luna", capability_tier="luna")], requirement(minimum_tier="sol"), now=NOW,
        ).selected)

    def test_deep_model_cannot_be_selected_as_implementation_executor(self):
        deep = capability("local-large", model_roles=("analysis", "diagnostic", "planning", "review"), capability_tier="sol")
        selected = select_capability([deep], requirement(model_role="implementation"), now=NOW)
        self.assertIsNone(selected.selected)
        self.assertIn("model_role_mismatch", selected.exclusions["local-large"])

    def test_deep_model_remains_available_for_planning_and_review(self):
        deep = capability("local-large", model_roles=("analysis", "diagnostic", "planning", "review"), capability_tier="sol")
        selected = select_capability([deep], requirement(model_role="planning", minimum_tier="sol"), now=NOW)
        self.assertEqual(selected.selected.capability_id, "local-large")

    def test_local_only_availability_keeps_mid_model_out_of_execution_and_blocks_unavailable_work(self):
        unavail_model = capability("unavail_model", availability="UNAVAILABLE", capability_tier="terra",
                             model_roles=("implementation", "refactor", "bounded_repair"))
        model_b = capability("example-model-b", capability_tier="luna", cost_rank=1,
                            model_roles=("implementation", "test", "verification", "documentation"),
                            max_risk="MEDIUM")
        model_c = capability("example-model-c", capability_tier="sol", cost_rank=2,
                            model_roles=("analysis", "diagnostic", "planning", "review"))
        routine = select_capability([unavail_model, model_b, model_c], requirement(),now=NOW)
        self.assertEqual(routine.selected.capability_id, "example-model-b")
        complex_work = select_capability(
            [unavail_model, model_b, model_c], requirement(minimum_tier="terra"), now=NOW,
        )
        self.assertIsNone(complex_work.selected)
        self.assertIn("availability=UNAVAILABLE", complex_work.exclusions["unavail_model"])
        self.assertIn("tier_below_required", complex_work.exclusions["example-model-b"])
        self.assertIn("model_role_mismatch", complex_work.exclusions["example-model-c"])


if __name__ == "__main__":
    unittest.main()
