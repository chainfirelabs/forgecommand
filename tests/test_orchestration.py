import unittest
from datetime import UTC, datetime

from forgecommand.contracts import TaskBrief
from forgecommand.errors import ConfigurationError
from forgecommand.orchestration import PlanSpec, create_minimal_plan, create_plan_from_spec
from forgecommand.repository_context import RepositoryContext


class OrchestrationTests(unittest.TestCase):
    def brief(self):
        return TaskBrief.legacy(
            task_id="demo", repository_id="owner/repo", objective="Implement feature",
            write_scope=["src/**", "tests/**"], checks=["python -m unittest"],
            created_at=datetime(2026, 9, 18, tzinfo=UTC).isoformat(),
        )

    def context(self):
        return RepositoryContext(
            "context-1", "owner/repo", "a" * 40, "b" * 64,
            {"schema_version": "1.0"}, "now", "later",
        )

    def node(self, node_id, write_scope, *, dependencies=None, inputs=None, output=None):
        return {
            "node_id": node_id, "task_type": "implementation", "title": node_id,
            "objective": f"Implement {node_id}", "dependencies": dependencies or [],
            "read_scope": ["**"], "write_scope": write_scope,
            "required_tools": ["read", "edit", "write", "bash"],
            "model_role": "implementation", "minimum_context": 32768, "slots": 1,
            "checks": ["python -m unittest"],
            "required_inputs": inputs or ["brief", "repository_context"],
            "outputs": [{
                "artifact_id": output or f"{node_id}-candidate",
                "media_type": "application/vnd.git.commit", "description": f"{node_id} result",
            }],
        }

    def spec_body(self, nodes):
        brief = self.brief()
        return {
            "schema_version": "1.0", "planner_identity": "codex-planner",
            "brief_digest": brief.digest, "repository_id": brief.repository_id,
            "nodes": nodes,
        }

    def test_minimal_plan_is_deterministic_and_bounded(self):
        brief, context = self.brief(), self.context()

        first = create_minimal_plan(brief, context, risk_class="MEDIUM")
        second = create_minimal_plan(brief, context, risk_class="MEDIUM")

        self.assertEqual(first, second)
        self.assertEqual(len(first.tasks), 1)
        self.assertEqual(first.tasks[0].dependencies, ())
        self.assertEqual(first.tasks[0].write_scope, ("src/**", "tests/**"))
        self.assertEqual(first.tasks[0].requirement.model_role, "implementation")

    def test_a_run_intent_key_gives_a_submission_its_own_ids_and_a_replay_the_same_ones(self):
        """FC-21.5 (D-066): the same words against the same state get different ids for different submissions, and the same ids when the key is the same."""
        brief, context = self.brief(), self.context()
        one = create_minimal_plan(brief, context, risk_class="MEDIUM", run_intent_key="1" * 64)
        again = create_minimal_plan(brief, context, risk_class="MEDIUM", run_intent_key="1" * 64)
        other = create_minimal_plan(brief, context, risk_class="MEDIUM", run_intent_key="2" * 64)
        bare = create_minimal_plan(brief, context, risk_class="MEDIUM")
        self.assertEqual(one, again)
        self.assertEqual(3, len({one.plan_id, other.plan_id, bare.plan_id}))
        self.assertEqual(3, len({one.tasks[0].task_id, other.tasks[0].task_id, bare.tasks[0].task_id}))
        spec = PlanSpec.from_object(self.spec_body([self.node("implementation", ["src/**"])]))
        planned = [create_plan_from_spec(brief, context, spec, risk_class="MEDIUM", run_intent_key=key) for key in ("1" * 64, "1" * 64, "2" * 64, None)]
        self.assertEqual(planned[0], planned[1])
        self.assertEqual(3, len({item.plan_id for item in (planned[0], planned[2], planned[3])}))
        self.assertEqual(3, len({item.tasks[0].task_id for item in (planned[0], planned[2], planned[3])}))

    def test_without_a_run_intent_key_the_ids_are_the_content_addressed_ones_they_always_were(self):
        """FC-21.5 (D-066): the seed is byte-identical to before when there is no submission; one known id is pinned."""
        plan = create_minimal_plan(self.brief(), self.context(), risk_class="MEDIUM")
        spec = PlanSpec.from_object(self.spec_body([self.node("implementation", ["src/**"])]))
        planned = create_plan_from_spec(self.brief(), self.context(), spec, risk_class="MEDIUM")
        self.assertEqual("task-3bdcc7afb21d959bac11-implementation", plan.tasks[0].task_id)
        self.assertEqual("task-4a9ac88912dfe4aa945c-implementation", planned.tasks[0].task_id)

    def test_multi_node_plan_is_deterministic_and_topological(self):
        nodes = [
            self.node("tests", ["tests/**"]),
            self.node("implementation", ["src/**"]),
            self.node(
                "review", ["src/**"], dependencies=["implementation"],
                inputs=["implementation-candidate"],
            ),
        ]
        spec = PlanSpec.from_object(self.spec_body(nodes))

        first = create_plan_from_spec(self.brief(), self.context(), spec, risk_class="MEDIUM")
        second = create_plan_from_spec(self.brief(), self.context(), spec, risk_class="MEDIUM")

        self.assertEqual(first, second)
        self.assertEqual([item.node_id for item in first.tasks], ["tests", "implementation", "review"])
        self.assertEqual(first.planner_identity, "codex-planner")
        self.assertEqual(first.plan_spec_digest, spec.digest)

    def test_cycle_and_unknown_dependency_fail_closed(self):
        cyclic = [
            self.node("a", ["src/a/**"], dependencies=["b"]),
            self.node("b", ["src/b/**"], dependencies=["a"]),
        ]
        with self.assertRaisesRegex(ConfigurationError, "cycle"):
            PlanSpec.from_object(self.spec_body(cyclic))

        unknown = [self.node("a", ["src/a/**"], dependencies=["missing"])]
        with self.assertRaisesRegex(ConfigurationError, "unknown dependencies"):
            PlanSpec.from_object(self.spec_body(unknown))

    def test_parallel_overlap_and_unbound_artifact_fail_closed(self):
        overlap = [
            self.node("a", ["src/**"]),
            self.node("b", ["src/component/**"]),
        ]
        with self.assertRaisesRegex(ConfigurationError, "overlapping write scopes"):
            PlanSpec.from_object(self.spec_body(overlap))

        missing_edge = [
            self.node("producer", ["src/a/**"], output="contract"),
            self.node("consumer", ["tests/**"], inputs=["contract"]),
        ]
        with self.assertRaisesRegex(ConfigurationError, "without depending on producer"):
            PlanSpec.from_object(self.spec_body(missing_edge))

    def test_plan_is_bound_to_brief_and_requested_scope(self):
        spec = PlanSpec.from_object(self.spec_body([self.node("a", ["outside/**"])]))

        with self.assertRaisesRegex(ConfigurationError, "exceeds requested write scope"):
            create_plan_from_spec(self.brief(), self.context(), spec, risk_class="MEDIUM")

    def test_sibling_prefix_and_wildcard_cannot_widen_requested_scope(self):
        for scope in ("src*/x.py", "src-other/**", "srcx/a.py", "*", "src/../outside/x.py"):
            with self.subTest(scope=scope):
                try:
                    spec = PlanSpec.from_object(self.spec_body([self.node("a", [scope])]))
                except ConfigurationError:
                    continue
                with self.assertRaisesRegex(ConfigurationError, "exceeds requested write scope"):
                    create_plan_from_spec(self.brief(), self.context(), spec, risk_class="MEDIUM")

    def test_contained_scopes_still_plan(self):
        spec = PlanSpec.from_object(self.spec_body([self.node("a", ["src/*/x.py"]), self.node("b", ["tests/unit/**"], dependencies=["a"])]))
        create_plan_from_spec(self.brief(), self.context(), spec, risk_class="MEDIUM")


if __name__ == "__main__":
    unittest.main()
