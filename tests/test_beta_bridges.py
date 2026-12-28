import io
import json
import shlex
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand.beta_bridges import (
    ReadOnlyBridgeError,
    load_deployment_profile,
    plan_validation,
    planning_bundle,
    review_bundle,
)
from forgecommand.beta_execution_policy import BetaExecutionPolicy, PROFILE_PATH
from forgecommand.cli import main
from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.errors import ConfigurationError
from forgecommand.failures import FailureClass
from forgecommand.orchestration import PlanSpec, validate_plan_spec
from forgecommand.packets import atomic_write_json
from forgecommand.runtime.herdr import HerdrSnapshot
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BetaBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        shutil.copytree(source / "schemas", self.root / "schemas")
        self.repo = Path(self.temp.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "README.md").write_text("only structural metadata should be exposed\n")
        subprocess.run(["git", "-C", str(self.repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "base"], check=True)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.brief = TaskBrief.legacy(
            task_id="beta-brief", repository_id="example/forgecommand",
            objective="Add a bounded bridge", write_scope=["src/**", "tests/**"],
            checks=["python -m unittest"],
            created_at=datetime(2026, 9, 20, tzinfo=UTC).isoformat(),
        )
        self.brief_path = Path(self.temp.name) / "brief.json"
        self.brief_path.write_text(json.dumps(self.brief.to_object()))
        self.plan = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "codex-sol",
            "brief_digest": self.brief.digest, "repository_id": self.brief.repository_id,
            "nodes": [self._node("implementation", ["src/**"]), self._node(
                "tests", ["tests/**"], dependencies=["implementation"],
                inputs=["implementation-candidate"],
            )],
        })
        self.plan_path = Path(self.temp.name) / "plan.json"
        self.plan_path.write_text(json.dumps(self.plan.to_object()))

    def tearDown(self):
        self.temp.cleanup()

    def test_every_malformed_execution_policy_shape_fails_as_a_configuration_error(self):
        path = self.root / PROFILE_PATH
        original = path.read_text(encoding="utf-8")
        body = json.loads(original)
        body["execution_policy"]["profiles"] = None
        cases = {
            "profiles-null": json.dumps(body).encode(),
            "invalid-utf8": b"\xff",
            "infinite-retry": original.replace('"mechanical_retry_limit": 1', '"mechanical_retry_limit": 1e309', 1).encode(),
            "huge-retry": original.replace('"mechanical_retry_limit": 1', '"mechanical_retry_limit": ' + ("9" * 5000), 1).encode(),
        }
        for name, data in cases.items():
            with self.subTest(name):
                path.write_bytes(data)
                with self.assertRaises(ConfigurationError):
                    BetaExecutionPolicy.from_root(self.root)

    def _node(self, node_id, scope, *, dependencies=None, inputs=None):
        return {
            "node_id": node_id, "task_type": "implementation", "title": node_id,
            "objective": f"Implement {node_id}", "dependencies": dependencies or [],
            "read_scope": ["**"], "write_scope": scope,
            "required_tools": ["read", "edit", "write", "bash"],
            "model_role": "implementation", "minimum_context": 32768, "slots": 1,
            "checks": ["python -m unittest"],
            "required_inputs": inputs or ["brief", "repository_context"],
            "outputs": [{
                "artifact_id": f"{node_id}-candidate",
                "media_type": "application/vnd.git.commit", "description": node_id,
            }],
        }

    def test_beta_2_example_briefs_and_plans_are_contract_valid(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "beta-2.0"
        briefs = sorted(examples.glob("task-brief-*.json"))
        # The historical qualification archive grows with each immutable pair.
        # Keep the established corpus while validating every present pair.
        self.assertGreaterEqual(len(briefs), 23)
        for brief_path in briefs:
            suffix = brief_path.stem.removeprefix("task-brief-")
            plan_path = examples / f"plan-spec-{suffix}.json"
            self.assertTrue(plan_path.exists(), suffix)
            brief = TaskBrief.from_path(brief_path)
            plan = PlanSpec.from_path(plan_path)
            self.assertEqual(plan.brief_digest, brief.digest, suffix)
            validate_plan_spec(plan, brief)

    def test_replacement_failed_check_fixture_has_a_real_nonzero_exit(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "beta-2.0"
        plan = PlanSpec.from_path(examples / "plan-spec-live-failed-check-2.json")
        check = plan.nodes[0].checks[0]
        target = self.repo / "docs" / "beta-2.0-live-failed-check-2.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("def deliberate_failure(:\n", encoding="utf-8")

        result = subprocess.run(shlex.split(check), cwd=self.repo, capture_output=True, text=True)

        self.assertNotEqual(result.returncode, 0)

    @patch("forgecommand.beta_bridges.endpoint_healthy", return_value=True)
    @patch("forgecommand.beta_bridges.HerdrRuntime.health", return_value={"healthy": True})
    def test_planning_bundle_is_bounded_content_free_and_works_without_database(self, _health, _endpoint):
        bundle = planning_bundle(self.root, self.brief_path)

        self.assertEqual(bundle["schema_version"], "1.0")
        self.assertEqual(bundle["bundle_kind"], "planning")
        self.assertEqual(bundle["repository"]["cache_status"], "MISS_READ_ONLY")
        self.assertEqual(bundle["repository"]["base_sha"], bundle["repository"]["summary"]["base_sha"])
        self.assertEqual(bundle["deployment_profile"]["profile_id"], "beta-2.0-local")
        self.assertNotIn("only structural metadata", json.dumps(bundle))
        self.assertFalse((self.root / ".runtime" / "state" / "controller.sqlite3").exists())
        self.assertFalse(bundle["capabilities"]["entries"][0]["dispatchable"])
        self.assertIn("current_load_unknown", bundle["capabilities"]["entries"][0]["exclusions"])

    def test_deployment_profile_binds_primary_omp_catalog_metadata(self):
        profile_path = self.root / "config" / "deployment-profiles" / "beta-2.0-local.json"
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        profile["local_inference"]["supports_developer_role"] = False
        profile_path.write_text(json.dumps(profile), encoding="utf-8")

        with self.assertRaisesRegex(ReadOnlyBridgeError, "does not match controller configuration"):
            load_deployment_profile(self.root)

    def test_deployment_profile_binds_the_versioned_endpoint_pool_and_one_slot_claims(self):
        profile_path = self.root / "config" / "deployment-profiles" / "beta-2.0-local.json"
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertEqual(profile["endpoint_pool"]["schema_version"], "1.1")
        self.assertEqual(
            [item["slots"] for item in profile["endpoint_pool"]["endpoints"]], [1, 1, 1],
        )
        profile["endpoint_pool"]["endpoints"][1]["served_model_id"] = "wrong-model"
        profile_path.write_text(json.dumps(profile), encoding="utf-8")

        with self.assertRaisesRegex(ReadOnlyBridgeError, "endpoint pool does not match"):
            load_deployment_profile(self.root)

    @patch("forgecommand.beta_bridges.endpoint_healthy", return_value=True)
    @patch("forgecommand.beta_bridges.HerdrRuntime.health", return_value={"healthy": True})
    def test_planning_bundle_redacts_credential_like_brief_text(self, _health, _endpoint):
        body = self.brief.to_object()
        secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        body["goal"] = f"Do not expose {secret}"
        secret_brief = TaskBrief.from_object(body)
        secret_path = Path(self.temp.name) / "secret-brief.json"
        secret_path.write_text(json.dumps(secret_brief.to_object()))

        bundle = planning_bundle(self.root, secret_path)

        self.assertNotIn(secret, json.dumps(bundle))
        self.assertIn("[redacted]", bundle["brief"]["goal"])

    def test_validation_is_read_only_and_returns_a_stable_graph(self):
        value = plan_validation(self.root, self.brief_path, self.plan_path)

        self.assertTrue(value["valid"])
        self.assertEqual(value["topological_order"], ["implementation", "tests"])
        self.assertEqual(value["parallel_groups"], [["implementation"], ["tests"]])
        self.assertFalse((self.root / ".runtime").exists())

    def test_validation_rejects_digest_mismatch_without_creating_state(self):
        body = self.plan.to_object()
        body["brief_digest"] = "0" * 64
        self.plan_path.write_text(json.dumps(body))

        value = plan_validation(self.root, self.brief_path, self.plan_path)

        self.assertFalse(value["valid"])
        self.assertEqual(value["error"]["code"], "DIGEST_MISMATCH")
        self.assertFalse((self.root / ".runtime").exists())

    def test_validation_rejects_scope_cycle_and_parallel_overlap(self):
        scope = self.plan.to_object()
        scope["nodes"][0]["write_scope"] = ["outside/**"]
        self.plan_path.write_text(json.dumps(scope))
        self.assertFalse(plan_validation(self.root, self.brief_path, self.plan_path)["valid"])

        cycle = self.plan.to_object()
        cycle["nodes"][0]["dependencies"] = ["tests"]
        self.plan_path.write_text(json.dumps(cycle))
        self.assertFalse(plan_validation(self.root, self.brief_path, self.plan_path)["valid"])

        overlap = self.plan.to_object()
        overlap["nodes"][1]["dependencies"] = []
        overlap["nodes"][1]["required_inputs"] = ["brief", "repository_context"]
        overlap["nodes"][1]["write_scope"] = ["src/component/**"]
        self.plan_path.write_text(json.dumps(overlap))
        self.assertFalse(plan_validation(self.root, self.brief_path, self.plan_path)["valid"])
        self.assertFalse((self.root / ".runtime").exists())

    def test_cli_read_only_commands_bypass_controller_construction(self):
        output = io.StringIO()
        with patch("forgecommand.cli.Controller.from_root", side_effect=AssertionError("must not construct")):
            with redirect_stdout(output):
                exit_code = main([
                    "--root", str(self.root), "objective", "validate-plan",
                    "--brief", str(self.brief_path), "--plan", str(self.plan_path),
                ])

        self.assertEqual(exit_code, 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    @patch("forgecommand.runtime.herdr.HerdrRuntime.health", return_value={"healthy": True})
    @patch(
        "forgecommand.runtime.herdr.HerdrRuntime.snapshot",
        return_value=HerdrSnapshot("0.9.0", 22, (), (), ()),
    )
    def test_review_bundle_is_read_only_and_redacts_worker_claims(self, _snapshot, _runtime, _endpoint):
        controller = Controller.from_root(self.root)
        controller.settings = replace(controller.settings, omp_execution_transport="herdr-tui")
        summary = controller.submit_objective(self.brief, risk_class="MEDIUM", plan_spec=self.plan)
        controller.refresh_ready()
        first_task = summary["tasks"][0]["task_id"]
        packet = controller.create_attempt(first_task)
        result = dict(packet["result_template"])
        result.update({
            "status": "SUCCESS", "summary": "worker reported a bounded result",
            "result_commit_sha": packet["base_sha"], "changed_files": ["src/demo.py"],
            "resource_usage": {"access_token": "never-export", "output_tokens": 12},
            "completed_at": datetime(2026, 9, 20, 1, tzinfo=UTC).isoformat(),
        })
        with controller.db.transaction() as connection:
            connection.execute(
                "UPDATE attempts SET result_packet_json=?,result_commit_sha=?,status=? WHERE attempt_id=?",
                (json.dumps(result), packet["base_sha"], "SUCCESS", packet["attempt_id"]),
            )
        before = controller.db.query("SELECT COUNT(*) count FROM audit_events")[0]["count"]

        bundle = review_bundle(self.root, summary["plan_id"])

        after = controller.db.query("SELECT COUNT(*) count FROM audit_events")[0]["count"]
        attempt = bundle["tasks"][0]["attempts"][0]
        self.assertEqual(before, after)
        self.assertEqual(attempt["worker_claim"]["trust"], "runtime_claim")
        self.assertEqual(attempt["controller_evidence"]["identity_bound"], None)
        self.assertEqual(attempt["worker_claim"]["resource_usage"]["access_token"], "[redacted]")
        self.assertNotIn("never-export", json.dumps(bundle))
        self.assertEqual(bundle["review_instructions"]["reviewer_may_approve"], False)

    def test_read_only_connection_refuses_mutation(self):
        controller = Controller.from_root(self.root)
        with read_only_connection(controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION) as connection:
            with self.assertRaises(Exception):
                connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('x','y','z')")

    def test_review_fails_closed_when_no_schema_six_database_exists(self):
        with self.assertRaisesRegex(ReadOnlyBridgeError, "database"):
            review_bundle(self.root, "missing-plan")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    @patch("forgecommand.runtime.herdr.HerdrRuntime.health", return_value={"healthy": True})
    @patch(
        "forgecommand.runtime.herdr.HerdrRuntime.snapshot",
        return_value=HerdrSnapshot("0.9.0", 22, (), (), ()),
    )
    def test_review_bundle_uses_persisted_controller_verification_evidence(self, _snapshot, _health, _endpoint):
        controller = Controller.from_root(self.root)
        controller.settings = replace(controller.settings, omp_execution_transport="herdr-tui")
        brief = TaskBrief.legacy(
            task_id="verified-evidence", repository_id="example/forgecommand",
            objective="Verify a no-change result", write_scope=["docs/**"], checks=[],
            created_at=datetime(2026, 9, 20, tzinfo=UTC).isoformat(),
        )
        summary = controller.submit_objective(brief, risk_class="LOW")
        controller.refresh_ready()
        packet = controller.create_attempt(summary["tasks"][0]["task_id"])
        controller.herdr.create_workspace = lambda **_: {
            "result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}
        }
        controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        controller.dispatch_task(summary["tasks"][0]["task_id"])
        result = dict(packet["result_template"])
        result.update({
            "status": "NO_CHANGE", "summary": "verified no change",
            "result_commit_sha": packet["base_sha"], "completed_at": "2026-09-20T01:00:00+00:00",
        })
        atomic_write_json(packet["result_path"], result)
        controller.ingest_result(packet["result_path"])
        controller.verify_attempt(packet["attempt_id"])

        bundle = review_bundle(self.root, summary["plan_id"])

        evidence = bundle["tasks"][0]["attempts"][0]["controller_evidence"]
        self.assertTrue(evidence["lineage_verified"])
        self.assertTrue(evidence["write_scope_verified"])
        self.assertEqual(evidence["changed_files"], [])
        self.assertEqual(evidence["checks"], [])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    @patch("forgecommand.runtime.herdr.HerdrRuntime.health", return_value={"healthy": True})
    @patch(
        "forgecommand.runtime.herdr.HerdrRuntime.snapshot",
        return_value=HerdrSnapshot("0.9.0", 22, (), (), ()),
    )
    def test_review_bundle_exposes_bounded_persisted_retry_decision(self, _snapshot, _health, _endpoint):
        controller = Controller.from_root(self.root)
        controller.settings = replace(controller.settings, omp_execution_transport="herdr-tui")
        summary = controller.submit_objective(self.brief, risk_class="LOW", plan_spec=self.plan)
        controller.refresh_ready()
        task_id = summary["tasks"][0]["task_id"]
        packet = controller.create_attempt(task_id)
        controller.record_failure(
            task_id=task_id, attempt_id=packet["attempt_id"],
            failure_class=FailureClass.FAILED_DETERMINISTIC_CHECK,
            reason="bounded evidence ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        )

        bundle = review_bundle(self.root, summary["plan_id"])

        failure = bundle["tasks"][0]["failure_and_rework"]
        self.assertEqual(failure["failure_classes"], ["FAILED_DETERMINISTIC_CHECK"])
        self.assertEqual(len(failure["retry_decisions"]), 1)
        decision = failure["retry_decisions"][0]
        self.assertEqual(decision["attempt_id"], packet["attempt_id"])
        self.assertEqual(decision["failure_class"], "FAILED_DETERMINISTIC_CHECK")
        self.assertEqual(decision["action"], "RETRY")
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz0123456789", json.dumps(bundle))

    def test_persisted_capability_uses_observed_worker_load(self):
        controller = Controller.from_root(self.root)
        observed_at = "2026-09-20T00:00:00+00:00"
        with controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO worker_capabilities
                   (capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,
                    availability,dispatchable,slot_count,context_capacity,tool_permissions_json,
                    repository_access_json,max_risk,current_load,cost_rank,reliability_successes,
                    reliability_failures,observed_at,stale_after,evidence_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    PANE_ADAPTER_ID + ":local-primary", "1.0", PANE_ADAPTER_ID,
                    "example-provider/example-model", json.dumps(["implementation"]),
                    "AVAILABLE", 1, 1, 262144, json.dumps(["read", "edit", "write", "bash"]),
                    json.dumps(["example/forgecommand"]), "HIGH", 0, 10, 0, 0,
                    observed_at, "2099-01-01T00:00:00+00:00", json.dumps({}),
                ),
            )
            connection.execute(
                """INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at)
                   VALUES(?,?,?,?,?,?)""",
                ("occupied", "omp", "local", "{}", "RUNNING", observed_at),
            )

        bundle = planning_bundle(self.root, self.brief_path)

        capability = bundle["capabilities"]["entries"][0]
        self.assertEqual(capability["current_load"], 1)
        self.assertFalse(capability["dispatchable"])
        self.assertIn("capacity_exhausted", capability["exclusions"])

    @patch("forgecommand.beta_bridges.endpoint_healthy", return_value=False)
    @patch("forgecommand.beta_bridges.HerdrRuntime.health", return_value={"healthy": True})
    def test_unavailable_inference_is_reported_without_attempts_or_worktrees(self, _health, _endpoint):
        bundle = planning_bundle(self.root, self.brief_path)

        capability = bundle["capabilities"]["entries"][0]
        self.assertEqual(capability["availability"], "UNAVAILABLE")
        self.assertFalse(capability["dispatchable"])
        self.assertFalse((self.root / ".runtime").exists())

    def test_profile_mismatch_fails_closed(self):
        config_path = self.root / "config" / "controller.json"
        config = json.loads(config_path.read_text())
        config["inference_primary_model_identity"] = "wrong/model"
        config_path.write_text(json.dumps(config))

        with self.assertRaisesRegex(ReadOnlyBridgeError, "profile does not match"):
            planning_bundle(self.root, self.brief_path)


BUNDLE_SCHEMAS = ("deployment-profile.schema.json", "planning-bundle.schema.json", "review-bundle.schema.json")


class InstalledBundleResourceTests(BetaBridgeTests):
    """An installed controller (no ``schemas/`` folder, and only the policy profile setup writes) can export both bundles (INP-08)."""

    def setUp(self):
        super().setUp()
        shutil.rmtree(self.root / "schemas")

    def _policy_only_profile(self):
        from importlib.resources import files
        path = self.root / PROFILE_PATH
        path.write_text(files("forgecommand").joinpath("data", "beta-2.0-execution-policy.json").read_text(encoding="utf-8"), encoding="utf-8")

    def test_the_bundle_schemas_ship_inside_the_package(self):
        from importlib.resources import files
        for name in BUNDLE_SCHEMAS:
            with self.subTest(name):
                self.assertTrue(files("forgecommand").joinpath("schemas", name).is_file(), f"{name} is not package data")

    def test_the_shipped_deployment_profile_schema_names_no_model_or_provider(self):
        from importlib.resources import files
        text = files("forgecommand").joinpath("schemas", "deployment-profile.schema.json").read_text(encoding="utf-8")
        for word in ("gpt-", "codex", "qwen"):
            self.assertNotIn(word, text.lower())

    def test_the_shipped_schema_accepts_the_example_and_the_policy_profile(self):
        self._policy_only_profile()
        profile, digest = load_deployment_profile(self.root)
        self.assertEqual(profile["profile_id"], "beta-2.0-local")
        self.assertRegex(digest, "^[0-9a-f]{64}$")
        example = Path(__file__).resolve().parents[1] / "examples" / "config" / "deployment-profiles" / "beta-2.0-local.json"
        (self.root / PROFILE_PATH).write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertEqual(load_deployment_profile(self.root)[0]["profile_id"], "beta-2.0-local")

    def test_a_profile_with_only_some_deployment_sections_is_refused(self):
        path = self.root / PROFILE_PATH
        profile = json.loads(path.read_text(encoding="utf-8"))
        del profile["roles"]
        path.write_text(json.dumps(profile), encoding="utf-8")
        with self.assertRaisesRegex(ReadOnlyBridgeError, "rejected"):
            load_deployment_profile(self.root)

    def test_role_values_the_schema_no_longer_names_are_still_checked(self):
        path = self.root / PROFILE_PATH
        original = json.loads(path.read_text(encoding="utf-8"))
        external = next(name for name, role in original["roles"].items() if "automatic" in role)
        cases = {"automatic external role": ("automatic", True), "unknown class": ("execution_class", "elsewhere")}
        for label, (field, value) in cases.items():
            with self.subTest(label):
                profile = json.loads(json.dumps(original))
                profile["roles"][external][field] = value
                path.write_text(json.dumps(profile), encoding="utf-8")
                with self.assertRaises(ReadOnlyBridgeError):
                    load_deployment_profile(self.root)

    def test_a_root_without_the_profile_file_reads_the_shipped_policy(self):
        (self.root / PROFILE_PATH).unlink()
        profile, _ = load_deployment_profile(self.root)
        self.assertNotIn("local_inference", profile)

    @patch("forgecommand.beta_bridges.endpoint_healthy", return_value=True)
    @patch("forgecommand.beta_bridges.HerdrRuntime.health", return_value={"healthy": True})
    def test_planning_bundle_works_on_an_installed_root(self, _health, _endpoint):
        self._policy_only_profile()
        bundle = planning_bundle(self.root, self.brief_path)
        self.assertEqual(bundle["bundle_kind"], "planning")
        self.assertEqual(bundle["deployment_profile"]["profile_id"], "beta-2.0-local")

    @patch("forgecommand.beta_bridges.endpoint_healthy", return_value=True)
    @patch("forgecommand.runtime.herdr.HerdrRuntime.health", return_value={"healthy": True})
    @patch("forgecommand.runtime.herdr.HerdrRuntime.snapshot", return_value=HerdrSnapshot("0.9.0", 22, (), (), ()))
    def test_review_bundle_works_on_an_installed_root(self, _snapshot, _runtime, _endpoint):
        self._policy_only_profile()
        controller = Controller.from_root(self.root)
        summary = controller.submit_objective(self.brief, risk_class="MEDIUM", plan_spec=self.plan)
        bundle = review_bundle(self.root, summary["plan_id"])
        self.assertEqual(bundle["bundle_kind"], "objective_review")
        self.assertIsNone(bundle["review_instructions"]["reviewer_model"])


if __name__ == "__main__":
    unittest.main()
