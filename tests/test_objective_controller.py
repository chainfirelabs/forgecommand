import json
import os
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.errors import ConfigurationError, ConductorError
from forgecommand.failures import FailureClass
from forgecommand.orchestration import PlanSpec
from forgecommand.runtime.acp import process_identity
from forgecommand.runtime.herdr import HerdrSnapshot
from tests.policy_fixture import relax_shipped_policy_gates
from tests import fast_fixtures
from tests.agent_tool_seam import stand_in_agent_tool
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ObjectiveControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        relax_shipped_policy_gates(self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "README.md").write_text("test\n")
        subprocess.run(["git", "-C", self.repo, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
        self.brief = TaskBrief.legacy(
            task_id="objective", repository_id="example/forgecommand",
            objective="Implement the usable slice", write_scope=["src/**"],
            checks=["python -m unittest"],
            created_at=datetime(2026, 9, 18, tzinfo=UTC).isoformat(),
        )

    def tearDown(self):
        self.temp.cleanup()

    def runtime_available(self):
        self.controller.herdr.health = lambda: {"healthy": True, "session": "test"}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )

    def multi_node_spec(self):
        def node(node_id, scope, *, dependencies=(), inputs=("brief", "repository_context")):
            return {
                "node_id": node_id, "task_type": "implementation", "title": node_id,
                "objective": f"Implement {node_id}", "dependencies": list(dependencies),
                "read_scope": ["**"], "write_scope": [scope],
                "required_tools": ["read", "edit", "write", "bash"],
                "model_role": "implementation", "minimum_context": 32768, "slots": 1,
                "checks": ["python -m unittest"], "required_inputs": list(inputs),
                "outputs": [{
                    "artifact_id": f"{node_id}-candidate",
                    "media_type": "application/vnd.git.commit",
                    "description": f"{node_id} candidate commit",
                }],
            }

        return PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "codex-planner",
            "brief_digest": self.brief.digest, "repository_id": self.brief.repository_id,
            "nodes": [
                node("component-a", "src/a/**"),
                node("component-b", "src/b/**"),
                node(
                    "review", "src/**", dependencies=("component-a", "component-b"),
                    inputs=("component-a-candidate", "component-b-candidate"),
                ),
            ],
        })

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_objective_creates_cached_plan_and_capability_aware_packet(self, health):
        self.runtime_available()

        summary = self.controller.submit_objective(self.brief, risk_class="MEDIUM")
        replay = self.controller.submit_objective(self.brief, risk_class="MEDIUM")

        health.assert_any_call(
            "http://127.0.0.1:8001", expected_model_id="example-model",
        )

        self.assertEqual(summary, replay)
        self.assertEqual(summary["status"], "ACTIVE")
        self.assertEqual(summary["tasks"][0]["assigned_capability_id"], PANE_ADAPTER_ID + ":local-small")
        self.assertEqual(summary["tasks"][0]["execution_profile_id"], "qwen-routine-change")
        capability = self.controller.db.query(
            "SELECT model_identity,context_capacity,slot_count,evidence_json FROM worker_capabilities "
            "WHERE capability_id=?", (PANE_ADAPTER_ID + ":local-small",),
        )[0]
        self.assertEqual(capability["model_identity"], "example-provider/example-small")
        self.assertEqual((capability["context_capacity"], capability["slot_count"]), (32768, 1))
        evidence = json.loads(capability["evidence_json"])
        self.assertEqual(evidence["inference_harness"], "example-server")
        self.assertEqual(evidence["inference_model_identity"], "example-provider/example-small")
        self.assertFalse(evidence["omp_supports_developer_role"])
        self.assertFalse(evidence["omp_supports_multiple_system_messages"])
        self.assertEqual(evidence["omp_context_capacity"], 32768)
        self.assertEqual(evidence["omp_max_output_tokens"], 4096)
        self.assertEqual(evidence["expected_served_model_id"], "example-small")
        self.assertEqual(len(self.controller.db.query("SELECT * FROM objective_plans")), 1)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM repository_contexts")), 1)
        self.controller.refresh_ready()
        packet = self.controller.create_attempt(summary["tasks"][0]["task_id"])
        self.assertEqual(packet["brief_digest"], self.brief.digest)
        self.assertEqual(packet["result_template"]["model_identity"], "example-provider/example-small")
        self.assertEqual(packet["assigned_capability_id"], PANE_ADAPTER_ID + ":local-small")
        self.assertEqual(packet["plan_context"]["execution_profile_id"], "qwen-routine-change")
        self.assertEqual(packet["repository_context"]["digest"], summary["context_digest"])
        self.assertNotIn("test\n", json.dumps(packet["repository_context"]))
        result = dict(packet["result_template"])
        result.update(
            status="SUCCESS", summary="implemented bounded slice",
            result_commit_sha=packet["base_sha"], changed_files=["src/example.py"],
            completed_at=datetime(2026, 9, 18, 13, tzinfo=UTC).isoformat(),
        )
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE attempts SET result_packet_json=?,result_commit_sha=?,status='SUCCESS' WHERE attempt_id=?",
                (json.dumps(result), packet["base_sha"], packet["attempt_id"]),
            )
        synthesized = self.controller.objective_summary(summary["plan_id"])
        self.assertEqual(synthesized["tasks"][0]["result"]["summary"], "implemented bounded slice")
        self.assertNotIn("task_packet", json.dumps(synthesized))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_multi_node_plan_is_persisted_atomically_and_dependency_gated(self, _health):
        self.runtime_available()
        spec = self.multi_node_spec()

        summary = self.controller.submit_objective(
            self.brief, risk_class="MEDIUM", plan_spec=spec,
        )
        replay = self.controller.submit_objective(
            self.brief, risk_class="MEDIUM", plan_spec=spec,
        )

        self.assertEqual(summary, replay)
        self.assertEqual(summary["plan_spec_digest"], spec.digest)
        self.assertEqual([task["node_id"] for task in summary["tasks"]], [
            "component-a", "component-b", "review",
        ])
        self.assertEqual(len(self.controller.db.query("SELECT * FROM tasks")), 3)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM plan_nodes")), 3)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM dependencies")), 2)
        stored = self.controller.db.query("SELECT canonical_json,digest FROM plan_specs")[0]
        self.assertEqual(stored["digest"], spec.digest)
        self.assertEqual(json.loads(stored["canonical_json"]), spec.to_object())

        ready = self.controller.refresh_ready()
        self.assertEqual(len(ready), 2)
        states = {
            row["node_id"]: row["state"] for row in self.controller.db.query(
                """SELECT pn.node_id,t.state FROM plan_nodes pn
                   JOIN tasks t ON t.task_id=pn.task_id"""
            )
        }
        self.assertEqual(states, {
            "component-a": "READY", "component-b": "READY", "review": "QUEUED",
        })
        root = next(task for task in summary["tasks"] if task["node_id"] == "component-a")
        packet = self.controller.create_attempt(root["task_id"])
        self.assertEqual(packet["plan_context"]["plan_spec_digest"], spec.digest)
        self.assertEqual(packet["plan_context"]["outputs"][0]["artifact_id"], "component-a-candidate")

    def test_unmapped_execution_profile_fails_before_objective_state_is_created(self):
        body = self.multi_node_spec().to_object()
        body["nodes"] = [body["nodes"][0]]
        body["nodes"][0]["task_type"] = "review"
        body["nodes"][0]["model_role"] = "review"
        spec = PlanSpec.from_object(body)

        with self.assertRaisesRegex(ConfigurationError, "no unambiguous local execution profile"):
            self.controller.submit_objective(self.brief, risk_class="MEDIUM", plan_spec=spec)

        self.assertEqual(self.controller.db.query("SELECT * FROM objective_plans"), [])
        self.assertEqual(self.controller.db.query("SELECT * FROM tasks"), [])
        self.assertEqual(self.controller.db.query("SELECT * FROM repository_contexts"), [])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_verification_plan_routes_to_the_local_test_profile(self, _health):
        self.runtime_available()
        body = self.multi_node_spec().to_object()
        body["nodes"] = [body["nodes"][0]]
        body["nodes"][0].update({
            "task_type": "verification", "model_role": "verification",
            "title": "Verify a no-change objective", "objective": "Verify no change is needed",
            "required_tools": ["read", "bash"],
        })
        spec = PlanSpec.from_object(body)

        summary = self.controller.submit_objective(self.brief, risk_class="LOW", plan_spec=spec)

        self.assertEqual(summary["tasks"][0]["execution_profile_id"], "qwen-tests")
        self.assertEqual(summary["tasks"][0]["assigned_capability_id"], PANE_ADAPTER_ID + ":local-small")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_requires_plan_scope_and_accepts_matching_immutable_no_change_plan(self, _health):
        """ACP never infers a scope from a legacy task, but uses its PlanSpec verbatim."""
        self.runtime_available()
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller.add_task(
            task_id="unplanned-acp-no-change", repository_id="example/forgecommand",
            objective="Confirm no change is needed", risk_class="LOW",
            allowed_write_scope=["docs/**"],
            required_checks=["python3 -m unittest discover -s tests -q"],
        )
        self.controller.refresh_ready()

        with self.assertRaisesRegex(ConductorError, "explicit immutable plan read scope"):
            self.controller.create_attempt("unplanned-acp-no-change")
        self.assertEqual(self.controller.db.query(
            "SELECT * FROM attempts WHERE task_id='unplanned-acp-no-change'"
        ), [])

        planned_brief = TaskBrief.legacy(
            task_id="planned-acp-no-change", repository_id="example/forgecommand",
            objective="Confirm no change is needed", write_scope=["docs/**"],
            checks=["python3 -m unittest discover -s tests -q"],
            created_at=datetime(2026, 9, 22, tzinfo=UTC).isoformat(),
        )
        body = self.multi_node_spec().to_object()
        body["brief_digest"] = planned_brief.digest
        body["nodes"] = [body["nodes"][0]]
        body["nodes"][0].update({
            "node_id": "no-change",
            "task_type": "verification",
            "title": "Verify that no change is needed",
            "objective": "Run the bounded no-change qualification",
            "read_scope": ["README.md", "pyproject.toml", "docs/**", "src/**", "tests/**"],
            "write_scope": ["docs/**"],
            "required_tools": ["read", "grep", "glob", "bash"],
            "model_role": "verification",
            "checks": ["python3 -m unittest discover -s tests -q"],
            "outputs": [{
                "artifact_id": "no-change-evidence",
                "media_type": "application/json",
                "description": "bounded verification evidence",
            }],
        })
        spec = PlanSpec.from_object(body)
        summary = self.controller.submit_objective(planned_brief, risk_class="LOW", plan_spec=spec)
        self.controller.refresh_ready()

        packet = self.controller.create_attempt(summary["tasks"][0]["task_id"])
        self.assertEqual(packet["read_scope"], body["nodes"][0]["read_scope"])
        self.assertEqual(packet["plan_context"]["plan_spec_digest"], spec.digest)
        self.assertEqual(packet["plan_context"]["node_id"], "no-change")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_repeated_deterministic_failure_cannot_retry_the_same_local_executor(self, _health):
        self.runtime_available()
        summary = self.controller.submit_objective(self.brief, risk_class="MEDIUM")
        self.controller.refresh_ready()
        task_id = summary["tasks"][0]["task_id"]
        packet = self.controller.create_attempt(task_id)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (task_id,))
            connection.execute(
                """INSERT INTO retry_decisions
                   (decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,
                    policy_version,retry_count,deferred_until,approval_required,status,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "retry-final", "1.0", task_id, packet["attempt_id"],
                    "FAILED_DETERMINISTIC_CHECK", "FAIL", "budget exhausted", "test", 1,
                    None, 0, "FINAL", "2026-09-20T00:00:00+00:00",
                ),
            )

        with self.assertRaisesRegex(ConductorError, "Use 'Plan again with directions' instead"):
            self.controller.review_task(task_id, "retry", "do not repeat local execution")

        event = self.controller.db.query(
            "SELECT details_json FROM audit_events WHERE event_type='BETA_ESCALATION_REQUIRED'"
        )[0]
        self.assertEqual(json.loads(event["details_json"])["required_route"], "codex-terra-or-human")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_independent_acp_nodes_dispatch_in_parallel_without_herdr_and_survive_restart(self, _health):
        """The beta's two-worker slice owns ACP lifecycle in the controller.

        Herdr's optional console health must not reduce independently eligible
        ACP roots to zero.  Both fake sessions stay active across a fresh
        controller instance, while the dependent node remains gated.
        """
        controller_config = self.root / "config" / "controller.json"
        config_body = json.loads(controller_config.read_text())
        config_body["worker_limit"] = 2
        config_body["inference_slots"] = 2
        config_body["omp_execution"]["transport"] = "acp"
        controller_config.write_text(json.dumps(config_body))
        self.controller.settings = replace(
            self.controller.settings, worker_limit=2, inference_slots=2,
            omp_execution_transport="acp",
        )
        self.controller.herdr.health = lambda: {"healthy": False, "reason": "console unavailable"}
        self.controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        stand_in_agent_tool(self.controller)
        self.controller.herdr.create_workspace = lambda *_, **__: self.fail("ACP must not launch a Herdr workspace")
        self.controller.herdr.start_omp = lambda *_, **__: self.fail("ACP must not start an interactive Herdr agent")
        # ACP configuration admits only direct argv checks.  Keep this
        # transport-specific fixture independent from the legacy shorthand
        # used elsewhere in this test class.
        acp_brief = TaskBrief.legacy(
            task_id="objective-acp-parallel", repository_id="example/forgecommand",
            objective="Exercise two isolated ACP roots", write_scope=["src/**"],
            checks=["python3 -m unittest discover -s tests -q"],
            created_at=datetime(2026, 9, 18, tzinfo=UTC).isoformat(),
        )
        spec_body = self.multi_node_spec().to_object()
        spec_body["brief_digest"] = acp_brief.digest
        for node in spec_body["nodes"]:
            node["checks"] = ["python3 -m unittest discover -s tests -q"]
        acp_spec = PlanSpec.from_object(spec_body)
        starts: list[str] = []

        class FakeRunner:
            def close(self):
                pass

        def fake_acp_start(*, runner_id, token, launch, prompt, control_socket_path,
                           task_packet, worktree, worker_identity, model_identity, agent_tool=None):
            identity = process_identity(os.getpid())
            self.assertIsNotNone(identity)
            self.assertTrue(self.controller.db.query(
                "SELECT 1 FROM capability_claims WHERE attempt_id=? AND state='ACTIVE'",
                (task_packet["attempt_id"],),
            ))
            self.assertTrue(self.controller.acp_store.transition(
                runner_id, "PREPARED", "STARTING", pid=os.getpid(), process=identity,
            ))
            self.assertTrue(self.controller.acp_store.transition(
                runner_id, "STARTING", "READY", session_id=f"session-{len(starts) + 1}",
            ))
            self.assertTrue(self.controller.acp_store.transition(runner_id, "READY", "RUNNING"))
            starts.append(runner_id)
            return f"session-{len(starts)}", FakeRunner()

        self.controller._start_acp_runtime = fake_acp_start
        summary = self.controller.submit_objective(
            acp_brief, risk_class="MEDIUM", plan_spec=acp_spec,
        )
        self.controller.refresh_ready()

        receipts = self.controller.dispatch_ready()

        self.assertEqual(len(receipts), 2)
        failures = self.controller.db.query(
            "SELECT reason FROM audit_events WHERE event_type='DISPATCH_FAILED' ORDER BY audit_id"
        )
        self.assertEqual(
            {receipt["state"] for receipt in receipts}, {"RUNNING"},
            {"receipts": receipts, "failure_reasons": [row["reason"] for row in failures]},
        )
        self.assertEqual(len(starts), 2)
        self.assertTrue(all(receipt["runner_id"] for receipt in receipts))
        self.assertTrue(all(receipt["herdr_pane_id"] is None for receipt in receipts))
        runs = self.controller.db.query(
            "SELECT runner_id,attempt_id,session_id,state FROM runtime_runs ORDER BY runner_id"
        )
        self.assertEqual(len(runs), 2)
        self.assertEqual({row["attempt_id"] for row in runs}, {
            receipt["attempt_id"] for receipt in receipts
        })
        self.assertEqual(len({row["session_id"] for row in runs}), 2)
        self.assertEqual({row["state"] for row in runs}, {"RUNNING"})
        self.assertEqual(len(self.controller.db.query(
            "SELECT * FROM capability_claims WHERE state='ACTIVE'"
        )), 2)
        review = next(task for task in summary["tasks"] if task["node_id"] == "review")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id=?", (review["task_id"],)
        )[0]["state"], "QUEUED")
        from forgecommand.queries import QueryService
        status = QueryService(self.controller.db.path, safe_settings={
            "configured_worker_limit": self.controller.settings.worker_limit,
            "inference_slot_count": self.controller.settings.inference_slots,
        }).project("status")["data"]
        self.assertEqual(status["active_worker_count"], 2)
        self.assertEqual(status["configured_worker_limit"], 2)
        self.assertEqual(status["inference_slot_count"], 2)

        restarted = Controller.from_root(self.root)
        restarted.herdr.health = lambda: {"healthy": False, "reason": "console unavailable"}
        recovery = restarted.recover()

        self.assertEqual(recovery["workers_missing_from_runtime"], [])
        self.assertEqual(recovery["released_capacity_claims"], [])
        self.assertEqual(len(restarted.db.query(
            "SELECT * FROM tasks WHERE state='RUNNING'"
        )), 2)
        self.assertEqual(len(restarted.db.query(
            "SELECT * FROM attempts WHERE status='RUNNING'"
        )), 2)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_unavailable_capability_is_persisted_and_dispatch_fails_closed(self, _health):
        self.controller.herdr.health = lambda: {"healthy": False, "reason": "offline"}

        summary = self.controller.submit_objective(self.brief, risk_class="MEDIUM")

        self.assertEqual(summary["status"], "BLOCKED_CAPABILITY")
        self.assertIsNone(summary["tasks"][0]["assigned_capability_id"])
        self.controller.refresh_ready()
        with self.assertRaisesRegex(ConductorError, "no eligible capability"):
            self.controller.create_attempt(summary["tasks"][0]["task_id"])
        self.assertEqual(self.controller.db.query("SELECT * FROM attempts"), [])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_model_contract_change_selects_without_scheduler_changes(self, _health):
        self.runtime_available()
        self.controller.refresh_capabilities()
        canary = replace(
            self.controller.settings.inference_endpoints[0], endpoint_id="example-canary",
            model_identity="example-provider/example-model-canary", served_model_id="example-model-canary",
            context_capacity=131072, capability_tier="luna", cost_rank=10,
        )
        self.controller.settings = replace(
            self.controller.settings,
            inference_primary_url="http://127.0.0.1:8001",
            inference_primary_endpoint_id="example-canary",
            inference_primary_harness="example-server",
            inference_primary_model_identity="example-provider/example-model-canary",
            inference_primary_served_model_id="example-model-canary",
            inference_primary_model_roles=("implementation", "test", "documentation"),
            inference_primary_context_capacity=131072,
            inference_endpoints=(canary,),
        )
        summary = self.controller.submit_objective(self.brief, risk_class="MEDIUM")

        self.assertEqual(
            summary["tasks"][0]["assigned_capability_id"],
            PANE_ADAPTER_ID + ":example-canary",
        )
        capabilities = {
            row["capability_id"]: row
            for row in self.controller.db.query("SELECT * FROM worker_capabilities")
        }
        old_capability = capabilities[PANE_ADAPTER_ID + ":local-primary"]
        capability = capabilities[PANE_ADAPTER_ID + ":example-canary"]
        self.assertEqual(old_capability["availability"], "UNAVAILABLE")
        self.assertEqual(old_capability["dispatchable"], 0)
        self.assertEqual(capability["model_identity"], "example-provider/example-model-canary")
        self.assertEqual(capability["context_capacity"], 131072)
        self.assertEqual(
            json.loads(capability["evidence_json"])["inference_harness"],
            "example-server",
        )

        self.controller.refresh_ready()
        packet = self.controller.create_attempt(summary["tasks"][0]["task_id"])
        worker_configuration = packet["result_template"]["worker_configuration"]
        self.assertEqual(worker_configuration["inference_endpoint_id"], "example-canary")
        self.assertEqual(worker_configuration["inference_harness"], "example-server")
        self.assertEqual(
            worker_configuration["served_model_id"], "example-model-canary",
        )

    def test_structured_task_persists_immutable_brief_snapshot(self):
        task_id = self.controller.add_task_from_brief(self.brief, risk_class="LOW")
        row = self.controller.db.query(
            """SELECT t.brief_digest,b.canonical_json,b.digest
               FROM tasks t JOIN task_briefs b ON b.brief_id=t.brief_id
               WHERE t.task_id=?""",
            (task_id,),
        )[0]

        self.assertEqual(row["brief_digest"], self.brief.digest)
        self.assertEqual(row["digest"], self.brief.digest)
        self.assertEqual(json.loads(row["canonical_json"]), self.brief.to_object())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_capability_capacity_claims_are_atomic_and_recoverable(self, _health):
        self.controller.settings = replace(
            self.controller.settings, worker_limit=1, inference_slots=1,
        )
        self.runtime_available()
        second_brief = TaskBrief.legacy(
            task_id="objective-two", repository_id="example/forgecommand",
            objective="Implement another slice", write_scope=["tests/**"],
            checks=["python -m unittest"],
            created_at=datetime(2026, 9, 18, tzinfo=UTC).isoformat(),
        )
        first_plan = self.controller.submit_objective(self.brief, risk_class="MEDIUM")
        second_plan = self.controller.submit_objective(second_brief, risk_class="MEDIUM")
        self.controller.refresh_ready()
        first_packet = self.controller.create_attempt(first_plan["tasks"][0]["task_id"])
        second_packet = self.controller.create_attempt(second_plan["tasks"][0]["task_id"])

        first_claim = self.controller._acquire_capability_claim(
            capability_id=PANE_ADAPTER_ID + ":local-primary",
            task_id=first_packet["task_id"], attempt_id=first_packet["attempt_id"],
        )
        with self.assertRaisesRegex(ConductorError, "capacity exhausted"):
            self.controller._acquire_capability_claim(
                capability_id=PANE_ADAPTER_ID + ":local-primary",
                task_id=second_packet["task_id"], attempt_id=second_packet["attempt_id"],
            )
        self.assertEqual(first_claim, f"capclaim-{first_packet['attempt_id']}")

        recovery = self.controller.recover()
        self.assertEqual(recovery["released_capacity_claims"], [first_packet["attempt_id"]])
        second_claim = self.controller._acquire_capability_claim(
            capability_id=PANE_ADAPTER_ID + ":local-primary",
            task_id=second_packet["task_id"], attempt_id=second_packet["attempt_id"],
        )
        self.assertEqual(second_claim, f"capclaim-{second_packet['attempt_id']}")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_failure_decision_is_idempotent_and_applies_after_deferral(self, _health):
        self.runtime_available()
        plan = self.controller.submit_objective(self.brief, risk_class="MEDIUM")
        self.controller.refresh_ready()
        packet = self.controller.create_attempt(plan["tasks"][0]["task_id"])
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id=?", (packet["task_id"],))
        observed = datetime(2026, 9, 19, 12, tzinfo=UTC)

        first = self.controller.record_failure(
            task_id=packet["task_id"], attempt_id=packet["attempt_id"],
            failure_class=FailureClass.TIMEOUT, reason="lease expired", now=observed,
        )
        replay = self.controller.record_failure(
            task_id=packet["task_id"], attempt_id=packet["attempt_id"],
            failure_class=FailureClass.TIMEOUT, reason="different duplicate", now=observed,
        )

        self.assertEqual(first["decision_id"], replay["decision_id"])
        self.assertEqual(first["status"], "PENDING")
        self.assertEqual(first["deferred_until"], "2026-09-19T12:01:00+00:00")
        self.assertEqual(self.controller.apply_due_retries(now="2026-09-19T12:00:59+00:00"), [])
        self.assertEqual(
            self.controller.apply_due_retries(now="2026-09-19T12:01:00+00:00"),
            [first["decision_id"]],
        )
        task = self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (packet["task_id"],))[0]
        self.assertEqual(task["state"], "QUEUED")


if __name__ == "__main__":
    unittest.main()
