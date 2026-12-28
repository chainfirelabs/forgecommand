"""Deterministic controller-bound Slice-6 advance boundary tests.

These tests deliberately stop at the non-launching eligibility boundary.  A
missing active fleet is a useful fake-runtime fixture: advance must not create
ownership rows, invoke ACP, or alter the checkout's default refs.
"""
from __future__ import annotations

import json
import hashlib
import subprocess
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand.controller import Controller
from forgecommand.assistant_process_supervisor import IdentityRead, _Temporary
from forgecommand.errors import ConfigurationError, ConductorError
from forgecommand.environment_contracts import canonical_json_bytes
from forgecommand.environment_preview import authority_export, inspect, preview
from forgecommand.fleet_lifecycle import _digest
from forgecommand.packets import validate_task_packet
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.test_assistant_process_supervisor import _Process
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# End-to-end module: scripts/run_tests_parallel.py selects or skips these with --only-slow / --skip-slow.
SLOW_END_TO_END = True


class EnvironmentAdvanceBoundaryTests(EnvironmentAdvanceFixture):
    def test_plan_bound_fleet_confirmation_rederives_every_projection(self) -> None:
        self._activate_eligible_fleet()
        plan = self.controller.plan_fleet_activation(
            fleet_id="fleet-one", confirmation_ids=["confirm-second"],
        )
        recorded = self.controller.confirm_fleet_activation(
            plan=plan, confirmation_id="confirm-second", confirmation_type="FLEET_ACTIVATION",
            expires_at=(datetime.now(UTC) + timedelta(days=1)).isoformat(),
            actor="tester", reason="confirm current plan",
        )
        self.assertFalse(recorded["idempotent"])
        row = self.controller.db.query(
            "SELECT fleet_id,plan_digest,deployment_profile_id,network_posture_digest FROM fleet_confirmation_records WHERE confirmation_id=?",
            ("confirm-second",),
        )[0]
        self.assertEqual(plan["fleet_id"], row["fleet_id"])
        self.assertEqual(plan["plan_digest"], row["plan_digest"])
        bad = json.loads(json.dumps(plan)); bad["network_posture"] = {"network": "forged"}
        with self.assertRaisesRegex(ConfigurationError, "stale or malformed"):
            self.controller.confirm_fleet_activation(
                plan=bad, confirmation_id="confirm-forged", confirmation_type="FLEET_ACTIVATION",
                expires_at=(datetime.now(UTC) + timedelta(days=1)).isoformat(),
                actor="tester", reason="forged plan",
            )

    def test_missing_fleet_is_zero_write_and_never_starts_fake_runtime(self) -> None:
        execution_id = self._queued_execution()
        fake_start = Mock(side_effect=AssertionError("ACP must not start for blocked eligibility"))
        self.controller._start_acp_runtime = fake_start
        before_ref = subprocess.check_output(["git", "-C", str(self.repo), "symbolic-ref", "--short", "HEAD"], text=True).strip()
        before_branch = subprocess.check_output(["git", "-C", str(self.repo), "branch", "--show-current"], text=True).strip()
        result = self.controller.environment_advance(execution_id)
        self.assertEqual(len(result), 1)
        self.assertIn("NO_ACTIVE_FLEET_EPOCH", result[0]["blocked"])
        fake_start.assert_not_called()
        for table in ("attempts", "capability_claims", "workers", "worktrees", "branches", "leases", "runtime_runs", "environment_attempt_bindings"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        self.assertEqual(before_ref, subprocess.check_output(["git", "-C", str(self.repo), "symbolic-ref", "--short", "HEAD"], text=True).strip())
        self.assertEqual(before_branch, subprocess.check_output(["git", "-C", str(self.repo), "branch", "--show-current"], text=True).strip())

    def test_repeated_advance_and_controller_restart_remain_zero_write(self) -> None:
        execution_id = self._queued_execution()
        self.assertEqual(self.controller.environment_advance(execution_id)[0]["blocked"], ["NO_ACTIVE_FLEET_EPOCH"])
        restarted = Controller.from_root(self.controller_root)
        self.assertEqual(restarted.environment_advance(execution_id)[0]["blocked"], ["NO_ACTIVE_FLEET_EPOCH"])
        self.assertEqual([], restarted.db.query("SELECT * FROM attempts"))
        self.assertEqual([], restarted.db.query("SELECT * FROM environment_attempt_bindings"))

    def test_queued_environment_cancellation_replays_and_does_not_block_a_new_saga(self) -> None:
        execution_id = self._queued_execution()
        task_id = self.controller.db.query(
            "SELECT task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,),
        )[0]["task_id"]

        canceled = self.controller.cancel_task(task_id)

        self.assertEqual("CANCELED", canceled["state"])
        status = self.controller.environment_execution_status(execution_id)
        self.assertEqual("CANCELED", status["state"])
        self.assertEqual("CANCELED", status["nodes"][0]["state"])
        self.controller.contract_ledger_replay()
        events = self.controller.db.query(
            "SELECT attempt_id FROM environment_execution_events WHERE execution_id=? AND event_type='CANCELED'",
            (execution_id,),
        )
        self.assertEqual(1, len(events))
        self.assertIsNone(events[0]["attempt_id"])

        (self.repo / "SECOND.md").write_text("second environment\n")
        subprocess.run(["git", "-C", str(self.repo), "add", "SECOND.md"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "second environment"], check=True)
        restarted = Controller.from_root(self.controller_root)
        authority = restarted.environment_authority_export()
        authority_path = Path(self.temp.name) / "second-authority.json"
        authority_path.write_text(json.dumps(authority))
        _entries, policy, _digest = authority_export(authority)
        policy_path = Path(self.temp.name) / "second-policy.json"
        policy_path.write_text(json.dumps(policy))
        prepared = preview(
            inspect([self.repo], registry_path=authority_path, policy_path=policy_path),
            policy_path=policy_path,
        )
        confirmed = restarted.prepare_environment_saga(
            prepared, registry_path=str(authority_path), policy_path=str(policy_path),
            confirmation=prepared.digest, actor="operator", reason="prepare replacement saga",
        )
        replacement = restarted.execute_environment_saga(
            confirmed["saga_id"], actor="operator", reason="execute replacement saga",
        )
        self.assertEqual("STARTED", replacement["status"])
        self.assertFalse(replacement["idempotent"])

    def test_eligible_advance_durably_binds_everything_before_fake_acp_launch(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        before_refs = self._refs()

        def fake_start(**kwargs):
            attempt = self.controller.db.query("SELECT * FROM attempts")[0]
            runtime = self.controller.db.query("SELECT * FROM runtime_runs")[0]
            binding = self.controller.db.query("SELECT * FROM environment_attempt_bindings")[0]
            event = self.controller.db.query("SELECT * FROM environment_execution_events WHERE event_type='ATTEMPT_BOUND'")[0]
            claim = self.controller.db.query("SELECT * FROM capability_claims WHERE state='ACTIVE'")[0]
            worker = self.controller.db.query("SELECT * FROM workers WHERE state='LEASED'")[0]
            worktree = self.controller.db.query("SELECT * FROM worktrees WHERE state='ACTIVE'")[0]
            branch = self.controller.db.query("SELECT * FROM branches WHERE state='CANDIDATE'")[0]
            lease = self.controller.db.query("SELECT * FROM leases WHERE state='ACTIVE'")[0]
            self.assertEqual("LEASED", attempt["status"])
            self.assertEqual("PREPARED", runtime["state"])
            self.assertEqual(attempt["attempt_id"], binding["attempt_id"])
            self.assertEqual(attempt["attempt_id"], event["attempt_id"])
            self.assertEqual((attempt["attempt_id"], attempt["dispatch_id"], attempt["task_id"]), (runtime["attempt_id"], runtime["dispatch_id"], runtime["task_id"]))
            self.assertEqual((attempt["attempt_id"], attempt["task_id"]), (claim["attempt_id"], claim["task_id"]))
            self.assertEqual(attempt["attempt_id"], worktree["attempt_id"])
            self.assertEqual(attempt["task_id"], worktree["task_id"])
            self.assertEqual((worktree["worker_id"], attempt["attempt_id"]), (worker["worker_id"], lease["attempt_id"]))
            self.assertEqual((worktree["worktree_id"], attempt["task_id"]), (lease["worktree_id"], lease["task_id"]))
            self.assertEqual((attempt["attempt_id"], attempt["task_id"]), (branch["attempt_id"], branch["task_id"]))
            self.assertEqual((execution_id, binding["node_id"], attempt["task_id"]), (event["execution_id"], event["node_id"], event["task_id"]))
            packet = json.loads(attempt["task_packet_json"])
            validate_task_packet(packet)
            self.assertEqual("1.1", packet["schema_version"])
            self.assertEqual(packet["attempt_id"], binding["attempt_id"])
            self.assertEqual(packet["dispatch_id"], attempt["dispatch_id"])
            self.assertEqual(binding["task_packet_digest"], hashlib.sha256(json.dumps(packet, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
            self.assertEqual(binding["activation_event_id"], "activation-one")
            self.assertEqual(binding["activation_epoch"], 1)
            launch_arguments = kwargs["launch"].arguments
            state_mount = launch_arguments.index("/state")
            state_dir = Path(launch_arguments[state_mount - 1])
            config_mount = launch_arguments.index("/config")
            config_dir = Path(launch_arguments[config_mount - 1])
            self.assertEqual((state_dir / "models.yml").read_bytes(), (config_dir / "models.yml").read_bytes())
            self.assertEqual((state_dir / "models.yml").stat().st_mode & 0o777, 0o600)
            self.assertEqual(packet["environment_context"]["execution_id"], binding["execution_id"])
            self.assertEqual(packet["environment_context"]["node_id"], binding["node_id"])
            self.assertEqual(packet["environment_context"]["base_sha"], binding["base_sha"])
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (runtime["runner_id"],))
            return "fake-session", None

        self.controller._start_acp_runtime = Mock(side_effect=fake_start)
        first = self.controller.environment_advance(execution_id)
        self.assertEqual("fake-session", first[0]["session_id"])
        self.controller._start_acp_runtime.assert_called_once()
        self.assertEqual(before_refs, self._refs())
        self.assertEqual("STARTED", self.controller.environment_execution_status(execution_id)["state"])
        self.controller.contract_ledger_replay()
        counts = {table: len(self.controller.db.query(f"SELECT * FROM {table}")) for table in ("attempts", "capability_claims", "environment_attempt_bindings", "environment_execution_events")}
        replay = self.controller.environment_advance(execution_id)
        restarted = Controller.from_root(self.controller_root)
        self.assertTrue(replay[0]["idempotent_replay"])
        self.assertTrue(restarted.environment_advance(execution_id)[0]["idempotent_replay"])
        self.assertEqual(counts, {table: len(restarted.db.query(f"SELECT * FROM {table}")) for table in counts})

    def test_packet_corruption_is_rejected_before_idempotent_return(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        def fake_start(**kwargs):
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (kwargs["runner_id"],))
            return "fake", None
        self.controller._start_acp_runtime = Mock(side_effect=fake_start)
        self.controller.environment_advance(execution_id)
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET task_packet_json='{}' WHERE attempt_id=?", (attempt_id,))
        with self.assertRaisesRegex(Exception, "attempt binding projection"):
            self.controller.environment_advance(execution_id)

    def test_full_environment_context_is_exact_and_coherent_context_corruption_rejects_every_boundary(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        def fake_start(**kwargs):
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (kwargs["runner_id"],))
            return "fake", None
        self.controller._start_acp_runtime = Mock(side_effect=fake_start)
        self.controller.environment_advance(execution_id)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        binding = self.controller.db.query("SELECT * FROM environment_attempt_bindings")[0]
        packet = json.loads(attempt["task_packet_json"])
        context = packet["environment_context"]
        self.assertEqual({"execution_id", "saga_id", "environment_id", "spec_digest", "preview_id", "preview_digest", "confirmation_digest", "node_id", "node_digest", "member_id", "repository_id", "ref", "base_sha", "dependency_evidence", "declared_inputs", "declared_outputs", "qualification_requirement_digest", "event_head"}, set(context))
        self.controller.environment_execution_status(execution_id)
        self.controller.contract_ledger_replay()
        trigger_sql = self.controller.db.query("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='environment_attempt_bindings_immutable_update'")[0]["sql"]
        variants = {
            "preview_id": "other-preview", "preview_digest": "0" * 64, "confirmation_digest": "1" * 64,
            "node_digest": "2" * 64, "dependency_evidence": ["unproven"],
            "declared_inputs": ["other-input"], "declared_outputs": ["other-output"],
            "qualification_requirement_digest": "3" * 64,
            "event_head": {"event_id": "other-release", "payload_sha256": "4" * 64},
        }

        def persist(candidate):
            digest = hashlib.sha256(canonical_json_bytes(candidate)).hexdigest()
            binding_payload = json.loads(binding["payload_json"])
            binding_payload["task_packet_digest"] = digest
            binding_digest = hashlib.sha256(canonical_json_bytes(binding_payload)).hexdigest()
            with self.controller.db.transaction() as connection:
                connection.execute("DROP TRIGGER environment_attempt_bindings_immutable_update")
                connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (canonical_json_bytes(candidate).decode(), attempt["attempt_id"]))
                connection.execute("UPDATE environment_attempt_bindings SET task_packet_digest=?,payload_json=?,payload_sha256=? WHERE attempt_id=?", (digest, canonical_json_bytes(binding_payload).decode(), binding_digest, attempt["attempt_id"]))
                connection.execute(trigger_sql)

        for name, value in variants.items():
            with self.subTest(name=name):
                candidate = json.loads(json.dumps(packet)); candidate["environment_context"][name] = value
                persist(candidate)
                for action in (lambda: self.controller.environment_execution_status(execution_id), self.controller.contract_ledger_replay, lambda: self.controller.environment_advance(execution_id)):
                    with self.assertRaisesRegex(Exception, "attempt binding projection"):
                        action()
                persist(packet)

    def test_prepared_runtime_on_restart_terminally_fails_and_releases(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        with patch("forgecommand.controller.write_omp_acp_configuration", side_effect=SystemExit("simulated crash after commit")):
            with self.assertRaises(SystemExit):
                self.controller.environment_advance(execution_id)
        self.assertEqual("PREPARED", self.controller.db.query("SELECT state FROM runtime_runs")[0]["state"])
        restarted = Controller.from_root(self.controller_root)
        result = restarted.environment_advance(execution_id)
        self.assertEqual("PREPARED_TERMINALLY_FAILED", result[0]["recovered"])
        self.assertEqual("FAILED", restarted.db.query("SELECT state FROM runtime_runs")[0]["state"])
        self.assertEqual("RELEASED", restarted.db.query("SELECT state FROM capability_claims")[0]["state"])
        self.assertEqual("RELEASED", restarted.db.query("SELECT state FROM leases")[0]["state"])

    def test_writer_revalidation_rolls_back_changed_activation(self) -> None:
        self._assert_writer_revalidation_rollback("activation")

    def test_writer_revalidation_rolls_back_changed_qualification(self) -> None:
        self._assert_writer_revalidation_rollback("qualification")

    def test_writer_revalidation_rolls_back_changed_runtime_configuration(self) -> None:
        self._assert_writer_revalidation_rollback("config")

    def test_writer_revalidation_rolls_back_changed_health(self) -> None:
        self._assert_writer_revalidation_rollback("health")

    def test_the_environment_launch_hands_the_isolated_bridge_the_configured_endpoint_map(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        with patch("forgecommand.environment_saga.OMPACPLaunch.build", side_effect=RuntimeError("fake launch failure")) as build:
            with self.assertRaisesRegex(RuntimeError, "fake launch failure"):
                self.controller.environment_advance(execution_id)
        handed = build.call_args.kwargs["endpoint_urls"]
        self.assertEqual(self.controller.settings.endpoint_urls(), handed)
        self.assertTrue(handed)

    def test_launch_failure_retains_worktree_and_evidence_but_releases_capacity(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        before_refs = self._refs()
        self.controller._start_acp_runtime = Mock(side_effect=RuntimeError("fake launch failure"))
        with self.assertRaisesRegex(RuntimeError, "fake launch failure"):
            self.controller.environment_advance(execution_id)
        worktree = self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"]
        self.assertTrue(Path(worktree).is_dir())
        self.assertEqual("FAILED", self.controller.db.query("SELECT state FROM runtime_runs")[0]["state"])
        self.assertEqual("RELEASED", self.controller.db.query("SELECT state FROM capability_claims")[0]["state"])
        self.assertEqual("RELEASED", self.controller.db.query("SELECT state FROM leases")[0]["state"])
        self.assertEqual("DISPATCH_FAILED", self.controller.db.query("SELECT status FROM attempts")[0]["status"])
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM environment_attempt_bindings")))
        self.assertEqual(before_refs, self._refs())

    def test_non_root_or_malformed_depends_on_never_prepares_ownership(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        node = self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]
        original = json.loads(node["payload_json"])
        fake_start = Mock(side_effect=AssertionError("dependent nodes never launch"))
        self.controller._start_acp_runtime = fake_start
        for value, expected in ((["another-node"], "DEPENDENCIES_PENDING"), (None, "DEPENDENCIES_INVALID")):
            body = json.loads(json.dumps(original)); body["node"]["depends_on"] = value
            original_query = self.controller.db.query
            def query(sql, params=()):
                if "FROM environment_execution_nodes WHERE execution_id=? AND node_kind='repository'" in sql:
                    return [{**dict(node), "payload_json": json.dumps(body, sort_keys=True, separators=(",", ":"))}]
                return original_query(sql, params)
            with patch.object(self.controller.db, "query", side_effect=query):
                self.assertEqual([expected], self.controller.environment_advance(execution_id)[0]["blocked"])
            self._zero_ownership()
        fake_start.assert_not_called()

    def test_catalog_change_before_commit_cleans_unowned_artifact_and_retry_succeeds(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        original = self.controller._evaluate_environment_on_connection
        initial_policy = json.loads(json.dumps(self.controller.policy_body))

        def mutate_catalog(connection, **kwargs):
            self.controller.policy_body["check_catalog"]["checks"]["example/forgecommand/controller"]["argv"] = ["/usr/bin/python3", "-m", "compileall", "tests"]
            return original(connection, **kwargs)

        with patch.object(self.controller, "_evaluate_environment_on_connection", side_effect=mutate_catalog):
            with self.assertRaisesRegex(Exception, "catalog changed"):
                self.controller.environment_advance(execution_id)
        self._zero_ownership()
        self.assertEqual([], subprocess.check_output(["git", "-C", str(self.repo), "branch", "--list", "agent/*"], text=True).split())
        self.controller.policy_body["check_catalog"]["checks"]["example/forgecommand/controller"]["argv"] = initial_policy["check_catalog"]["checks"]["example/forgecommand/controller"]["argv"]   # (in place: the controller's own document)
        self.controller._start_acp_runtime = Mock(return_value=("fake", None))
        self.assertEqual("fake", self.controller.environment_advance(execution_id)[0]["session_id"])

    def test_postcommit_configuration_failure_releases_and_removes_runner_secret_material(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        with patch("forgecommand.controller.write_omp_acp_configuration", side_effect=OSError("token/config fault")):
            with self.assertRaisesRegex(OSError, "token/config fault"):
                self.controller.environment_advance(execution_id)
        runtime = self.controller.db.query("SELECT * FROM runtime_runs")[0]
        self.assertEqual("FAILED", runtime["state"])
        self.assertFalse(Path(runtime["control_socket_path"]).parent.exists())
        self.assertEqual("RELEASED", self.controller.db.query("SELECT state FROM capability_claims")[0]["state"])
        self.assertEqual("RELEASED", self.controller.db.query("SELECT state FROM leases")[0]["state"])

    def test_result_first_no_change_is_verified_once_then_completed_without_ref_or_remote_mutation(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt()
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        before_refs = self._refs()
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="NO_CHANGE", base_sha=base)))
        first = self.controller.environment_advance(execution_id)
        self.assertEqual("NODE_VERIFIED_NO_CHANGE", first[0]["environment_event"])
        self.assertEqual("ACCEPTED", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
        self.assertEqual(before_refs, self._refs())
        events = self.controller.db.query("SELECT event_type FROM environment_execution_events")
        self.assertEqual(["NODE_VERIFIED_NO_CHANGE", "COMPLETED_NO_CHANGE"], [row["event_type"] for row in events if row["event_type"] in {"NODE_VERIFIED_NO_CHANGE", "COMPLETED_NO_CHANGE"}])
        restarted = Controller.from_root(self.controller_root)
        restarted._release_acp_result_ownership_for_verification = Mock()
        restarted.environment_advance(execution_id)
        self.assertEqual(events, restarted.db.query("SELECT event_type FROM environment_execution_events"))

    def test_result_first_changed_success_without_independent_reviewer_stops_before_integration(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt()
        attempt = self.controller.db.query("SELECT base_sha FROM attempts")[0]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=attempt["base_sha"], changed_files=["src/fixture.py"])))
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", result[0]["review"]["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
        types = [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")]
        self.assertNotIn("NODE_VERIFIED_CHANGED", types); self.assertEqual(1, types.count("HUMAN_APPROVAL_REQUIRED"))
        self.assertNotIn("REVIEW_PASSED", types)
        self.assertNotIn("COMPLETED_NO_CHANGE", types)

    def test_distinct_qualified_sol_reviewer_passes_before_shadow_integration_and_replays_exactly(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.controller.environment_review_runner = Mock(return_value={"decision":"PASS", "summary":"approved", "findings":[], "rework_instructions":[]})
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("PASS", result[0]["review"]["outcome"])
        types = [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")]
        self.assertEqual(1, types.count("REVIEW_PASSED")); self.assertEqual(1, types.count("NODE_VERIFIED_CHANGED"))
        review = self.controller.db.query("SELECT * FROM environment_review_invocations")[0]
        payload = json.loads(review["payload_json"])
        self.assertEqual(review["request_digest"], hashlib.sha256(canonical_json_bytes(payload["request"])).hexdigest())
        self.assertNotEqual(review["executor_identity_digest"], review["reviewer_identity_digest"])
        before = [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")]
        restarted = Controller.from_root(self.controller_root)
        restarted.environment_advance(execution_id)
        self.assertEqual(before, [row["event_type"] for row in restarted.db.query("SELECT event_type FROM environment_execution_events")])

    def test_the_qualified_cloud_reviewer_is_not_started_while_the_cloud_route_is_not_allowed_and_a_person_reviews(self) -> None:
        # Stage 17a.3: the qualified reviewer reaches a cloud connection, so it needs cloud connections on, the air-gapped lock off and the repository granted.
        from forgecommand.cloud_access import CloudAccess, WORDS_UNGRANTED
        execution_id, packet, result_path = self._bound_result_attempt(codex_reviewer=True)
        CloudAccess(self.controller.db).revoke(["example/forgecommand"], actor="Alex")
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.controller.environment_reviewer_identity_inspector = Mock(side_effect=AssertionError("the cloud reviewer must not be inspected or started"))
        result = self.controller.environment_advance(execution_id)
        self.assertEqual(("HUMAN_REVIEW_REQUIRED", "CLOUD_NOT_ALLOWED"), (result[0]["review"]["outcome"], result[0]["review"]["reason"]))
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id LIKE 'environment-reviewer-%'"))
        reasons = " ".join(row["reason"] for row in self.controller.db.query("SELECT reason FROM environment_execution_events"))
        self.assertIn(WORDS_UNGRANTED, reasons)

    def test_cloud_turned_off_after_the_first_decision_starts_no_qualified_cloud_reviewer(self) -> None:
        from forgecommand.cloud_access import CloudAccess, WORDS_OFF
        from forgecommand.settings_store import CONNECTIONS, SettingsStore
        execution_id, packet, result_path = self._bound_result_attempt(codex_reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.controller.environment_reviewer_identity_inspector = Mock(return_value={"build": "codex-cli 0.153.4", "harness_digest": "b" * 64, "executable_path": "/qualified/codex"})
        response = {"decision": "PASS", "summary": "independent bounded review", "findings": [], "rework_instructions": []}
        self.controller.environment_reviewer_supervisor_kwargs = {
            "process_factory": lambda *_args, **_kwargs: _Process(json.dumps(response).encode()),
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "b" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            "environment": {"HOME": "fake-home", "PATH": "fake-path"},
        }
        store = SettingsStore(self.controller.db)

        class TurnsOffAfterTheFirstLook(CloudAccess):
            looks = 0

            def decision(self, repository_id, **kwargs):
                result = super().decision(repository_id, **kwargs)
                type(self).looks += 1
                if type(self).looks == 1:      # the request is in flight: an administrator turns cloud connections off
                    store.change({CONNECTIONS: "off"}, based_on=store.current().version, actor="Alex", reason="turned off", may_remove_lock=True)
                return result

        with patch("forgecommand.environment_saga.CloudAccess", TurnsOffAfterTheFirstLook):
            result = self.controller.environment_advance(execution_id)
        self.assertEqual(("HUMAN_REVIEW_REQUIRED", "CLOUD_NOT_ALLOWED"), (result[0]["review"]["outcome"], result[0]["review"]["reason"]))
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id LIKE 'environment-reviewer-%'"))
        reasons = " ".join(row["reason"] for row in self.controller.db.query("SELECT reason FROM environment_execution_events"))
        self.assertIn(WORDS_OFF, reasons)

    def test_qualified_codex_cli_reviewer_is_external_and_persists_exact_fleet_identity(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(codex_reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(
            packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"],
        )))
        response = {"decision": "PASS", "summary": "independent bounded review",
                    "findings": [], "rework_instructions": []}
        self.controller.environment_reviewer_identity_inspector = Mock(return_value={
            "build": "codex-cli 0.153.4", "harness_digest": "b" * 64,
            "executable_path": "/qualified/codex",
        })
        self.controller.environment_reviewer_supervisor_kwargs = {
            "process_factory": lambda *_args, **_kwargs: _Process(json.dumps(response).encode()),
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "b" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            "environment": {"HOME": "fake-home", "PATH": "fake-path"},
        }
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("PASS", result[0]["review"]["outcome"])
        review = self.controller.db.query("SELECT * FROM environment_review_invocations")[0]
        payload = json.loads(review["payload_json"])
        self.assertEqual("codex-sol-reviewer", payload["capability_id"])
        self.assertEqual("qualification-codex-review", payload["qualification_id"])
        self.assertEqual("openai/gpt-5.6-sol", payload["request"]["reviewer"]["runtime_identity"]["model_identity"])
        self.assertNotEqual(review["executor_identity_digest"], review["reviewer_identity_digest"])
        profile = json.loads(self.controller.db.query(
            "SELECT payload_json FROM assistant_adapter_profiles WHERE adapter_id='codex-environment-review-v1'"
        )[0]["payload_json"])
        self.assertEqual("b" * 64, profile["qualification_binding"]["qualification_config_digest"])
        self.assertNotEqual(profile["configuration_digest"], profile["qualification_binding"]["qualification_config_digest"])
        self.assertEqual([], self.controller.db.query(
            "SELECT capability_id FROM worker_capabilities WHERE capability_id='codex-sol-reviewer'"
        ))
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM assistant_process_bindings")))

    def test_qualified_v2_review_persists_and_replays_semantic_response(self) -> None:
        """The active qualified route is seven-field v2, never a v1 downgrade."""
        execution_id, packet, result_path = self._bound_result_attempt(codex_reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(
            packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"],
        )))
        self.controller.settings = replace(self.controller.settings, environment_review_adapter={
            **self.controller.settings.environment_review_adapter, "schema_version": "2.0",
        })
        response = {"response_version": "2.0", "decision": "PASS", "summary": "independent bounded review",
                    "findings": [], "rework_instructions": [], "semantic_findings": [], "semantic_actions": []}
        self.controller.environment_reviewer_identity_inspector = Mock(return_value={
            "build": "codex-cli 0.153.4", "harness_digest": "b" * 64,
            "executable_path": "/qualified/codex",
        })
        self.controller.environment_reviewer_supervisor_kwargs = {
            "process_factory": lambda *_args, **_kwargs: _Process(json.dumps(response).encode()),
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "b" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            "environment": {"HOME": "fake-home", "PATH": "fake-path"},
        }
        node = self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]
        attempt = self.controller.db.query("SELECT attempt_id FROM attempts")[0]
        with self.controller.db.transaction(immediate=False) as connection:
            reviewer = self.controller._select_environment_reviewer(
                connection, execution_id=execution_id, node=node, attempt_id=attempt["attempt_id"], now=datetime.now(UTC),
            )
        self.assertIsNotNone(reviewer)
        self.controller._qualified_reviewer_bundle(reviewer)
        advanced = self.controller.environment_advance(execution_id)
        self.assertEqual("PASS", advanced[0]["review"]["outcome"],
                         (advanced, [dict(row) for row in self.controller.db.query("SELECT * FROM assistant_invocation_events")]))
        review = self.controller.db.query("SELECT * FROM environment_review_invocations")[0]
        payload = json.loads(review["payload_json"])
        self.assertEqual(response, payload["output"])
        self.assertEqual("codex-environment-review-v2", self.controller.db.query(
            "SELECT adapter_id FROM assistant_adapter_profiles"
        )[0]["adapter_id"])
        self.controller.contract_ledger.replay_contract_ledger()
        with self.controller.db.transaction() as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='environment_review_invocations_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER environment_review_invocations_immutable_update")
            payload["output"].pop("semantic_actions")
            payload["output_digest"] = hashlib.sha256(canonical_json_bytes(payload["output"])).hexdigest()
            digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            connection.execute("UPDATE environment_review_invocations SET payload_json=?,payload_sha256=?,output_digest=? WHERE invocation_id=?",
                               (canonical_json_bytes(payload).decode(), digest, payload["output_digest"], review["invocation_id"]))
            connection.execute(trigger)
        with self.assertRaisesRegex(Exception, "review invocation projection"):
            self.controller.contract_ledger.replay_contract_ledger()

    def test_qualified_codex_configuration_change_after_spawn_is_human_only(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(codex_reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        response = {"decision": "PASS", "summary": "bounded", "findings": [], "rework_instructions": []}
        self.controller.environment_reviewer_identity_inspector = Mock(return_value={
            "build": "codex-cli 0.153.4", "harness_digest": "b" * 64,
            "executable_path": "/qualified/codex",
        })
        def factory(*_args, **_kwargs):
            self.controller.settings.environment_review_adapter["timeout_seconds"] += 1
            return _Process(json.dumps(response).encode())
        self.controller.environment_reviewer_supervisor_kwargs = {
            "process_factory": factory,
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "b" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            "environment": {"HOME": "fake", "PATH": "fake"},
        }
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", result[0]["review"]["outcome"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations"))
        self.assertEqual(["STARTED", "FAILED"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id"
        )])
        self.assertNotIn("REVIEW_PASSED", [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")])

    def test_qualified_codex_losing_terminal_cannot_persist_domain_pass(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(codex_reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        response = {"decision": "PASS", "summary": "bounded", "findings": [], "rework_instructions": []}
        self.controller.environment_reviewer_identity_inspector = Mock(return_value={
            "build": "codex-cli 0.153.4", "harness_digest": "b" * 64,
            "executable_path": "/qualified/codex",
        })
        self.controller.environment_reviewer_supervisor_kwargs = {
            "process_factory": lambda *_args, **_kwargs: _Process(json.dumps(response).encode()),
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "b" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            "environment": {"HOME": "fake", "PATH": "fake"},
        }
        original = self.controller._qualified_reviewer_bundle
        def losing_bundle(reviewer):
            profile, runner = original(reviewer)
            invoke = runner.run
            def run(**kwargs):
                pending = invoke(**kwargs)
                runner.finalize_failure(pending, failure_class="VALIDATION_FAILURE", actor="test", reason="losing")
                return pending
            runner.run = run
            return profile, runner
        self.controller._qualified_reviewer_bundle = losing_bundle
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", result[0]["review"]["outcome"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations"))
        self.assertEqual(["STARTED", "FAILED"], [row["event_type"] for row in self.controller.db.query(
            "SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id"
        )])
        self.assertNotIn("REVIEW_PASSED", [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")])

    def test_qualified_codex_profile_rotation_fails_before_second_runtime(self) -> None:
        execution_id, _packet, _result_path = self._bound_result_attempt(codex_reviewer=True)
        node = self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]
        attempt = self.controller.db.query("SELECT attempt_id,base_sha FROM attempts")[0]
        with self.controller.db.transaction(immediate=False) as connection:
            reviewer = self.controller._select_environment_reviewer(
                connection, execution_id=execution_id, node=node, attempt_id=attempt["attempt_id"], now=datetime.now(UTC),
            )
        self.controller.environment_reviewer_identity_inspector = Mock(return_value={
            "build": "codex-cli 0.153.4", "harness_digest": "b" * 64,
            "executable_path": "/qualified/codex",
        })
        spawns = []
        response = {"decision": "PASS", "summary": "bounded", "findings": [], "rework_instructions": []}
        self.controller.environment_reviewer_supervisor_kwargs = {
            "process_factory": lambda *_args, **_kwargs: spawns.append(1) or _Process(json.dumps(response).encode()),
            "identity_reader": lambda _pid, _expected: IdentityRead("UNREADABLE"),
            "executable_inspector": lambda _path: (7, 8, "b" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            "environment": {"HOME": "fake", "PATH": "fake"},
        }
        profile, runner = self.controller._qualified_reviewer_bundle(reviewer)
        request = {"schema_version": "1.0", "execution_id": execution_id, "node_id": node["node_id"],
                   "task_id": node["task_id"], "attempt_id": attempt["attempt_id"],
                   "reviewer": reviewer["identity"],
                   "evidence": {"base_sha": attempt["base_sha"], "candidate_sha": attempt["base_sha"]}}
        observed = runner.run(profile=profile, intent=self.controller._qualified_reviewer_intent(profile, request, reviewer, node),
                              request=request, actor="test", reason="unknown")
        self.assertEqual("UNKNOWN", observed.event_type)
        self.controller.settings.environment_review_adapter["timeout_seconds"] += 1
        with self.assertRaisesRegex(ConfigurationError, "profile rotation"):
            self.controller._qualified_reviewer_bundle(reviewer)
        self.assertIn(profile.digest, self.controller._environment_reviewer_bundles)
        self.assertEqual([1], spawns)

    def test_environment_review_authority_change_before_persistence_fails_closed(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        original = self.controller._select_environment_reviewer
        calls = 0
        def changed_authority(*args, **kwargs):
            nonlocal calls
            selected = original(*args, **kwargs)
            calls += 1
            if calls == 2 and selected is not None:
                return {**selected, "activation_epoch": selected["activation_epoch"] + 1}
            return selected
        self.controller._select_environment_reviewer = changed_authority
        self.controller.environment_review_runner = Mock(return_value={"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []})
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", result[0]["review"]["outcome"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations"))
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
        self.assertNotIn("NODE_VERIFIED_CHANGED", [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")])

    def test_codex_review_domain_and_assistant_finalization_roll_back_together(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(codex_reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(
            packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"],
        )))
        response = {"decision": "PASS", "summary": "independent bounded review",
                    "findings": [], "rework_instructions": []}
        self.controller.environment_reviewer_identity_inspector = Mock(return_value={
            "build": "codex-cli 0.153.4", "harness_digest": "b" * 64,
            "executable_path": "/qualified/codex",
        })
        self.controller.environment_reviewer_supervisor_kwargs = {
            "process_factory": lambda *_args, **_kwargs: _Process(json.dumps(response).encode()),
            "identity_reader": lambda _pid, expected: IdentityRead("MATCH", expected),
            "executable_inspector": lambda _path: (7, 8, "b" * 64),
            "temporary_factory": lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            "environment": {"HOME": "fake-home", "PATH": "fake-path"},
        }
        original_bundle = self.controller._qualified_reviewer_bundle

        def fail_during_finalization(reviewer):
            profile, runner = original_bundle(reviewer)
            finalize = runner.finalize_success

            def finalize_then_fail(*args, **kwargs):
                finalize(*args, **kwargs)
                raise RuntimeError("injected domain transaction failure")

            runner.finalize_success = finalize_then_fail
            return profile, runner

        self.controller._qualified_reviewer_bundle = fail_during_finalization
        with self.assertRaisesRegex(RuntimeError, "injected domain transaction failure"):
            self.controller.environment_advance(execution_id)
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM adapter_usage_observations"))
        events = self.controller.db.query("SELECT event_type FROM assistant_invocation_events")
        self.assertEqual(["STARTED"], [row["event_type"] for row in events])

    def test_self_stale_and_unqualified_reviewers_fail_closed_without_invocation(self) -> None:
        cases = (
            {}, {"self_review": True}, {"reviewer": True, "stale_reviewer": True},
            {"reviewer": True, "qualified_reviewer": False},
            {"codex_reviewer": True, "qualified_reviewer": False},
        )
        for index, kwargs in enumerate(cases):
            if index:
                self.setUp()
            with self.subTest(kwargs=kwargs):
                execution_id, packet, result_path = self._bound_result_attempt(**kwargs)
                base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
                worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
                (worktree / "src" / "fixture.py").write_text("value = 2\n")
                result_path.parent.mkdir(parents=True, exist_ok=True)
                result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
                self.controller.environment_review_runner = Mock(side_effect=AssertionError("no ineligible reviewer invocation"))
                outcome = self.controller.environment_advance(execution_id)[0]["review"]
                self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
                self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations"))
                self.assertNotIn("NODE_VERIFIED_CHANGED", [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")])
            if index + 1 < len(cases):
                self.tearDown()

    def test_forged_reviewer_config_or_health_identity_is_not_a_candidate(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        review = self.controller.settings.endpoint("endpoint-review")
        self.controller.settings = replace(self.controller.settings, inference_endpoints=(self.controller.settings.endpoint("endpoint-one"), replace(review, model_identity="forged/reviewer")))
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.controller.environment_review_runner = Mock(side_effect=AssertionError("forged identity must not invoke review"))
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.environment_advance(execution_id)[0]["review"]["outcome"])

    def test_coherently_redigested_nested_review_forgery_is_rejected_on_replay(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.controller.environment_review_runner = Mock(return_value={"decision":"PASS", "summary":"approved", "findings":[], "rework_instructions":[]})
        self.controller.environment_advance(execution_id)
        row = self.controller.db.query("SELECT * FROM environment_review_invocations")[0]
        payload = json.loads(row["payload_json"])
        payload["evidence"]["base_sha"] = "0" * 40
        payload["request"]["evidence"] = payload["evidence"]
        payload["evidence_digest"] = hashlib.sha256(canonical_json_bytes(payload["evidence"])).hexdigest()
        digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
        with self.controller.db.transaction() as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='environment_review_invocations_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER environment_review_invocations_immutable_update")
            connection.execute("UPDATE environment_review_invocations SET payload_json=?,payload_sha256=?,evidence_digest=? WHERE invocation_id=?", (canonical_json_bytes(payload).decode(), digest, payload["evidence_digest"], row["invocation_id"]))
            connection.execute(trigger)
        with self.assertRaisesRegex(Exception, "review invocation projection"):
            self.controller.environment_execution_status(execution_id)

    def test_one_total_repair_grant_is_shared_then_exhausted_without_a_third_attempt(self) -> None:
        execution_id, _packet, _result_path = self._bound_result_attempt()
        node = self.controller.db.query("SELECT * FROM environment_execution_nodes")[0]
        first = self.controller.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (node["task_id"],))
            connection.execute("UPDATE capability_claims SET state='RELEASED' WHERE attempt_id=?", (first,))
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (first,))
        granted = self.controller._handle_environment_failure(execution_id, node, first, actor="tester", reason="check", failure_class="FAILED_DETERMINISTIC_CHECK", feedback={"kind":"check"})
        self.assertTrue(granted["replacement_queued"])
        self.controller.environment_advance(execution_id)
        attempts = self.controller.db.query("SELECT attempt_id FROM attempts ORDER BY attempt_number")
        self.assertEqual(2, len(attempts))
        second = attempts[-1]["attempt_id"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (node["task_id"],))
        exhausted = self.controller._handle_environment_failure(execution_id, node, second, actor="tester", reason="review", failure_class="REVIEW_REWORK", feedback={"kind":"review", "instructions":["fix"]})
        self.assertFalse(exhausted["replacement_queued"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
        types = [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")]
        self.assertEqual(1, types.count("REPAIR_GRANTED")); self.assertEqual(1, types.count("REPAIR_EXHAUSTED"))
        before_restart = [(row["event_id"], row["payload_sha256"]) for row in self.controller.db.query("SELECT event_id,payload_sha256 FROM environment_execution_events ORDER BY sequence_id")]
        self.assertEqual("EXHAUSTED", self.controller.environment_advance(execution_id)[0]["repair"])
        self.assertEqual(2, len(self.controller.db.query("SELECT * FROM attempts")))
        restarted = Controller.from_root(self.controller_root)
        self.assertEqual("EXHAUSTED", restarted.environment_advance(execution_id)[0]["repair"])
        self.assertEqual(before_restart, [(row["event_id"], row["payload_sha256"]) for row in restarted.db.query("SELECT event_id,payload_sha256 FROM environment_execution_events ORDER BY sequence_id")])
        self.assertEqual(2, len(restarted.db.query("SELECT * FROM attempts")))
        replacement = self.controller.db.query("SELECT * FROM attempts WHERE attempt_id=?", (second,))[0]
        binding = self.controller.db.query("SELECT * FROM environment_attempt_bindings WHERE attempt_id=?", (second,))[0]
        forged_packet = json.loads(replacement["task_packet_json"])
        forged_packet["environment_repair_feedback"] = {"prior_attempt_id": first, "evidence_digest": "0" * 64}
        forged_packet_digest = hashlib.sha256(canonical_json_bytes(forged_packet)).hexdigest()
        forged_binding = json.loads(binding["payload_json"])
        forged_binding["task_packet_digest"] = forged_packet_digest
        forged_binding_digest = hashlib.sha256(canonical_json_bytes(forged_binding)).hexdigest()
        with self.controller.db.transaction() as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='environment_attempt_bindings_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER environment_attempt_bindings_immutable_update")
            connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (canonical_json_bytes(forged_packet).decode(), second))
            connection.execute("UPDATE environment_attempt_bindings SET task_packet_digest=?,payload_json=?,payload_sha256=? WHERE attempt_id=?", (forged_packet_digest, canonical_json_bytes(forged_binding).decode(), forged_binding_digest, second))
            connection.execute(trigger)
        with self.assertRaisesRegex(Exception, "repair feedback"):
            self.controller.environment_execution_status(execution_id)

    def test_result_driven_check_and_review_rework_orders_exhaust_once_and_restart_without_writes(self) -> None:
        for index, order in enumerate((("FAILED", "SUCCESS"), ("SUCCESS", "FAILED"))):
            if index:
                self.setUp()
            with self.subTest(order=order):
                execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
                def release(attempt_id):
                    with self.controller.db.transaction() as connection:
                        connection.execute("UPDATE capability_claims SET state='RELEASED' WHERE attempt_id=?", (attempt_id,))
                        connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (attempt_id,))
                self.controller._release_acp_result_ownership_for_verification = release
                self.controller.environment_review_runner = Mock(return_value={"decision":"REWORK", "summary":"fix", "findings":[], "rework_instructions":["fix it"]})
                def complete(template, path, status):
                    base = self.controller.db.query("SELECT base_sha FROM attempts ORDER BY attempt_number DESC LIMIT 1")[0]["base_sha"]
                    if status == "SUCCESS":
                        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (template["attempt_id"],))[0]["worktree_path"])
                        (worktree / "src" / "fixture.py").write_text("value = 2\n")
                        changed = ["src/fixture.py"]
                    else:
                        changed = []
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(json.dumps(self._complete_result(template, status=status, base_sha=base, changed_files=changed)))
                complete(packet, result_path, order[0])
                self.controller.environment_advance(execution_id)
                second = self.controller.db.query("SELECT * FROM attempts ORDER BY attempt_number DESC LIMIT 1")[0]
                second_template = json.loads(second["task_packet_json"])["result_template"]
                complete(second_template, Path(second["result_path"]), order[1])
                self.controller.environment_advance(execution_id)
                events = [(row["event_id"], row["payload_sha256"], row["event_type"]) for row in self.controller.db.query("SELECT event_id,payload_sha256,event_type FROM environment_execution_events ORDER BY sequence_id")]
                self.assertEqual(1, sum(item[2] == "REPAIR_GRANTED" for item in events)); self.assertEqual(1, sum(item[2] == "REPAIR_EXHAUSTED" for item in events))
                self.assertEqual(2, len(self.controller.db.query("SELECT * FROM attempts")))
                restarted = Controller.from_root(self.controller_root)
                restarted._release_acp_result_ownership_for_verification = release
                restarted.environment_advance(execution_id)
                self.assertEqual(events, [(row["event_id"], row["payload_sha256"], row["event_type"]) for row in restarted.db.query("SELECT event_id,payload_sha256,event_type FROM environment_execution_events ORDER BY sequence_id")])
                self.assertEqual(2, len(restarted.db.query("SELECT * FROM attempts")))
            if index == 0:
                self.tearDown()

    def test_missing_malformed_and_wrong_identity_results_never_create_environment_success_events(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt()
        self.assertFalse(self.controller.environment_advance(execution_id)[0]["result_reconciled"])
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text("not-json")
        with self.assertRaisesRegex(Exception, "ResultPacket"):
            self.controller.environment_advance(execution_id)
        result_path.write_text(json.dumps(self._complete_result(packet, status="NO_CHANGE", base_sha=base) | {"attempt_id": "wrong-attempt"}))
        with self.assertRaisesRegex(Exception, "attempt"):
            self.controller.environment_advance(execution_id)
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_execution_events WHERE event_type IN ('NODE_VERIFIED_NO_CHANGE','NODE_VERIFIED_CHANGED','HUMAN_APPROVAL_REQUIRED','COMPLETED_NO_CHANGE')"))

    def test_coherent_packet_and_binding_redigest_cannot_substitute_execution_catalog_argv(self) -> None:
        execution_id, _template, _result_path = self._bound_result_attempt()
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        binding = self.controller.db.query("SELECT * FROM environment_attempt_bindings")[0]
        packet = json.loads(attempt["task_packet_json"])
        packet["required_checks"] = ["python3 -m compileall tests"]
        packet_digest = hashlib.sha256(canonical_json_bytes(packet)).hexdigest()
        binding_payload = json.loads(binding["payload_json"])
        binding_payload["task_packet_digest"] = packet_digest
        binding_digest = hashlib.sha256(canonical_json_bytes(binding_payload)).hexdigest()
        with self.controller.db.connect() as connection:
            connection.execute("DROP TRIGGER environment_attempt_bindings_immutable_update")
            connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (canonical_json_bytes(packet).decode(), attempt["attempt_id"]))
            connection.execute("UPDATE environment_attempt_bindings SET task_packet_digest=?,payload_json=?,payload_sha256=? WHERE attempt_id=?", (packet_digest, canonical_json_bytes(binding_payload).decode(), binding_digest, attempt["attempt_id"]))
        with self.assertRaisesRegex(Exception, "attempt binding projection"):
            self.controller.environment_execution_status(execution_id)
        with self.assertRaisesRegex(Exception, "attempt binding projection"):
            self.controller.environment_advance(execution_id)

    def test_reversed_multi_root_order_reconciles_malformed_bound_result_before_any_unbound_launch(self) -> None:
        """The result-first pass is execution-wide, not ordered by node ID."""
        nodes = [{"node_id": "z-unbound", "payload_json": json.dumps({"node": {"depends_on": []}})},
                 {"node_id": "a-bound", "payload_json": json.dumps({"node": {"depends_on": []}})}]
        original_query = self.controller.db.query
        def query(sql, params=()):
            if "FROM environment_execution_nodes WHERE execution_id=? AND node_kind='repository'" in sql:
                return nodes
            if "FROM environment_attempt_bindings b JOIN attempts" in sql:
                return ([{"attempt_id": "bound", "dispatch_id": "dispatch", "runner_id": None}]
                        if params[1] == "a-bound" else [])
            return original_query(sql, params)
        self.controller.environment_execution_status = Mock()
        self.controller._reconcile_environment_attempt = Mock(side_effect=ValueError("malformed bound ResultPacket"))
        self.controller._prepare_environment_root = Mock(side_effect=AssertionError("unbound root must not launch"))
        with patch.object(self.controller.db, "query", side_effect=query):
            with self.assertRaisesRegex(ValueError, "malformed"):
                self.controller.environment_advance("execution-fixture")
        self.controller._prepare_environment_root.assert_not_called()

    def test_retained_environment_result_rechecks_complete_immutable_template(self) -> None:
        execution_id, template, result_path = self._bound_result_attempt()
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(template, status="NO_CHANGE", base_sha=base)))
        self.assertEqual("accepted", self.controller.ingest_result(result_path))
        retained = self.controller.db.query("SELECT attempt_id,result_packet_json FROM attempts")[0]
        packet = json.loads(retained["result_packet_json"])
        packet["worker_configuration"]["network_policy"] = "networked"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=? WHERE attempt_id=?", (canonical_json_bytes(packet).decode(), retained["attempt_id"]))
        with self.assertRaisesRegex(Exception, "immutable fields"):
            self.controller.environment_advance(execution_id)

    def test_capacity_race_reports_later_independent_root_without_undoing_first_launch(self) -> None:
        nodes = [{"node_id": "a-root", "payload_json": json.dumps({"node": {"depends_on": []}})},
                 {"node_id": "b-root", "payload_json": json.dumps({"node": {"depends_on": []}})}]
        original_query = self.controller.db.query
        def query(sql, params=()):
            if "FROM environment_execution_nodes WHERE execution_id=? AND node_kind='repository'" in sql:
                return nodes
            if "FROM environment_attempt_bindings b JOIN attempts" in sql:
                return []
            return original_query(sql, params)
        available = {"availability": "AVAILABLE", "reason_codes": [], "task_packet_context": {"dependency_evidence": []}}
        self.controller.environment_execution_status = Mock(return_value={      # ECO-D-239: only a STARTED environment's queued parts are prepared
            "state": "STARTED", "nodes": [{"node_id": "a-root", "state": "QUEUED"}, {"node_id": "b-root", "state": "QUEUED"}]})
        self.controller.environment_eligibility = Mock(return_value=available)
        self.controller._environment_dependency_evidence = Mock(return_value=([], []))
        self.controller._environment_checkout_moved = Mock(return_value=None)  # noqa: SLF001 - the fixture's nodes are not stored rows, so the O8 check is stubbed here; (the fixture's nodes are not stored rows; the O8 check has its own tests in test_px9_environment_confirm)
        self.controller._prepare_environment_root = Mock(side_effect=[{"node_id": "a-root", "attempt_id": "first"}, ConductorError("environment capability capacity exhausted")])
        with patch.object(self.controller.db, "query", side_effect=query):
            result = self.controller.environment_advance("execution-fixture")
        self.assertEqual("first", result[0]["attempt_id"])
        self.assertEqual(["CAPABILITY_CAPACITY_EXHAUSTED"], result[1]["blocked"])
        self.assertEqual(2, self.controller._prepare_environment_root.call_count)

    def test_recover_reconciles_unbound_execution_without_creating_an_attempt(self) -> None:
        execution_id = self._queued_execution()
        self.controller._start_acp_runtime = Mock(side_effect=AssertionError("recovery must not launch unbound environment work"))
        recovered = self.controller.recover()
        self.assertEqual([], self.controller.db.query("SELECT * FROM attempts"))
        self.assertEqual([], recovered["environment_reconciled"][0]["nodes"])
        self.controller._start_acp_runtime.assert_not_called()

    def test_successor_stays_blocked_until_exact_predecessor_no_change_evidence(self) -> None:
        successor, _ = self._dependency_evidence_fixture([])
        evidence, blockers = self.controller._environment_dependency_evidence("execution-fixture", successor)
        self.assertEqual([], evidence)
        self.assertEqual(["DEPENDENCY_NOT_VERIFIED_NO_CHANGE:predecessor"], blockers)

    def test_dependency_evidence_is_digest_only_and_accepts_one_exact_predecessor(self) -> None:
        event = {"event_id": "event-predecessor-no-change", "payload_sha256": "a" * 64,
                 "node_id": "predecessor", "task_id": "task-predecessor", "attempt_id": "attempt-predecessor",
                 "event_type": "NODE_VERIFIED_NO_CHANGE"}
        successor, _ = self._dependency_evidence_fixture([event])
        evidence, blockers = self.controller._environment_dependency_evidence("execution-fixture", successor)
        expected_reference = {"execution_id": "execution-fixture", "node_id": "predecessor",
                              "task_id": "task-predecessor", "attempt_id": "attempt-predecessor",
                              "event_id": event["event_id"], "event_payload_sha256": event["payload_sha256"]}
        self.assertEqual([], blockers)
        self.assertEqual([hashlib.sha256(canonical_json_bytes(expected_reference)).hexdigest()], evidence)
        self.assertTrue(all(len(item) == 64 and set(item) <= set("0123456789abcdef") for item in evidence))

    def test_changed_exhausted_missing_or_forked_predecessor_evidence_fails_closed(self) -> None:
        for event_type in ("NODE_VERIFIED_CHANGED", "REPAIR_EXHAUSTED"):
            with self.subTest(event_type=event_type):
                successor, _ = self._dependency_evidence_fixture([{
                    "event_id": "event-predecessor-stop-" + event_type.lower(), "payload_sha256": "b" * 64,
                    "node_id": "predecessor", "task_id": "task-predecessor", "attempt_id": "attempt-predecessor",
                    "event_type": event_type,
                }])
                evidence, blockers = self.controller._environment_dependency_evidence("execution-fixture", successor)
                self.assertEqual([], evidence)
                self.assertEqual(["DEPENDENCY_NOT_VERIFIED_NO_CHANGE:predecessor"], blockers)

        missing = {"node_id": "successor", "task_id": "task-successor", "node_kind": "repository",
                   "payload_json": json.dumps({"node": {"depends_on": ["missing"]}})}
        evidence, blockers = self.controller._environment_dependency_evidence("execution-fixture", missing)
        self.assertEqual([], evidence)
        self.assertEqual(["DEPENDENCY_MISSING:missing"], blockers)

        fork = [{"event_id": "event-one", "payload_sha256": "d" * 64, "node_id": "predecessor",
                 "task_id": "task-predecessor", "attempt_id": "attempt-one", "event_type": "NODE_VERIFIED_NO_CHANGE"},
                {"event_id": "event-two", "payload_sha256": "e" * 64, "node_id": "predecessor",
                 "task_id": "task-predecessor", "attempt_id": "attempt-two", "event_type": "NODE_VERIFIED_NO_CHANGE"}]
        successor, _ = self._dependency_evidence_fixture(fork)
        evidence, blockers = self.controller._environment_dependency_evidence("execution-fixture", successor)
        self.assertEqual([], evidence)
        self.assertEqual(["DEPENDENCY_NOT_VERIFIED_NO_CHANGE:predecessor"], blockers)

        for event_type in ("REPAIR_EXHAUSTED", "NODE_VERIFIED_CHANGED", "REVIEW_PASSED", "HUMAN_APPROVAL_REQUIRED"):
            with self.subTest(conflict=event_type):
                conflicting = [{"event_id": "event-no-change", "payload_sha256": "f" * 64,
                                "node_id": "predecessor", "task_id": "task-predecessor", "attempt_id": "attempt-one",
                                "event_type": "NODE_VERIFIED_NO_CHANGE"},
                               {"event_id": "event-conflict-" + event_type.lower(), "payload_sha256": "0" * 64,
                                "node_id": "predecessor", "task_id": "task-predecessor", "attempt_id": "attempt-two",
                                "event_type": event_type}]
                successor, _ = self._dependency_evidence_fixture(conflicting)
                evidence, blockers = self.controller._environment_dependency_evidence("execution-fixture", successor)
                self.assertEqual([], evidence)
                self.assertEqual(["DEPENDENCY_NOT_VERIFIED_NO_CHANGE:predecessor"], blockers)

    def test_replay_rejects_exhausted_repair_with_coherent_no_change_completion(self) -> None:
        execution_id, _template, _result_path = self._bound_result_attempt()
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        node = self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (attempt["task_id"],))
            connection.execute("UPDATE capability_claims SET state='RELEASED' WHERE attempt_id=?", (attempt["attempt_id"],))
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (attempt["attempt_id"],))
        self.controller._handle_environment_failure(
            execution_id, node, attempt["attempt_id"], actor="tester", reason="fixture failure",
            failure_class="FAILED_DETERMINISTIC_CHECK", feedback={"kind": "fixture"},
        )
        self.controller.environment_advance(execution_id)
        replacement = self.controller.db.query("SELECT * FROM attempts ORDER BY attempt_number DESC")[0]
        template = json.loads(replacement["task_packet_json"])["result_template"]
        result_path = Path(replacement["result_path"])
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(template, status="NO_CHANGE", base_sha=replacement["base_sha"])))
        self.controller._release_acp_result_ownership_for_verification = Mock()
        self.controller.environment_advance(execution_id)
        # Keep the terminal event chain canonical while changing only the
        # semantic history: an exhausted repair can never coexist with the
        # accepted no-change/completion path.
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id=?", (replacement["task_id"],))
            self.controller._append_environment_event(
                connection, execution_id=execution_id, event_type="REPAIR_EXHAUSTED",
                node_id=node["node_id"], task_id=replacement["task_id"], attempt_id=replacement["attempt_id"],
                actor="tester", reason="coherent conflicting fixture", artifact_evidence_digest="a" * 64,
            )
        with self.assertRaisesRegex(Exception, "repair exhaustion conflicts|completion event conflicts"):
            self.controller.environment_execution_status(execution_id)

    def test_repair_grant_allows_only_replacement_no_change_success(self) -> None:
        execution_id, _template, _result_path = self._bound_result_attempt()
        node = self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]
        first = self.controller.db.query("SELECT * FROM attempts")[0]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (first["task_id"],))
            connection.execute("UPDATE capability_claims SET state='RELEASED' WHERE attempt_id=?", (first["attempt_id"],))
            connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (first["attempt_id"],))
        self.assertTrue(self.controller._handle_environment_failure(
            execution_id, node, first["attempt_id"], actor="tester", reason="fixture failure",
            failure_class="FAILED_DETERMINISTIC_CHECK", feedback={"kind": "fixture"},
        )["replacement_queued"])
        self.controller.environment_advance(execution_id)
        replacement = self.controller.db.query("SELECT * FROM attempts ORDER BY attempt_number DESC")[0]
        self.assertNotEqual(first["attempt_id"], replacement["attempt_id"])
        template = json.loads(replacement["task_packet_json"])["result_template"]
        replacement_path = Path(replacement["result_path"])
        replacement_path.parent.mkdir(parents=True, exist_ok=True)
        replacement_path.write_text(json.dumps(self._complete_result(
            template, status="NO_CHANGE", base_sha=replacement["base_sha"],
        )))

        def release_for_fixture(attempt_id: str) -> None:
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE capability_claims SET state='RELEASED' WHERE attempt_id=?", (attempt_id,))
                connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (attempt_id,))

        self.controller._release_acp_result_ownership_for_verification = release_for_fixture
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("NODE_VERIFIED_NO_CHANGE", result[0]["environment_event"])
        verified = self.controller.db.query(
            "SELECT attempt_id FROM environment_execution_events WHERE execution_id=? AND event_type='NODE_VERIFIED_NO_CHANGE'",
            (execution_id,),
        )
        self.assertEqual([replacement["attempt_id"]], [row["attempt_id"] for row in verified])
        self.controller.environment_execution_status(execution_id)

    def test_local_publication_approval_is_pending_terminal_and_restart_idempotent(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],))[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=attempt["base_sha"], changed_files=["src/fixture.py"])))
        self.controller._release_acp_result_ownership_for_verification = Mock()
        self.controller.environment_review_runner = Mock(return_value={"decision":"PASS", "summary":"approved", "findings":[], "rework_instructions":[]})
        self.controller.environment_advance(execution_id)
        subprocess.run(["git", "-C", str(self.repo), "remote", "add", "origin", "LOCAL_ONLY_PENDING_REVIEW"], check=True)
        node_id = self.controller.db.query("SELECT node_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]["node_id"]
        plan = self.controller.environment_publication_plan(execution_id, node_id, remote="origin", ref="refs/heads/manual-release", expected_ref_sha="ABSENT", actor="operator")
        approved = self.controller.approve_environment_publication_local(plan, confirm=plan["plan_digest"], actor="operator", reason="local approval")
        self.assertEqual("READY_FOR_MANUAL_PUBLICATION", approved["task_state"])
        self.assertFalse(approved["published"])
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM environment_publication_intents")))
        self.assertEqual("PENDING", self.controller.contract_publication_receipt(approved["publication_id"]))
        self.assertEqual("READY_FOR_MANUAL_PUBLICATION", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
        restarted = Controller.from_root(self.controller_root)
        overlay = restarted.environment_execution_status(execution_id)
        self.assertEqual("PENDING", next(item for item in overlay["nodes"] if item["node_id"] == node_id)["publication"]["receipt_state"])
        replay = restarted.approve_environment_publication_local(plan, confirm=plan["plan_digest"], actor="operator", reason="local approval")
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(1, len(restarted.db.query("SELECT * FROM environment_publication_intents")))

    def test_real_two_repository_dag_releases_successor_only_after_no_change_evidence(self) -> None:
        """A cross-repository edge is ledger-bound, restart-safe, and side-effect free."""
        execution_id, successor_repo, root_id, successor_node_id, successor_repository_id = self._queued_two_repository_execution()
        before_refs = {str(repo): (
            subprocess.check_output(["git", "-C", str(repo), "symbolic-ref", "--short", "HEAD"], text=True).strip(),
            subprocess.check_output(["git", "-C", str(repo), "rev-parse", "refs/heads/main"], text=True).strip(),
            subprocess.check_output(["git", "-C", str(repo), "for-each-ref", "--format=%(refname):%(objectname)", "refs/remotes"], text=True).strip(),
        ) for repo in (self.repo, successor_repo)}
        self._activate_eligible_fleet(repository_access=("example/forgecommand", successor_repository_id))

        def fake_start(**kwargs):
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (kwargs["runner_id"],))
            return "fake", None

        self.controller._start_acp_runtime = Mock(side_effect=fake_start)
        first = self.controller.environment_advance(execution_id)
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM attempts")))
        successor_first = next(item for item in first if item["node_id"] == successor_node_id)
        self.assertEqual(["DEPENDENCIES_PENDING"], successor_first["blocked"])
        self.assertEqual([f"DEPENDENCY_NOT_VERIFIED_NO_CHANGE:{root_id}"], successor_first["dependency_blockers"])

        root_attempt = self.controller.db.query(
            "SELECT * FROM attempts WHERE task_id=(SELECT task_id FROM environment_execution_nodes WHERE execution_id=? AND node_id=?)",
            (execution_id, root_id),
        )[0]
        template = json.loads(root_attempt["task_packet_json"])["result_template"]
        result_path = Path(root_attempt["result_path"])
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(template, status="NO_CHANGE", base_sha=root_attempt["base_sha"])))

        def release_for_fixture(attempt_id: str) -> None:
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE capability_claims SET state='RELEASED' WHERE attempt_id=?", (attempt_id,))
                connection.execute("UPDATE leases SET state='RELEASED' WHERE attempt_id=?", (attempt_id,))

        self.controller._release_acp_result_ownership_for_verification = release_for_fixture
        second = self.controller.environment_advance(execution_id)
        root_second = next(item for item in second if item["node_id"] == root_id)
        self.assertEqual("NODE_VERIFIED_NO_CHANGE", root_second["environment_event"])
        self.assertEqual("ACCEPTED", self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id=?", (root_attempt["task_id"],),
        )[0]["state"])
        successor_attempt = self.controller.db.query(
            "SELECT * FROM attempts WHERE task_id=(SELECT task_id FROM environment_execution_nodes WHERE execution_id=? AND node_id=?)",
            (execution_id, successor_node_id),
        )[0]
        successor_packet = json.loads(successor_attempt["task_packet_json"])
        predecessor_event = self.controller.db.query(
            "SELECT event_id,payload_sha256 FROM environment_execution_events WHERE execution_id=? AND node_id=? AND event_type='NODE_VERIFIED_NO_CHANGE'",
            (execution_id, root_id),
        )[0]
        evidence_reference = {
            "execution_id": execution_id, "node_id": root_id, "task_id": root_attempt["task_id"],
            "attempt_id": root_attempt["attempt_id"], "event_id": predecessor_event["event_id"],
            "event_payload_sha256": predecessor_event["payload_sha256"],
        }
        expected_evidence = [hashlib.sha256(canonical_json_bytes(evidence_reference)).hexdigest()]
        self.assertEqual(expected_evidence, successor_packet["environment_context"]["dependency_evidence"])
        released = self.controller.db.query(
            "SELECT artifact_evidence_digest FROM environment_execution_events WHERE execution_id=? AND node_id=? AND event_type='NODE_RELEASED'",
            (execution_id, successor_node_id),
        )[0]
        self.assertEqual(hashlib.sha256(canonical_json_bytes(expected_evidence)).hexdigest(), released["artifact_evidence_digest"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM dependencies"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM manual_publication_records"))

        before_restart = {
            table: len(self.controller.db.query(f"SELECT * FROM {table}"))
            for table in ("attempts", "worktrees")
        }
        release_events = self.controller.db.query(
            "SELECT event_id,payload_sha256 FROM environment_execution_events WHERE execution_id=? AND event_type='NODE_RELEASED' ORDER BY sequence_id",
            (execution_id,),
        )
        restarted = Controller.from_root(self.controller_root)
        restarted._start_acp_runtime = Mock(side_effect=AssertionError("restart must not duplicate a bound successor launch"))
        restarted.environment_advance(execution_id)
        self.assertEqual(before_restart, {table: len(restarted.db.query(f"SELECT * FROM {table}")) for table in before_restart})
        self.assertEqual(release_events, restarted.db.query(
            "SELECT event_id,payload_sha256 FROM environment_execution_events WHERE execution_id=? AND event_type='NODE_RELEASED' ORDER BY sequence_id",
            (execution_id,),
        ))
        for repo in (self.repo, successor_repo):
            self.assertEqual(before_refs[str(repo)], (
                subprocess.check_output(["git", "-C", str(repo), "symbolic-ref", "--short", "HEAD"], text=True).strip(),
                subprocess.check_output(["git", "-C", str(repo), "rev-parse", "refs/heads/main"], text=True).strip(),
                subprocess.check_output(["git", "-C", str(repo), "for-each-ref", "--format=%(refname):%(objectname)", "refs/remotes"], text=True).strip(),
            ))

    def test_environment_tasks_never_create_legacy_dependency_rows(self) -> None:
        self._queued_execution()
        self.assertEqual([], self.controller.db.query("SELECT * FROM dependencies"))


if __name__ == "__main__":
    unittest.main()
