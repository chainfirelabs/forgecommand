"""Shared fixture for the controller-bound environment-advance tests (Slice 6 and everything composed on it).

``EnvironmentAdvanceFixture`` holds the fixture and helpers only; ``tests/test_slice6_environment_advance.py`` adds the
Slice-6 tests on top.  Modules that must drive the fixture by hand (Slice 9, recovery, qualification) use
``hand_driven`` so a fixture's cleanups and patches can never leak into another test.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import model_change
from forgecommand.controller import Controller
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256
from forgecommand.environment_preview import authority_export, edit, inspect, preview
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from tests import fast_fixtures, policy_helpers
from tests.agent_tool_seam import accepts_any_record, stand_in_agent_tool
from tests.cloud_fixtures import allow_cloud
from tests.check_sandbox_double import passthrough_check_argv
from tests.policy_fixture import relax_shipped_policy_gates
from tests.test_environment_contracts import fleet_body, qualification_body


# FC-43b4: the environment path now reads the local endpoint's server before claiming.  The fixture serves the one model its Fleet qualified, so the
# manifest's catalog digest is the real digest of this catalog (the observation compares only the parts the endpoint declares a source for).
#
# One neutral identity serves every environment fixture.  Its served id is the text after the last "/", the rule Settings.from_body applies when no
# served id is configured.
MODEL_IDENTITY = "example-provider/example-model-a"
SERVED_MODEL_ID = MODEL_IDENTITY.rsplit("/", 1)[-1]
CATALOG = json.dumps({"data": [{"id": SERVED_MODEL_ID}]}, separators=(",", ":")).encode()
CATALOG_DIGEST = hashlib.sha256(json.dumps({"model_ids": [SERVED_MODEL_ID]},sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def reload_controller(root: Path) -> Controller:
    """Rebuild the controller from its root the way a restart would, keeping the test catalog seams installed."""
    controller = Controller.from_root(root)
    controller.end_check_seams = model_change.Seams(fetch=lambda *args, **kwargs: CATALOG)
    stand_in_agent_tool(controller)      # FC-48c2: the environment launch runs a stored copy of the qualified tool
    return controller


class EnvironmentAdvanceFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        source = Path(__file__).resolve().parents[1]
        self.controller_root = root / "controller"
        fast_fixtures.copy_config(source / "config", self.controller_root / "config")
        relax_shipped_policy_gates(self.controller_root / "config")
        self.repo = root / "repo"
        fast_fixtures.make_repository(self.repo, readme="base\n")
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        controller_path = self.controller_root / "config" / "controller.json"
        controller_body = json.loads(controller_path.read_text())
        endpoint = {
            "endpoint_id": "endpoint-one", "url": "http://127.0.0.1:8001", "harness": "harness-one",
            "model_identity": MODEL_IDENTITY, "served_model_id": SERVED_MODEL_ID, "model_roles": ["implementation"],
            "context_capacity": 262144, "supports_developer_role": True, "supports_multiple_system_messages": True,
            "max_output_tokens": 4096, "slots": 1, "capability_tier": "terra", "cost_rank": 1,
            "max_risk": "HIGH", "optional": True, "provider": "example-provider", "build": "build-1",
            "catalog_digest": CATALOG_DIGEST, "config_digest": "b" * 64, "harness_digest": "b" * 64,
            "resource_profile": "local",
        }
        controller_body["inference_primary_endpoint_id"] = "endpoint-one"
        controller_body["inference_endpoints"] = {"schema_version": "1.2", "endpoints": [endpoint]}
        controller_path.write_text(json.dumps(controller_body))
        policies_path = self.controller_root / "config" / "policies.json"
        policies = json.loads(policies_path.read_text())
        policies["check_catalog"]["checks"]["example/forgecommand/controller"] = {
            "argv": ["/usr/bin/python3", "-m", "compileall", "src"], "repository": "example/forgecommand",
        }
        policies_path.write_text(json.dumps(policies))
        self.controller = Controller.from_root(self.controller_root)
        self.controller.end_check_seams = model_change.Seams(fetch=lambda *args, **kwargs: CATALOG)
        stand_in_agent_tool(self.controller)      # FC-48c2: the environment launch runs a stored copy of the qualified tool; the check itself is tests.test_fc48c2_environment_agent_tool
        allow_cloud(self.controller.db)   # cloud connections are off by default (Stage 17a.3); the qualified reviewer is a cloud route
        # Namespaces are unavailable on some hosts; the real sandbox argv is
        # asserted in tests/test_verification_sandbox.py.
        check_patch = patch("forgecommand.verification.check_argv_factory", passthrough_check_argv)
        check_patch.start()
        self.addCleanup(check_patch.stop)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _queued_execution(self) -> str:
        authority = self.controller.environment_authority_export()
        authority_path = Path(self.temp.name) / "authority.json"
        authority_path.write_text(json.dumps(authority))
        _entries, policy, _digest = authority_export(authority)
        policy_path = Path(self.temp.name) / "environment-policy.json"
        policy_path.write_text(json.dumps(policy))
        inspected = inspect([self.repo], registry_path=authority_path, policy_path=policy_path)
        prepared = preview(inspected, policy_path=policy_path)
        self.controller.prepare_environment_saga(
            prepared, registry_path=str(authority_path), policy_path=str(policy_path),
            confirmation=prepared.digest, actor="operator", reason="prepare",
        )
        return self.controller.execute_environment_saga(
            self.controller.db.query("SELECT saga_id FROM environment_sagas")[0]["saga_id"],
            actor="operator", reason="execute",
        )["execution_id"]

    def _queued_two_repository_execution(self) -> tuple[str, Path, str, str, str]:
        """Materialize a real cross-repository root -> successor environment.

        The EnvironmentSpec owns the edge.  Individual repository PlanSpecs
        deliberately retain empty legacy dependencies because they cannot name
        a node owned by another materialized repository plan.
        """
        successor_repo = Path(self.temp.name) / "successor-repo"
        subprocess.run(["git", "init", "-q", "-b", "main", str(successor_repo)], check=True)
        subprocess.run(["git", "-C", str(successor_repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(successor_repo), "config", "user.email", "test@example.invalid"], check=True)
        for repository, value in ((self.repo, "root"), (successor_repo, "successor")):
            (repository / "src").mkdir(exist_ok=True)
            (repository / "src" / "fixture.py").write_text(f"value = {value!r}\n")
            subprocess.run(["git", "-C", str(repository), "add", "src/fixture.py"], check=True)
            subprocess.run(["git", "-C", str(repository), "commit", "-qm", f"{value} fixture"], check=True)

        successor_id = "example/forgecommand-successor"
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        successor = json.loads(json.dumps(registry["repositories"]["example/forgecommand"]))
        successor.update({"local_checkout": str(successor_repo), "default_branch": "main"})
        successor["environment"] = {
            "member_id": "forgecommand-successor", "scopes": ["forgecommand-successor/src/**"],
            "checks": ["forgecommand-successor/controller"],
        }
        registry["repositories"]["example/forgecommand"]["environment"] = {
            "member_id": "forgecommand", "scopes": ["forgecommand/src/**"],
            "checks": ["forgecommand/controller"],
        }
        registry["repositories"][successor_id] = successor
        registry_path.write_text(json.dumps(registry))
        # (the check catalog is part of the controller's own version of the policies, changed at the workstation)
        policy_helpers.change_policies(self.controller.db, lambda policies: policies["check_catalog"]["checks"].__setitem__(
            "example/forgecommand-successor/controller", {"argv": ["/usr/bin/python3", "-m", "compileall", "src"], "repository": "example/forgecommand-successor"}))
        # Reloading is the ordinary configuration synchronization path; it
        # persists the second repository before controller authority export.
        self.controller = reload_controller(self.controller_root)
        authority = self.controller.environment_authority_export()
        authority_path = Path(self.temp.name) / "two-repository-authority.json"
        authority_path.write_text(json.dumps(authority))
        _entries, policy, _digest = authority_export(authority)
        policy_path = Path(self.temp.name) / "two-repository-policy.json"
        policy_path.write_text(json.dumps(policy))
        prepared = preview(
            inspect([self.repo, successor_repo], registry_path=authority_path, policy_path=policy_path),
            policy_path=policy_path,
        )
        nodes = json.loads(json.dumps(prepared.envelope["payload"]["environment_spec"]["payload"]["nodes"]))
        root = next(node for node in nodes if node["member_id"] == "forgecommand")
        successor_node = next(node for node in nodes if node["member_id"] == "forgecommand-successor")
        successor_node["depends_on"] = [root["node_id"]]
        successor_node["order"] = max(int(node["order"]) for node in nodes) + 1
        prepared = edit(prepared, {"nodes": nodes}, policy_path=policy_path)
        self.controller.prepare_environment_saga(
            prepared, registry_path=str(authority_path), policy_path=str(policy_path),
            confirmation=prepared.digest, actor="operator", reason="prepare two-repository DAG",
        )
        execution_id = self.controller.execute_environment_saga(
            self.controller.db.query("SELECT saga_id FROM environment_sagas")[0]["saga_id"],
            actor="operator", reason="execute two-repository DAG",
        )["execution_id"]
        return execution_id, successor_repo, root["node_id"], successor_node["node_id"], successor_id

    def _activate_eligible_fleet(self, *, reviewer: bool = False, codex_reviewer: bool = False,
                                 self_review: bool = False,
                                 stale_reviewer: bool = False, qualified_reviewer: bool = True,
                                 repository_access: tuple[str, ...] = ("example/forgecommand",),
                                 agent_tool: dict | None = None, unchecked_dispatch_grade: bool = False, names_no_tool: bool = False) -> None:
        """Copy the exact activation and health facts used by eligibility tests."""
        now = datetime.now(UTC).replace(microsecond=0)
        observed = (now - timedelta(minutes=1)).isoformat()
        expires = (now + timedelta(days=1)).isoformat()
        fleet = fleet_body()
        endpoint = fleet["payload"]["endpoints"][0]
        endpoint.update({"roles": ["implementation", "review"] if self_review else ["implementation"], "tools": ["acp"], "catalog_digest": CATALOG_DIGEST})
        if self_review:
            configured = self.controller.settings.inference_endpoints[0]
            self.controller.settings = replace(self.controller.settings, inference_endpoints=(replace(configured, model_roles=("implementation", "review")),))
        if reviewer:
            configured = self.controller.settings.inference_endpoints[0]
            review_configured = replace(configured, endpoint_id="endpoint-review", model_identity="example-provider/reviewer",
                                        served_model_id="reviewer", model_roles=("review",), capability_tier="sol", cost_rank=2,
                                        build="review-build", resource_profile="review-local")
            self.controller.settings = replace(self.controller.settings, inference_endpoints=(configured, review_configured))
            review_endpoint = json.loads(json.dumps(endpoint))
            review_endpoint.update({"endpoint_id":"endpoint-review", "capability_id":"capability-review", "model":"reviewer",
                                    "build":"review-build", "roles":["review"], "tools":["acp"], "tier":"sol", "resource_profile":"review-local"})
            fleet["payload"]["endpoints"].append(review_endpoint)
        if codex_reviewer:
            review_endpoint = json.loads(json.dumps(endpoint))
            review_endpoint.update({
                "endpoint_id": "codex-sol", "capability_id": "codex-sol-reviewer",
                "url": "codex-cli://local/existing-account", "provider": "openai",
                "model": "gpt-5.6-sol", "build": "codex-cli 0.153.4",
                "roles": ["review"], "tools": ["codex-review"], "tier": "sol",
                "resource_profile": "existing-chatgpt-account",
            })
            fleet["payload"]["endpoints"].append(review_endpoint)
            self.controller.settings = replace(self.controller.settings, environment_review_adapter={
                "schema_version": "1.1", "enabled": True, "transport": "codex_cli",
                "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
                "executable": "codex", "model": "gpt-5.6-sol",
                "reasoning_effort": "high", "timeout_seconds": 120,
            })
        if reviewer or codex_reviewer or self_review:
            fleet["payload"]["activation_policy"]["required_suites"].append({
                "capability_id": ("capability-review" if reviewer else "codex-sol-reviewer" if codex_reviewer else "capability-one"),
                "role": "review", "suite_id": "quick-suite", "suite_version": "1",
            })
        fleet["payload"]["activation_policy"]["required_suites"][0]["role"] = "implementation"
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        manifest = self.controller.append_fleet_manifest(FleetManifest.from_object(fleet), actor="tester", reason="fleet")
        qualification = qualification_body(manifest.digest)
        qualification["payload"]["roles"] = ["implementation"]
        # FC-48c2: the qualified record names the agent tool (adapter_id, version, sha256).  FC-48s5: the ACP runtime refuses a record that names none, so a test
        # that is not about the agent tool gets a stand-in triple (the permissive lifecycle below still stands in for the stored-copy check).
        # names_no_tool leaves the key out: the one test about a record that truly names no tool.
        if not names_no_tool:
            qualification["payload"]["agent_tool"] = agent_tool if agent_tool is not None else {"adapter_id": RUNTIME_ADAPTER_ID, "version": "example-agent/1.0", "sha256": "c" * 64}
        qualification["payload"]["catalog_digest"] = CATALOG_DIGEST
        qualification["payload"]["observed_at"] = observed
        qualification["payload"]["expires_at"] = expires
        qualification["payload_sha256"] = payload_sha256(qualification["payload"])
        self.controller.append_qualification_record(QualificationRecord.from_object(qualification), actor="operator-one", reason="qualification")
        if self_review:
            self_qualification = qualification_body(manifest.digest)
            self_qualification["object_id"] = "qualification-self-review"
            self_qualification["payload"].update({"qualification_id":"qualification-self-review", "roles":["review"],
                                                    "observed_at":observed, "expires_at":expires})
            self_qualification["payload"]["catalog_digest"] = CATALOG_DIGEST
            self_qualification["payload_sha256"] = payload_sha256(self_qualification["payload"])
            self.controller.append_qualification_record(QualificationRecord.from_object(self_qualification), actor="operator-one", reason="qualification")
        if reviewer:
            review_qualification = qualification_body(manifest.digest)
            review_qualification["object_id"] = "qualification-review"
            review_qualification["payload"].update({"qualification_id":"qualification-review", "capability_id":"capability-review",
                                                      "endpoint_id":"endpoint-review", "model":"reviewer", "build":"review-build",
                                                      "roles":["review"], "tier":"sol", "resource_profile":"review-local",
                                                      "observed_at":observed, "expires_at":expires})
            review_qualification["payload"]["catalog_digest"] = CATALOG_DIGEST
            review_qualification["payload_sha256"] = payload_sha256(review_qualification["payload"])
            self.controller.append_qualification_record(QualificationRecord.from_object(review_qualification), actor="operator-one", reason="qualification")
        if codex_reviewer:
            review_qualification = qualification_body(manifest.digest)
            review_qualification["object_id"] = "qualification-codex-review"
            review_qualification["payload"].update({
                "qualification_id": "qualification-codex-review",
                "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
                "provider": "openai", "model": "gpt-5.6-sol",
                "build": "codex-cli 0.153.4", "roles": ["review"], "tier": "sol",
                "resource_profile": "existing-chatgpt-account",
                "observed_at": observed, "expires_at": expires,
            })
            review_qualification["payload"]["catalog_digest"] = CATALOG_DIGEST
            review_qualification["payload_sha256"] = payload_sha256(review_qualification["payload"])
            self.controller.append_qualification_record(
                QualificationRecord.from_object(review_qualification),
                actor="operator-one", reason="qualification",
            )
        real_lifecycle = self.controller.fleet_lifecycle   # (the permissive lifecycle stays for the rest of the test: later plans of this Fleet must see the same fixture)
        if unchecked_dispatch_grade or agent_tool is None:   # (these tests are not about the agent tool; a tool-less record is what they have always used)
            # FC-48f1: only for a test that needs an active Fleet whose record dispatch refuses (activation no longer produces one through the controller's own lifecycle).
            self.controller.fleet_lifecycle = FleetLifecycle(self.controller.db, self.controller.contract_ledger, audit=self.controller.db.audit, controller_version=real_lifecycle.controller_version,
                                                             policy_version=real_lifecycle.policy_version, dispatch_grade=accepts_any_record)
        plan = self.controller.plan_fleet_activation(fleet_id="fleet-one", confirmation_ids=["confirm-one"])
        self.controller.confirm_fleet_activation(
            plan=plan, confirmation_id="confirm-one", confirmation_type="FLEET_ACTIVATION",
            expires_at=expires, actor="tester", reason="confirm",
        )
        self.controller.activate_fleet(event_id="activation-one", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,reliability_successes,reliability_failures,observed_at,stale_after,evidence_json,capability_tier) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("omp-acp:endpoint-one", "1.0", "omp-acp", MODEL_IDENTITY, '["implementation"]', "AVAILABLE", 1, 1, 262144,
                 '["acp"]', json.dumps(sorted(repository_access)), "HIGH", 0, 1, 0, 0,
                 observed, expires,
                 json.dumps({"health_source": "controller-runtime-refresh-v1", "inference_endpoint_healthy": True,
                             "inference_endpoint_id": "endpoint-one", "inference_harness": "harness-one",
                             "inference_model_identity": MODEL_IDENTITY}), "terra"),
            )
            if reviewer:
                connection.execute(
                    """INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,reliability_successes,reliability_failures,observed_at,stale_after,evidence_json,capability_tier) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    ("omp-acp:endpoint-review", "1.0", "omp-acp", "example-provider/reviewer", '["review"]', "AVAILABLE", 1, 1, 262144,
                     '["acp"]', json.dumps(sorted(repository_access)), "HIGH", 0, 2, 0, 0, observed,
                     "2000-01-01T00:00:00+00:00" if stale_reviewer else expires,
                     json.dumps({"health_source":"controller-runtime-refresh-v1", "inference_endpoint_healthy":True,
                                 "inference_endpoint_id":"endpoint-review", "inference_harness":"harness-one", "inference_model_identity":"example-provider/reviewer"}), "sol"),
                )
            if (reviewer or codex_reviewer) and not qualified_reviewer:
                trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='qualification_records_immutable_update'").fetchone()[0]
                connection.execute("DROP TRIGGER qualification_records_immutable_update")
                connection.execute(
                    "UPDATE qualification_records SET payload_sha256=? WHERE qualification_id=?",
                    ("0" * 64, "qualification-review" if reviewer else "qualification-codex-review"),
                )
                connection.execute(trigger)

    def _refs(self) -> tuple[str, str, str]:
        return (
            subprocess.check_output(["git", "-C", str(self.repo), "symbolic-ref", "--short", "HEAD"], text=True).strip(),
            subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", "refs/heads/main"], text=True).strip(),
            subprocess.check_output(["git", "-C", str(self.repo), "for-each-ref", "--format=%(refname):%(objectname)", "refs/remotes"], text=True).strip(),
        )

    def _zero_ownership(self) -> None:
        for table in ("attempts", "capability_claims", "workers", "worktrees", "branches", "leases", "runtime_runs", "environment_attempt_bindings"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)

    def _assert_writer_revalidation_rollback(self, changed: str) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        fake_start = Mock(side_effect=AssertionError("ACP must not start after revalidation failure"))
        self.controller._start_acp_runtime = fake_start
        original = self.controller._evaluate_environment_on_connection

        def invalidate(connection, **kwargs):
            if changed == "activation":
                connection.execute("DROP TRIGGER fleet_activation_events_immutable_update")
                connection.execute("UPDATE fleet_activation_events SET event_type='DEACTIVATED' WHERE event_id='activation-one'")
            elif changed == "qualification":
                connection.execute("DROP TRIGGER qualification_records_immutable_update")
                connection.execute("UPDATE qualification_records SET payload_json='{}' WHERE qualification_id='qualification-one'")
            elif changed == "config":
                endpoint = self.controller.settings.inference_endpoints[0]
                self.controller.settings = replace(self.controller.settings, inference_endpoints=(replace(endpoint, build="changed-build"),))
            else:
                connection.execute("UPDATE worker_capabilities SET stale_after='2000-01-01T00:00:00+00:00'")
            return original(connection, **kwargs)

        with patch.object(self.controller, "_evaluate_environment_on_connection", side_effect=invalidate):
            with self.assertRaisesRegex(Exception, "before claim"):
                self.controller.environment_advance(execution_id)
        fake_start.assert_not_called()
        self._zero_ownership()
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_execution_events WHERE event_type IN ('NODE_RELEASED','ATTEMPT_BOUND')"))

    def _bound_result_attempt(self, **fleet_kwargs: object) -> tuple[str, dict, Path]:
        """Create one real environment binding, with ACP launch faked only."""
        (self.repo / "src").mkdir(exist_ok=True)
        (self.repo / "src" / "fixture.py").write_text("value = 1\n")
        subprocess.run(["git", "-C", str(self.repo), "add", "src/fixture.py"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "fixture source"], check=True)
        execution_id = self._queued_execution()
        self._activate_eligible_fleet(**fleet_kwargs)
        def fake_start(**kwargs):
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (kwargs["runner_id"],))
            return "fake", None
        self.controller._start_acp_runtime = Mock(side_effect=fake_start)
        self.controller.environment_advance(execution_id)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        packet = json.loads(attempt["task_packet_json"])["result_template"]
        # This fixture is specifically about result reconciliation.  Existing
        # ACP shutdown ownership has independent coverage; avoid pretending a
        # fake process has a kernel-proven exit identity here.
        self.controller._release_acp_result_ownership_for_verification = Mock()
        return execution_id, packet, Path(attempt["result_path"])

    @staticmethod
    def _complete_result(template: dict, *, status: str, base_sha: str, changed_files: list[str] | None = None) -> dict:
        packet = json.loads(json.dumps(template))
        packet.update({"status": status, "summary": "fixture", "completed_at": "2026-01-01T00:00:01+00:00",
                       "result_commit_sha": base_sha, "changed_files": changed_files or []})
        return packet

    def _dependency_evidence_fixture(self, events: list[dict], *, predecessor_state: str = "ACCEPTED") -> tuple[dict, dict]:
        predecessor = {"node_id": "predecessor", "task_id": "task-predecessor", "node_kind": "repository",
                       "payload_json": json.dumps({"node": {"depends_on": []}})}
        successor = {"node_id": "successor", "task_id": "task-successor", "node_kind": "repository",
                     "payload_json": json.dumps({"node": {"depends_on": ["predecessor"]}})}
        original = self.controller.db.query

        def query(sql: str, params: tuple = ()):
            if "SELECT node_id,task_id,node_kind,payload_json" in sql:
                return [predecessor, successor]
            if "SELECT event_id,payload_sha256,node_id,task_id,attempt_id,event_type" in sql:
                return events
            if "SELECT state FROM tasks WHERE task_id=?" in sql:
                return [{"state": predecessor_state}]
            return original(sql, params)

        self.controller.db.query = query  # type: ignore[method-assign]
        return successor, predecessor


class ReceiptFixture(EnvironmentAdvanceFixture):
    """The Slice-7 publication-receipt helpers, shared with the recovery tests that drive them by hand."""

    def _approved(self, *, remote_url: str = "LOCAL_ONLY_PENDING_REVIEW") -> tuple[str, str]:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],))[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=attempt["base_sha"], changed_files=["src/fixture.py"])))
        self.controller._release_acp_result_ownership_for_verification = Mock()
        self.controller.environment_review_runner = Mock(return_value={"decision":"PASS", "summary":"approved", "findings":[], "rework_instructions":[]})
        self.controller.environment_advance(execution_id)
        subprocess.run(["git", "-C", str(self.repo), "remote", "add", "origin", remote_url], check=True)
        node_id = self.controller.db.query("SELECT node_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]["node_id"]
        plan = self.controller.environment_publication_plan(execution_id, node_id, remote="origin", ref="refs/heads/manual-release", expected_ref_sha="ABSENT", actor="operator")
        return execution_id, self.controller.approve_environment_publication_local(plan, confirm=plan["plan_digest"], actor="operator", reason="local approval")["intent_id"]

    def _registered_local_bare_authority(self) -> Path:
        """Register a disposable bare authority through the normal registry path."""
        bare = Path(self.temp.name) / "registered-authority.git"
        subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["remote_url"] = str(bare)
        registry_path.write_text(json.dumps(registry))
        self.controller = reload_controller(self.controller_root)
        return bare


@contextmanager
def hand_driven(case: unittest.TestCase):
    """Run ``case`` outside the test runner: ``setUp``, then always ``tearDown`` and ``doCleanups``.

    ``setUp`` is called by hand, so the cleanups it registered (including its patches) are run by hand as well and
    cannot leak into whatever runs next.
    """
    case.setUp()
    try:
        yield case
    finally:
        try:
            case.tearDown()
        finally:
            case.doCleanups()


def run_hand_driven_test(case_class: type[unittest.TestCase], name: str) -> None:
    """Run the existing test method ``name`` of ``case_class`` as a composed step of a larger scenario."""
    with hand_driven(case_class(name)) as case:
        getattr(case, name)()
