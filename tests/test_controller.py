import json
import hashlib
import os
import fcntl
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.errors import ConfigurationError, ConductorError, PacketValidationError, PolicyBlocked
from forgecommand.orchestration import PlanSpec
from forgecommand.packets import RESULT_REQUIRED, atomic_write_json
from forgecommand.runtime.acp import (
    CommandPolicy, OMPACPLaunch, normalize_omp_terminal_command,
    process_identity, sha256 as acp_sha256,
)
from forgecommand.runtime.herdr import HerdrSnapshot
from forgecommand.states import TaskState
from forgecommand.structured_agents import StructuredReview
from tests import fast_fixtures
from tests.cloud_fixtures import allow_cloud
from tests.check_sandbox_double import passthrough_check_argv
from tests import fast_fixtures
from tests.job_world import LegacyReviewRouter
from tests.agent_tool_seam import stand_in_agent_tool
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        # The shipped catalog is empty (P8-04 R5-D1); these tests keep their own entries, bound to their repository (b1a-1c: an environment node check <member>/controller is the catalog check <repository id>/controller) and running /usr/bin/true.
        policies_path = self.root / "config" / "policies.json"
        policies = json.loads(policies_path.read_text())
        policies["check_catalog"]["checks"] = {"example/forgecommand/controller": {"argv": ["/usr/bin/true"], "repository": "example/forgecommand"}, "example/herdr-conductor/controller": {"argv": ["/usr/bin/true"], "repository": "example/herdr-conductor"}}
        policies_path.write_text(json.dumps(policies))
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        allow_cloud(self.controller.db)   # cloud connections are off by default (Stage 17a.3); these fixtures exercise the cloud routes
        # G1 (FR-36): changed work whose task declares no checks is refused unless the deployment opts in.  Most of these tests exercise
        # other behaviour with checkless tasks, so the fixture opts in; the refusal itself is tested with the opt-in withdrawn.
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)

    def tearDown(self):
        from forgecommand.service import stop_work_threads
        # MAINT-THREADS-STOP: a test that ran a maintenance cycle ends the check, assessment and advice threads it started, as serve() does, before their state folder is removed
        stop_work_threads(getattr(self, "controller", None), timeout=3.0)
        self.temp.cleanup()

    def test_configuration_sync_is_idempotent_but_persists_real_changes(self):
        """A new controller/read-only service must not rewrite unchanged config."""
        def rows(sql):
            return [tuple(row) for row in self.controller.db.query(sql)]

        metadata_before = rows(
            "SELECT key,value,updated_at FROM controller_metadata ORDER BY key"
        )
        repositories_before = rows(
            "SELECT repository_id,schema_version,provider,owner_or_namespace,remote_url,"
            "authoritative_remote,local_checkout,default_branch,visibility,"
            "network_requirement,credential_profile,policy_profile,integration_strategy,"
            "publication_targets_json,created_at,updated_at FROM repositories ORDER BY repository_id"
        )
        policies_before = rows(
            "SELECT policy_id,schema_version,version,body_json,created_at "
            "FROM policy_profiles ORDER BY policy_id"
        )

        # This is the same construction path the loopback `serve` command
        # uses; no query or presentation layer can mask a startup write here.
        Controller.from_root(self.root)
        self.assertEqual(metadata_before, rows(
            "SELECT key,value,updated_at FROM controller_metadata ORDER BY key"
        ))
        self.assertEqual(repositories_before, rows(
            "SELECT repository_id,schema_version,provider,owner_or_namespace,remote_url,"
            "authoritative_remote,local_checkout,default_branch,visibility,"
            "network_requirement,credential_profile,policy_profile,integration_strategy,"
            "publication_targets_json,created_at,updated_at FROM repositories ORDER BY repository_id"
        ))
        self.assertEqual(policies_before, rows(
            "SELECT policy_id,schema_version,version,body_json,created_at "
            "FROM policy_profiles ORDER BY policy_id"
        ))

        controller_path = self.root / "config" / "controller.json"
        controller_body = json.loads(controller_path.read_text())
        controller_body["rollout_mode"] = "CHANGE_REQUEST"
        controller_path.write_text(json.dumps(controller_body))
        registry_path = self.root / "config" / "repositories.json"
        registry_body = json.loads(registry_path.read_text())
        registry_body["repositories"]["example/forgecommand"]["default_branch"] = "release"
        registry_path.write_text(json.dumps(registry_body))

        Controller.from_root(self.root)
        self.assertEqual(
            "CHANGE_REQUEST",
            self.controller.db.query(
                "SELECT value FROM controller_metadata WHERE key='rollout_mode'"
            )[0]["value"],
        )
        self.assertEqual(
            "release",
            self.controller.db.query(
                "SELECT default_branch FROM repositories WHERE repository_id=?",
                ("example/forgecommand",),
            )[0]["default_branch"],
        )

    def test_environment_authority_export_is_controller_bound_and_forgery_is_zero_write(self):
        """A pure preview may carry an export, but confirmation re-derives it."""
        from forgecommand.environment_preview import authority_export, inspect, preview
        authority = self.controller.environment_authority_export()
        entries, policy, digest = authority_export(authority)
        self.assertEqual(digest, authority["authority_digest"])
        self.assertEqual(entries[0]["repository_id"], "example/forgecommand")
        authority_path = Path(self.temp.name) / "authority.json"
        policy_path = Path(self.temp.name) / "environment-policy.json"
        authority_path.write_text(json.dumps(authority)); policy_path.write_text(json.dumps(policy))
        inspected = inspect([self.repo], registry_path=authority_path, policy_path=policy_path)
        prepared = preview(inspected, policy_path=policy_path)
        result = self.controller.prepare_environment_saga(prepared, registry_path=str(authority_path), policy_path=str(policy_path), confirmation=prepared.digest, actor="operator", reason="prepare")
        self.assertEqual(result["status"], "PREPARED")
        forged = json.loads(json.dumps(authority))
        forged["registry"]["repositories"][0]["scopes"] = ["forgecommand/private/**"]
        # A valid digest makes this a meaningful forged authority rather than
        # merely malformed input; it still cannot override controller truth.
        from forgecommand.environment_contracts import payload_sha256
        forged["authority_digest"] = payload_sha256({key: forged[key] for key in ("schema_version", "authority_id", "controller", "registry", "policy")})
        authority_path.write_text(json.dumps(forged))
        with self.assertRaisesRegex(ConfigurationError, "does not match controller"):
            self.controller.prepare_environment_saga(prepared, registry_path=str(authority_path), policy_path=str(policy_path), confirmation=prepared.digest, actor="operator", reason="prepare")
        self.assertEqual(self.controller.db.query("SELECT COUNT(*) count FROM environment_sagas")[0]["count"], 1)
        # A controller-side policy-row change is independently detected; the
        # original export is never grandfathered into write authority.
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE policy_profiles SET body_json=? WHERE policy_id=?", (json.dumps({"changed": True}), "orchestrator_core"))
        authority_path.write_text(json.dumps(authority))
        with self.assertRaisesRegex(ConfigurationError, "does not match controller"):
            self.controller.prepare_environment_saga(prepared, registry_path=str(authority_path), policy_path=str(policy_path), confirmation=prepared.digest, actor="operator", reason="prepare")
        self.assertEqual(self.controller.db.query("SELECT COUNT(*) count FROM environment_sagas")[0]["count"], 1)
        connection = self.controller.db.connect()   # the cloud-access setup left audit rows that name the repository, so the emptied registry needs foreign keys off
        try:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("DELETE FROM repositories")
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(ConfigurationError, "registry is empty"):
            self.controller.environment_authority_export()

    def dispatch(
        self, task_id="D", documentation_policy="auto", allowed_write_scope=None,
        required_checks=None, attempt_limit=3,
    ):
        self.controller.add_task(
            task_id=task_id, repository_id="example/forgecommand", objective="edit",
            risk_class="LOW", documentation_policy=documentation_policy,
            allowed_write_scope=allowed_write_scope, required_checks=required_checks,
            attempt_limit=attempt_limit,
        )
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {
            "result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}
        }
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        return self.controller.dispatch_task(task_id)

    def dispatch_run_owned(self, *, task_id="run-owned-change", path="feature.txt", request_id=None):
        """Create a minimal successful `run` plan and dispatch its sole root."""
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        brief = TaskBrief.legacy(
            task_id=task_id,
            repository_id="example/forgecommand",
            objective="change one bounded file",
            write_scope=[path],
            checks=[],
            created_at=datetime.now(UTC).isoformat(),
            submitter_identity="codex-cli/example-model-a",
        )
        plan = PlanSpec.from_object({
            "schema_version": "1.0",
            "planner_identity": "codex-cli/example-model-a",
            "brief_digest": brief.digest,
            "repository_id": brief.repository_id,
            "nodes": [{
                "node_id": "change",
                "task_type": "implementation",
                "title": "change one bounded file",
                "objective": brief.goal,
                "dependencies": [],
                "read_scope": [path],
                "write_scope": [path],
                "required_tools": ["read", "edit", "write", "bash"],
                "model_role": "implementation",
                "minimum_context": 32768,
                "slots": 1,
                "checks": [],
                "required_inputs": ["brief"],
                "outputs": [{
                    "artifact_id": "candidate",
                    "media_type": "application/json",
                    "description": "bounded candidate",
                }],
            }],
        })
        submitted = self.controller.submit_objective(
            brief,
            risk_class="LOW",
            plan_spec=plan,
            structured_invocation={
                "request_digest": "a" * 64,
                "output_digest": "b" * 64,
                "mode": "CODEX",
                "planner_identity": "codex-cli/example-model-a",
                "model_identity": "example-model-a",
                "fallback_from": None,
            },
            request_id=request_id,
        )
        task_id = self.controller.db.query(
            "SELECT task_id FROM plan_nodes WHERE plan_id=?", (submitted["plan_id"],)
        )[0]["task_id"]
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {
            "result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}
        }
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        return self.controller.dispatch_task(task_id)

    @patch("forgecommand.controller.endpoint_healthy")
    def test_endpoint_pool_tracks_exact_identity_availability_and_one_slot_capacity(self, healthy):
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller.herdr.health = lambda: {"healthy": False}
        observed = []

        def probe(url, *, expected_model_id):
            observed.append((url, expected_model_id))
            return expected_model_id == "example-small"

        healthy.side_effect = probe
        capabilities = {
            item["capability_id"]: item for item in self.controller.refresh_capabilities()
        }
        self.assertEqual(set(capabilities), {
            "omp-acp:local-primary", "omp-acp:local-small", "omp-acp:local-large",
        })
        self.assertTrue(capabilities["omp-acp:local-small"]["dispatchable"])
        self.assertFalse(capabilities["omp-acp:local-primary"]["dispatchable"])
        self.assertFalse(capabilities["omp-acp:local-large"]["dispatchable"])
        self.assertEqual(capabilities["omp-acp:local-small"]["slot_count"], 1)
        luna_evidence = json.loads(capabilities["omp-acp:local-small"]["evidence_json"])
        self.assertEqual(luna_evidence["inference_model_identity"], "example-provider/example-small")
        self.assertFalse(luna_evidence["omp_supports_developer_role"])
        self.assertFalse(luna_evidence["omp_supports_multiple_system_messages"])
        self.assertEqual(luna_evidence["omp_context_capacity"], 32768)
        self.assertEqual(luna_evidence["omp_max_output_tokens"], 4096)
        self.assertIn(("http://127.0.0.1:8002", "example-small"), observed)
        self.assertIn(("http://127.0.0.1:8003", "example-large"), observed)

    @patch("forgecommand.controller.endpoint_healthy")
    def test_capability_unavailable_presentation_is_one_edge_not_a_refresh_loop(self, healthy):
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller.herdr.health = lambda: {"healthy": False}
        healthy.return_value = True
        self.controller.refresh_capabilities()
        healthy.return_value = False
        self.controller.refresh_capabilities()
        self.controller.refresh_capabilities()
        events = self.controller.db.query(
            "SELECT details_json FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT' ORDER BY audit_id"
        )
        unavailable = [json.loads(row["details_json"]) for row in events
                       if json.loads(row["details_json"])["condition"] == "SERVICE_OR_MODEL_UNAVAILABLE"]
        self.assertEqual(len(self.controller.settings.inference_endpoints), len(unavailable))

    def test_presentation_event_is_transactional_and_source_idempotent(self):
        with self.assertRaisesRegex(RuntimeError, "rollback"):
            with self.controller.db.transaction() as connection:
                self.controller._append_presentation_event(
                    connection, category="BLOCKED", condition="BLOCKED", source_kind="TASK_STATE", source_id="audit-1"
                )
                raise RuntimeError("rollback")
        self.assertEqual(0, self.controller.db.query(
            "SELECT COUNT(*) count FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT'"
        )[0]["count"])
        with self.controller.db.transaction() as connection:
            self.controller._append_presentation_event(
                connection, category="BLOCKED", condition="BLOCKED", source_kind="TASK_STATE", source_id="audit-1"
            )
            self.controller._append_presentation_event(
                connection, category="BLOCKED", condition="BLOCKED", source_kind="TASK_STATE", source_id="audit-1"
            )
        self.assertEqual(1, self.controller.db.query(
            "SELECT COUNT(*) count FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT'"
        )[0]["count"])

    def test_local_reviewer_uses_provider_qualified_endpoint_identity(self):
        from tests import job_world
        job_world.assign(self.controller.db, [job_world.local_connection("local-one", "local-large")], {"reviewer": ["local-one"]})   # a local entry of the reviewer list
        (listed,) = self.controller._review_router().entries()
        self.assertEqual(listed.adapter.model, "example-large")
        self.assertEqual(listed.adapter.model_identity, "example-provider/example-large")

    def test_environment_review_adapter_is_explicit_loopback_and_bounded(self):
        endpoint = self.controller.settings.endpoint("local-large")
        identity = {"capability_id": "omp-acp:local-large", "endpoint_id": "local-large", "runtime_identity": endpoint.environment_identity()}
        selected = {"identity": identity, "identity_digest": hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                    "qualification_id": "not-on-the-wire", "fleet_id": "not-on-the-wire"}
        request = {"schema_version": "1.0", "reviewer": selected["identity"], "evidence": {}, "_selected_reviewer": selected}
        self.controller.settings = replace(self.controller.settings, environment_review_adapter={"schema_version": "1.0", "enabled": True, "endpoint_id": "local-large", "timeout_seconds": 3})
        observed = {}
        class Response:
            status = 200
            def read(self, _limit): return b'{"choices":[{"finish_reason":"stop","message":{"content":"{\\\"decision\\\":\\\"PASS\\\",\\\"summary\\\":\\\"bounded\\\",\\\"findings\\\":[],\\\"rework_instructions\\\":[]}"}}]}'
        class Connection:
            def __init__(self, host, port, timeout): observed.update({"host": host, "port": port, "timeout": timeout})
            def request(self, method, target, body, headers): observed.update({"method": method, "target": target, "body": body, "headers": headers})
            def getresponse(self): return Response()
            def close(self): observed["closed"] = True
        with patch("forgecommand.controller.HTTPConnection", Connection):
            result = self.controller._environment_review_adapter(request)
        self.assertEqual("PASS", result["decision"]); self.assertEqual("127.0.0.1", observed["host"])
        self.assertEqual("POST", observed["method"]); self.assertNotIn(b"_selected_reviewer", observed["body"])
        self.assertNotIn(b"qualification_id", observed["body"]); self.assertNotIn(b"fleet_id", observed["body"])
        payload = json.loads(observed["body"])
        self.assertEqual("example-large", payload["model"]); self.assertIn("messages", payload)
        self.assertTrue(observed["closed"])

    def test_environment_review_adapter_fails_closed_for_disabled_identity_transport_and_response_errors(self):
        endpoint = self.controller.settings.endpoint("local-large")
        identity = {"capability_id": "omp-acp:local-large", "endpoint_id": "local-large", "runtime_identity": endpoint.environment_identity()}
        selected = {"identity": identity, "identity_digest": hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
        request = {"schema_version": "1.0", "reviewer": identity, "evidence": {}, "_selected_reviewer": selected}
        fallback = self.controller._default_environment_review_runner(request)
        with patch("forgecommand.controller.HTTPConnection", side_effect=AssertionError("disabled must not connect")):
            self.assertEqual(fallback, self.controller._environment_review_adapter(request))

        self.controller.settings = replace(self.controller.settings, environment_review_adapter={"schema_version": "1.0", "enabled": True, "endpoint_id": "local-large", "timeout_seconds": 3})
        def deny_without_connection(changed_endpoint=None, changed_request=None):
            original = self.controller.settings
            if changed_endpoint is not None:
                endpoints = tuple(changed_endpoint if item.endpoint_id == "local-large" else item for item in original.inference_endpoints)
                self.controller.settings = replace(original, inference_endpoints=endpoints)
            with patch("forgecommand.controller.HTTPConnection", side_effect=AssertionError("denied authority must not connect")):
                self.assertEqual(fallback, self.controller._environment_review_adapter(changed_request or request))
            self.controller.settings = original

        deny_without_connection(replace(endpoint, url="http://198.51.100.7:1342"))
        deny_without_connection(changed_request={**request, "reviewer": {**identity, "endpoint_id": "other"}})
        bad_identity = {**identity, "runtime_identity": {**endpoint.environment_identity(), "model_identity": "forged/model"}}
        deny_without_connection(changed_request={**request, "reviewer": bad_identity,
            "_selected_reviewer": {"identity": bad_identity, "identity_digest": hashlib.sha256(json.dumps(bad_identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}})

        class Response:
            def __init__(self, status, body): self.status, self.body = status, body
            def read(self, _limit): return self.body
        class Connection:
            def __init__(self, host, port, timeout): self.response = Response(200, b"{}")
            def request(self, *_args, **_kwargs): pass
            def getresponse(self): return self.response
            def close(self): pass
        for status, body in ((302, b"{}"), (503, b"{}"), (200, b"{}"),
                             (200, b'{"choices":[{"finish_reason":"stop","message":{"content":"{}"}}]}'),
                             (200, b'{"choices":[{"finish_reason":"stop","message":{"content":"not-json"}}]}'),
                             (200, b'{"choices":[{"finish_reason":"stop","message":{"content":"{\\\"decision\\\":\\\"PASS\\\",\\\"summary\\\":\\\"\\\",\\\"findings\\\":[],\\\"rework_instructions\\\":[]}"}}]}'),
                             (200, b"x" * (self.controller.MAX_ENVIRONMENT_REVIEW_RESPONSE_BYTES + 1))):
            class CaseConnection(Connection):
                def __init__(self, host, port, timeout): self.response = Response(status, body)
            with self.subTest(status=status, body_size=len(body)), patch("forgecommand.controller.HTTPConnection", CaseConnection):
                self.assertEqual(fallback, self.controller._environment_review_adapter(request))
        class TimeoutConnection(Connection):
            def request(self, *_args, **_kwargs): raise TimeoutError("fixture timeout")
        with patch("forgecommand.controller.HTTPConnection", TimeoutConnection):
            self.assertEqual(fallback, self.controller._environment_review_adapter(request))
        class UnavailableConnection(Connection):
            def request(self, *_args, **_kwargs): raise OSError("fixture unavailable")
        with patch("forgecommand.controller.HTTPConnection", UnavailableConnection):
            self.assertEqual(fallback, self.controller._environment_review_adapter(request))
        oversized = {**request, "evidence": {"bounded": "x" * (self.controller.MAX_ENVIRONMENT_REVIEW_REQUEST_BYTES + 1)}}
        with patch("forgecommand.controller.HTTPConnection", side_effect=AssertionError("oversized request must not connect")):
            self.assertEqual(fallback, self.controller._environment_review_adapter(oversized))

    def test_environment_review_adapter_uses_one_monotonic_transport_deadline(self):
        endpoint = self.controller.settings.endpoint("local-large")
        identity = {"capability_id": "omp-acp:local-large", "endpoint_id": "local-large", "runtime_identity": endpoint.environment_identity()}
        selected = {"identity": identity, "identity_digest": hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
        request = {"schema_version": "1.0", "reviewer": identity, "evidence": {}, "_selected_reviewer": selected}
        self.controller.settings = replace(self.controller.settings, environment_review_adapter={"schema_version": "1.0", "enabled": True, "endpoint_id": "local-large", "timeout_seconds": 3})
        now = [0.0]
        self.controller.environment_review_clock = lambda: now[0]
        observed = {"read": 0}
        class Response:
            status = 200
            def read(self, _limit):
                observed["read"] += 1; now[0] = 3.1
                return b'{"choices":[{"finish_reason":"stop","message":{"content":"{\\\"decision\\\":\\\"PASS\\\",\\\"summary\\\":\\\"ok\\\",\\\"findings\\\":[],\\\"rework_instructions\\\":[]}"}}]}'
        class Connection:
            sock = None
            def __init__(self, host, port, timeout): observed["initial_timeout"] = timeout
            def request(self, *_args, **_kwargs): now[0] = 1.0
            def getresponse(self): now[0] = 2.0; return Response()
            def close(self): observed["closed"] = True
        with patch("forgecommand.controller.HTTPConnection", Connection):
            result = self.controller._environment_review_adapter(request)
        self.assertEqual("ESCALATE", result["decision"])
        self.assertEqual(1, observed["read"])
        self.assertEqual(3.0, observed["initial_timeout"])
        self.assertTrue(observed["closed"])

    def test_environment_review_adapter_refuses_direct_schema_11_codex_path(self):
        runtime_identity = {
            "endpoint_id": "codex-sol", "provider": "openai", "build": "codex-cli 0.153.4",
            "catalog_digest": "a" * 64, "config_digest": "b" * 64,
            "harness": "codex-cli", "harness_digest": "c" * 64,
            "resource_profile": "existing-chatgpt-account",
            "model_identity": "openai/gpt-5.6-sol", "served_model_id": "gpt-5.6-sol",
        }
        identity = {"capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
                    "runtime_identity": runtime_identity}
        selected = {"identity": identity, "identity_digest": hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
        request = {"schema_version": "1.0", "reviewer": identity, "evidence": {"bounded": True},
                   "_selected_reviewer": selected}
        self.controller.settings = replace(self.controller.settings, environment_review_adapter={
            "schema_version": "1.1", "enabled": True, "transport": "codex_cli",
            "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
            "executable": "codex", "model": "gpt-5.6-sol",
            "reasoning_effort": "high", "timeout_seconds": 120,
        })
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="{}", stderr=""))
        self.controller.environment_codex_runner = runner
        self.controller.environment_codex_identity_inspector = Mock(return_value={
            "build": "codex-cli 0.153.4", "harness_digest": "c" * 64,
            "executable_path": "/qualified/codex",
        })
        self.assertEqual("ESCALATE", self.controller._environment_review_adapter(request)["decision"])
        self.assertEqual(0, runner.call_count)
        forged = {**identity, "runtime_identity": {**runtime_identity, "model_identity": "openai/forged"}}
        forged_request = {**request, "reviewer": forged, "_selected_reviewer": {
            "identity": forged, "identity_digest": hashlib.sha256(
                json.dumps(forged, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}}
        self.assertEqual("ESCALATE", self.controller._environment_review_adapter(forged_request)["decision"])
        self.assertEqual(0, runner.call_count)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_refuses_packet_identity_mismatched_to_endpoint_catalog(self, _health):
        self.controller.add_task(
            task_id="catalog-mismatch", repository_id="example/forgecommand", objective="edit",
            risk_class="LOW", allowed_write_scope=["README.md"],
        )
        self.controller.refresh_ready()
        # The legacy packet fixture makes the mismatch explicit without
        # bypassing the normal dispatch ownership boundary.
        packet = self.controller.create_attempt("catalog-mismatch")
        packet["result_template"]["model_identity"] = "other-provider/example-small"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE attempts SET task_packet_json=? WHERE attempt_id=?",
                (json.dumps(packet, sort_keys=True), packet["attempt_id"]),
            )
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        with self.assertRaisesRegex(ConductorError, "model identity"):
            self.controller.dispatch_task("catalog-mismatch")
        self.assertFalse(self.controller.db.query("SELECT 1 FROM workers"))

    def result_packet(self, receipt, status="NO_CHANGE"):
        attempt = self.controller.db.query(
            "SELECT base_sha,result_path,task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]
        # ResultPacket identity is a controller-owned immutable template.  The
        # fixture changes only worker-owned outcome/evidence fields.
        packet = json.loads(attempt["task_packet_json"])["result_template"]
        packet.update(
            schema_version="1.0", task_id=receipt["task_id"], attempt_id=receipt["attempt_id"],
            dispatch_id=receipt["dispatch_id"], status=status, base_sha=attempt["base_sha"],
            result_commit_sha=attempt["base_sha"] if status == "NO_CHANGE" else "f" * 40,
            summary="fixture", completed_at="2026-01-01T00:00:01+00:00",
        )
        for name in ("changed_files", "tests_run", "checks_run", "blockers", "assumptions", "warnings"):
            packet[name] = []
        packet["test_results"] = {}
        packet["check_results"] = {}
        packet["resource_usage"] = {}
        return Path(attempt["result_path"]), packet

    def record_ended_acp_required_check(self, receipt, check, *, exit_code, dispatch_id=None):
        """Create one exact controller-owned terminal record for a required check."""
        attempt = self.controller.db.query(
            "SELECT base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]
        worktree = Path(receipt["worktree_path"])
        policy = CommandPolicy(
            worktree=worktree, required_checks=(check,), write_scope=(),
        )
        executable, arguments = normalize_omp_terminal_command(
            check, None, arguments_present=False,
        )
        spec = policy.validate(executable, arguments, worktree)
        runner_id = f"runner-terminal-evidence-{receipt['attempt_id']}"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?",
                (receipt["worker_id"],),
            )
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    runner_id, receipt["task_id"], receipt["attempt_id"], receipt["dispatch_id"],
                    "omp-acp", 1, "c" * 64, "EXITED", 999999, "not-this-boot", "0",
                    "t" * 64, "now", "now",
                ),
            )
            connection.execute(
                """INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,
                   session_id,tool_call_id,request_digest,command_policy_version,executable,arguments_digest,
                   working_directory_digest,environment_names_json,operation_digest,decision,reason,state,
                   started_at,completed_at,exit_code)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    f"terminal-{receipt['attempt_id']}", runner_id, receipt["attempt_id"],
                    dispatch_id or receipt["dispatch_id"], "session", "tool-call", "r" * 64,
                    CommandPolicy.version, spec.executable, acp_sha256("\x00".join(spec.arguments)),
                    acp_sha256("/workspace"), "[]", spec.operation_digest, "ALLOW_ONCE",
                    "test terminal evidence", "EXITED", "now", "now", exit_code,
                ),
            )
        return attempt

    def persist_no_pid_acp_failure(self, *, task_id, runner_id, evidence, expired=False):
        """Create one controller-owned ACP run that failed before PID binding."""
        receipt = self.dispatch(task_id)
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.refresh_capabilities()
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (f"claim-{task_id}", PANE_ADAPTER_ID + ":local-primary", task_id, receipt["attempt_id"], 1, "ACTIVE", "now"),
            )
            connection.execute(
                "UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                (receipt["worker_id"],),
            )
            connection.execute(
                "UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                (receipt["worktree_id"],),
            )
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,token_digest,started_at,completed_at,evidence_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    runner_id, task_id, receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                    "c" * 64, "FAILED", "t" * 64, "now", "now", json.dumps(evidence),
                ),
            )
            if expired:
                connection.execute(
                    "UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00' WHERE lease_id=?",
                    (receipt["lease_id"],),
                )
        return receipt

    def persist_authenticated_acp_failure(self, *, task_id, runner_id, evidence):
        """Create an active ACP lease with a durably stopped failed runner."""
        receipt = self.dispatch(task_id)
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.refresh_capabilities()
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (f"claim-{task_id}", PANE_ADAPTER_ID + ":local-primary", task_id, receipt["attempt_id"], 1, "ACTIVE", "now"),
            )
            connection.execute(
                "UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                (receipt["worker_id"],),
            )
            connection.execute(
                "UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                (receipt["worktree_id"],),
            )
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at,evidence_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    runner_id, task_id, receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                    "c" * 64, "FAILED", 999999, "not-this-boot", "0", "t" * 64, "now", "now",
                    json.dumps(evidence, sort_keys=True),
                ),
            )
        return receipt

    def test_expire_stale_leases_preserves_cancel_requested_result_without_crashing(self):
        result_path = self.root / "cancelled-result.json"
        result_path.write_text("{}", encoding="utf-8")
        row = {
            "state": TaskState.CANCEL_REQUESTED,
            "result_path": str(result_path),
            "attempt_id": "attempt-cancelled",
        }
        self.controller._active_runtime_rows = lambda: [row]
        captured: list[str] = []
        self.controller._capture_cancel_requested_result = lambda item: captured.append(item["attempt_id"])
        self.assertEqual(self.controller.expire_stale_leases(), [])
        self.assertEqual(captured, ["attempt-cancelled"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_failed_acp_runtime_is_visible_without_releasing_protected_ownership(self, _health):
        receipt = self.dispatch("visible-failed-acp")
        runner_id = "runner-visible-failed-acp"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at,evidence_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "visible-failed-acp", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "FAILED", 999999, "not-this-boot", "0", "t" * 64,
                 "now", "now", json.dumps({"reason": "required check exited 1", "runner_shutdown_proven": True})),
            )
        detail = self.controller.task_detail("visible-failed-acp")
        self.assertEqual(len(detail["acp_failed_runtimes"]), 1)
        self.assertEqual(detail["acp_failed_runtimes"][0]["runner_id"], runner_id)
        self.assertEqual(detail["acp_failed_runtimes"][0]["reason"], "required check exited 1")
        self.assertTrue(detail["acp_failed_runtimes"][0]["runner_shutdown_proven"])
        self.assertEqual(detail["acp_failed_runtimes"][0]["attempt_id"], receipt["attempt_id"])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],)
        )[0][0], "ACTIVE")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_explicit_candidate_finalization_requires_exact_manifest(self, _health):
        receipt = self.dispatch("finalize", allowed_write_scope=["feature.txt"])
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "feature.txt").write_text("candidate\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet["result_commit_sha"] = ""
        packet["changed_files"] = ["feature.txt"]
        atomic_write_json(result_path, packet)
        self.assertEqual(self.controller.ingest_result(result_path), "accepted")
        with self.assertRaises(ConductorError):
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["other.txt"])
        outcome = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["feature.txt"])
        self.assertEqual(outcome["changed_files"], ["feature.txt"])
        stored = self.controller.db.query(
            "SELECT result_commit_sha,result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["result_commit_sha"]
        self.assertEqual(stored, outcome["candidate_sha"])
        raw_packet = self.controller.db.query(
            "SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["result_packet_json"]
        self.assertEqual(json.loads(raw_packet)["result_commit_sha"], "")
        self.assertEqual(self.controller.ingest_result(result_path), "duplicate-identical")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_controller_finalizes_modified_tracked_file_with_nul_porcelain(self, _health):
        receipt = self.dispatch("tracked", allowed_write_scope=["README.md"])
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("changed\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        outcome = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        self.assertEqual(outcome["changed_files"], ["README.md"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_prepared_finalization_recovers_exact_commit_after_controller_interruption(self, _health):
        receipt = self.dispatch("recover-finalization", allowed_write_scope=["README.md"])
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("changed\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        original = self.controller.git.finalize_controller_candidate

        def crash_after_commit(*args, **kwargs):
            original(*args, **kwargs)
            raise RuntimeError("injected interruption after local commit")

        with patch.object(self.controller.git, "finalize_controller_candidate", side_effect=crash_after_commit):
            with self.assertRaises(RuntimeError):
                self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        head = subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip()
        outcome = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        self.assertEqual(outcome["candidate_sha"], head)
        self.assertEqual(subprocess.check_output(["git", "-C", worktree, "rev-list", "--count", "HEAD"], text=True).strip(), "2")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_prepared_finalization_adopts_a_pre_rebrand_commit_subject(self, _health):
        """READ_COMPATIBILITY: a candidate committed as ``herdr candidate ...`` before upgrade is still recovered."""
        receipt = self.dispatch("recover-legacy-subject", allowed_write_scope=["README.md"])
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("changed\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        original = self.controller.git.finalize_controller_candidate

        def legacy_commit_then_crash(*args, **kwargs):
            kwargs["message"] = f"herdr candidate {receipt['attempt_id']}"
            original(*args, **kwargs)
            raise RuntimeError("injected interruption after pre-rebrand local commit")

        with patch.object(self.controller.git, "finalize_controller_candidate", side_effect=legacy_commit_then_crash):
            with self.assertRaises(RuntimeError):
                self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        head = subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip()
        subject = subprocess.check_output(["git", "-C", worktree, "log", "-1", "--format=%s"], text=True).strip()
        self.assertTrue(subject.startswith("herdr candidate "))
        outcome = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        self.assertEqual(outcome["candidate_sha"], head)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_finalization_refuses_executable_repository_git_configuration(self, _health):
        receipt = self.dispatch("unsafe-git", allowed_write_scope=["README.md"])
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("changed\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        base = subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip()
        subprocess.run(["git", "-C", worktree, "config", "core.fsmonitor", "/bin/false"], check=True)
        with self.assertRaises(ConductorError):
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        self.assertEqual(subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip(), base)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_result_holds_capacity_until_runner_death_then_verifies(self, _health):
        receipt = self.dispatch("result-before-exit")
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("runner-result-before-exit", "result-before-exit", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "EXITED", identity.pid, identity.boot_id, identity.start_ticks,
                 "t" * 64, "now", "now"),
            )
        result_path, packet = self.result_packet(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            reconciled = self.controller.reconcile_runtime()
        self.assertIn(receipt["attempt_id"], reconciled["verified_attempts"])
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "RELEASED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_live_acp_result_cannot_be_verified_or_reconciled_before_normal_exit(self, _health):
        receipt = self.dispatch("live-result")
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("runner-live-result", "live-result", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "RUNNING", identity.pid, identity.boot_id, identity.start_ticks,
                 "t" * 64, "now"),
            )
        result_path, packet = self.result_packet(receipt)
        atomic_write_json(result_path, packet)
        self.controller.reconcile_runtime()
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='live-result'")[0]["state"], TaskState.RESULT_PENDING)
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")
        with self.assertRaises(ConductorError):
            self.controller.verify_attempt(receipt["attempt_id"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_malformed_acp_result_keeps_live_runner_capacity_protected(self, _health):
        receipt = self.dispatch("malformed-live")
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        runner_id = "runner-malformed-live"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "malformed-live", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "RUNNING", identity.pid, identity.boot_id, identity.start_ticks,
                 "t" * 64, "now"),
            )
        result_path = Path(self.controller.db.query(
            "SELECT result_path FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["result_path"])
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text("{}", encoding="utf-8")
        self.controller.reconcile_runtime()
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE runtime_runs SET state='FAILED',completed_at='now',evidence_json=? WHERE runner_id=?",
                (json.dumps({"reason": "malformed result cleanup", "runner_shutdown_proven": True}), runner_id),
            )
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            self.controller.reconcile_runtime()
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "RELEASED")
        self.assertEqual(
            self.controller.db.query("SELECT status FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["status"],
            "RESULT_REJECTED",
        )
        decisions = self.controller.db.query(
            "SELECT failure_class FROM retry_decisions WHERE attempt_id=?", (receipt["attempt_id"],)
        )
        self.assertEqual([decision["failure_class"] for decision in decisions], ["MALFORMED_RESULT"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_result_ingestion_requires_bound_path_and_immutable_worker_model(self, _health):
        receipt = self.dispatch("result-binding")
        result_path, packet = self.result_packet(receipt)
        forged_path = self.root / "forged-result.json"
        atomic_write_json(forged_path, packet)
        with self.assertRaises(PacketValidationError):
            self.controller.ingest_result(forged_path)
        self.assertEqual(
            self.controller.db.query("SELECT state FROM tasks WHERE task_id='result-binding'")[0]["state"],
            TaskState.RUNNING,
        )

        result_path.parent.mkdir(parents=True, exist_ok=True)
        outside = self.root / "outside-results" / "sub"
        outside.mkdir(parents=True)
        alias = result_path.parent / "alias"
        os.symlink(outside, alias, target_is_directory=True)
        atomic_write_json(outside / result_path.name, packet)
        with self.assertRaises(PacketValidationError):
            self.controller.ingest_result(alias / ".." / result_path.name)
        self.assertEqual(
            self.controller.db.query("SELECT state FROM tasks WHERE task_id='result-binding'")[0]["state"],
            TaskState.RUNNING,
        )
        alias.unlink()

        os.symlink(forged_path, result_path)
        with self.assertRaises(PacketValidationError):
            self.controller.ingest_result(result_path)
        result_path.unlink()

        wrong_worker = dict(packet, worker_identity="another-worker")
        atomic_write_json(result_path, wrong_worker)
        with self.assertRaises(PacketValidationError):
            self.controller.ingest_result(result_path)
        wrong_model = dict(packet, model_identity="another-model")
        atomic_write_json(result_path, wrong_model)
        with self.assertRaises(PacketValidationError):
            self.controller.ingest_result(result_path)
        immutable_mutations = {
            "task_id": "other-task", "attempt_id": "other-attempt", "dispatch_id": "other-dispatch",
            "base_sha": "0" * 40,
        }
        # F-032: controller-filled descriptive fields (started_at, versions, worker_configuration) are
        # normalized, not rejected; tests/test_result_normalization.py covers them.
        for field, value in immutable_mutations.items():
            with self.subTest(field=field):
                mutated = dict(packet)
                mutated[field] = value
                atomic_write_json(result_path, mutated)
                with self.assertRaises(Exception):
                    self.controller.ingest_result(result_path)
        atomic_write_json(result_path, packet)
        self.assertEqual(self.controller.ingest_result(result_path), "accepted")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancellation_capture_rejects_mismatched_result_identity(self, _health):
        receipt = self.dispatch("cancel-result-binding")
        result_path, packet = self.result_packet(receipt)
        packet["worker_identity"] = "another-worker"
        atomic_write_json(result_path, packet)
        self.controller.transition(
            "cancel-result-binding", TaskState.CANCEL_REQUESTED, actor="human", reason="test cancellation race",
        )
        self.controller.herdr.close_workspace = lambda _workspace: {"result": {}}
        recovered = self.controller.recover()
        self.assertIn(receipt["attempt_id"], recovered["rejected_results"])
        self.assertIsNone(
            self.controller.db.query(
                "SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
            )[0]["result_packet_json"]
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_keeps_live_acp_capacity_for_malformed_result(self, _health):
        receipt = self.dispatch("malformed-recovery")
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("runner-malformed-recovery", "malformed-recovery", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "RUNNING", identity.pid, identity.boot_id, identity.start_ticks,
                 "t" * 64, "now"),
            )
        result_path = Path(self.controller.db.query(
            "SELECT result_path FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["result_path"])
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text("{}", encoding="utf-8")
        self.controller.recover()
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_finalization_requires_released_runner_ownership(self, _health):
        receipt = self.dispatch("finalize-live", documentation_policy="none", allowed_write_scope=["README.md"])
        worktree = Path(receipt["worktree_path"])
        (worktree / "README.md").write_text("candidate\n", encoding="utf-8")
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        runner_id = "runner-finalize-live"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "finalize-live", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "RUNNING", identity.pid, identity.boot_id, identity.start_ticks,
                 "t" * 64, "now"),
            )
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        with self.assertRaises(ConductorError):
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        self.assertEqual(self.controller.db.query("SELECT * FROM candidate_finalizations WHERE attempt_id=?", (receipt["attempt_id"],)), [])
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET state='EXITED',completed_at='now' WHERE runner_id=?", (runner_id,))
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            outcome = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        self.assertTrue(outcome["candidate_sha"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_finalization_refuses_concurrent_controller_owner(self, _health):
        receipt = self.dispatch("finalization-lock", documentation_policy="none", allowed_write_scope=["README.md"])
        worktree = Path(receipt["worktree_path"])
        (worktree / "README.md").write_text("candidate\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        lock_fd = self.controller._candidate_finalization_lock(receipt["attempt_id"])
        try:
            with self.assertRaisesRegex(ConductorError, "already in progress"):
                self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_supervisor_proven_failed_acp_runner_waits_for_terminal_stop_before_releasing_capacity(self, _health):
        receipt = self.dispatch("lost-terminal")
        runner_id = "runner-lost-terminal"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "lost-terminal", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "RUNNING", 999999, "not-this-boot", "0", "t" * 64, "now"),
            )
            connection.execute(
                """INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,
                   tool_call_id,request_digest,command_policy_version,arguments_digest,working_directory_digest,
                   environment_names_json,operation_digest,decision,reason,state,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("lost-terminal-operation", runner_id, receipt["attempt_id"], receipt["dispatch_id"], "session",
                 "tool", "r" * 64, "beta-2.0-v1", "a" * 64, "w" * 64, "[]", "o" * 64,
                 "ALLOW_ONCE", "test", "RUNNING", "now"),
            )
        reconciled = self.controller.reconcile_runtime()
        self.assertIn(f"{receipt['worker_id']}:ACP_TERMINAL_STOP_UNPROVEN", reconciled["missing_workers"])
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE terminal_operations SET state='EXITED',completed_at='now' WHERE terminal_operation_id='lost-terminal-operation'")
            connection.execute(
                "UPDATE runtime_runs SET state='FAILED',completed_at='now',evidence_json=? WHERE runner_id=?",
                (json.dumps({"reason": "supervisor cleanup", "runner_shutdown_proven": True}), runner_id),
            )
        self.controller.reconcile_runtime()
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "RELEASED")

    OLD_BOOT = "11111111-2222-3333-4444-555555555555"

    def _restart_run(self, task_id, *, boot_id, pid, terminal=True):
        receipt = self.dispatch(task_id)
        runner_id = f"runner-{task_id}"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, task_id, receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "RUNNING", pid, boot_id, "0", "t" * 64, "now"),
            )
            if terminal:
                connection.execute(
                    """INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,
                       tool_call_id,request_digest,command_policy_version,arguments_digest,working_directory_digest,
                       environment_names_json,operation_digest,decision,reason,state,started_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (f"op-{task_id}", runner_id, receipt["attempt_id"], receipt["dispatch_id"], "session",
                     "tool", "r" * 64, "beta-2.0-v1", "a" * 64, "w" * 64, "[]", "o" * 64,
                     "ALLOW_ONCE", "test", "RUNNING", "now"),
                )
        return receipt, runner_id

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_run_from_an_earlier_boot_ends_as_machine_restart_even_when_its_pid_is_reused(self, _health):
        receipt, runner_id = self._restart_run("restarted", boot_id=self.OLD_BOOT, pid=os.getpid())
        reconciled = self.controller.reconcile_runtime()
        run = self.controller.db.query("SELECT state,completed_at,evidence_json FROM runtime_runs WHERE runner_id=?", (runner_id,))[0]
        self.assertEqual(run["state"], "FAILED")
        self.assertTrue(run["completed_at"])
        evidence = json.loads(run["evidence_json"])
        self.assertEqual(evidence["ended_by"], "machine_restart")
        self.assertTrue(evidence["runner_shutdown_proven"])
        self.assertEqual(evidence["recorded_boot_id"], self.OLD_BOOT)
        self.assertEqual(self.controller.db.query("SELECT state FROM terminal_operations WHERE runner_id=?", (runner_id,))[0]["state"], "KILLED")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "RELEASED")
        self.assertEqual(self.controller.db.query("SELECT COUNT(*) n FROM capability_claims WHERE attempt_id=? AND state='ACTIVE'", (receipt["attempt_id"],))[0]["n"], 0)
        self.assertNotEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='restarted'")[0]["state"], "RUNNING")
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='ACP_RUN_ENDED_BY_MACHINE_RESTART' AND task_id='restarted'"))
        self.assertNotIn(f"{receipt['worker_id']}:ACP_PID_IDENTITY_AMBIGUOUS", reconciled["missing_workers"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancel_of_a_run_from_an_earlier_boot_succeeds(self, _health):
        _receipt, runner_id = self._restart_run("restart-cancel", boot_id=self.OLD_BOOT, pid=os.getpid())
        canceled = self.controller.cancel_task("restart-cancel")
        self.assertEqual(canceled["state"], "CANCELED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_an_unreadable_current_boot_id_changes_nothing(self, _health):
        receipt, runner_id = self._restart_run("restart-unknown", boot_id=self.OLD_BOOT, pid=os.getpid())
        with patch.object(type(self.controller), "_current_boot_id", staticmethod(lambda: None)):
            self.controller.reconcile_runtime()
        self.assertEqual(self.controller.db.query("SELECT state FROM runtime_runs WHERE runner_id=?", (runner_id,))[0]["state"], "RUNNING")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_the_same_boot_with_the_pid_gone_and_no_proof_stays_protected(self, _health):
        current = self.controller._current_boot_id()
        if current is None:
            self.skipTest("no readable boot id on this machine")
        receipt, runner_id = self._restart_run("same-boot", boot_id=current, pid=999999, terminal=False)
        self.controller.reconcile_runtime()
        self.assertEqual(self.controller.db.query("SELECT state FROM runtime_runs WHERE runner_id=?", (runner_id,))[0]["state"], "RUNNING")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_expiry_keeps_terminal_unproven_capacity_protected(self, _health):
        receipt = self.dispatch("expired-terminal")
        runner_id = "runner-expired-terminal"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00' WHERE lease_id=?", (receipt["lease_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "expired-terminal", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "RUNNING", 999999, "not-this-boot", "0", "t" * 64, "now"),
            )
            connection.execute(
                """INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,
                   tool_call_id,request_digest,command_policy_version,arguments_digest,working_directory_digest,
                   environment_names_json,operation_digest,decision,reason,state,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("expired-terminal-operation", runner_id, receipt["attempt_id"], receipt["dispatch_id"], "session",
                 "tool", "r" * 64, "beta-2.0-v1", "a" * 64, "w" * 64, "[]", "o" * 64,
                 "ALLOW_ONCE", "test", "RUNNING", "now"),
            )
        self.assertEqual(self.controller.expire_stale_leases(), [])
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE terminal_operations SET state='EXITED',completed_at='now' WHERE terminal_operation_id='expired-terminal-operation'")
            connection.execute(
                "UPDATE runtime_runs SET state='FAILED',completed_at='now',evidence_json=? WHERE runner_id=?",
                (json.dumps({"reason": "supervisor cleanup", "runner_shutdown_proven": True}), runner_id),
            )
        self.assertEqual(self.controller.expire_stale_leases(), [receipt["lease_id"]])
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "EXPIRED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_no_change_rejects_ignored_candidate_file(self, _health):
        (self.repo / ".gitignore").write_text("scratch.tmp\n", encoding="utf-8")
        subprocess.run(["git", "-C", self.repo, "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "ignore scratch"], check=True)
        receipt = self.dispatch("ignored-no-change", documentation_policy="none", allowed_write_scope=["scratch.tmp"])
        worktree = Path(receipt["worktree_path"])
        (worktree / "scratch.tmp").write_text("unreported\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(outcome["outcome"], "REWORK")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_failed_packet_records_proven_deterministic_check_and_final_attempt_limit(self, _health):
        check = "python3 -m compileall -q intentionally-invalid.py"
        receipt = self.dispatch(
            "failed-check-evidence", documentation_policy="none",
            required_checks=[check], attempt_limit=1,
        )
        self.record_ended_acp_required_check(receipt, check, exit_code=1)
        result_path, packet = self.result_packet(receipt, status="FAILED")
        # The classification comes from the controller terminal record, not
        # this deliberately contradictory worker claim.
        packet["check_results"] = {check: {"passed": True}}
        atomic_write_json(result_path, packet)

        self.controller.ingest_result(result_path)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])

        self.assertEqual(outcome["outcome"], "REWORK")
        self.assertEqual(outcome["failure_class"], "FAILED_DETERMINISTIC_CHECK")
        decision = self.controller.db.query(
            "SELECT failure_class,action,status,retry_count FROM retry_decisions WHERE attempt_id=?",
            (receipt["attempt_id"],),
        )[0]
        self.assertEqual(
            (decision["failure_class"], decision["action"], decision["status"], decision["retry_count"]),
            ("FAILED_DETERMINISTIC_CHECK", "FAIL", "FINAL", 0),
        )
        with self.assertRaises(ConductorError):
            self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(
            self.controller.db.query(
                "SELECT COUNT(*) count FROM retry_decisions WHERE attempt_id=?", (receipt["attempt_id"],),
            )[0]["count"],
            1,
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_failed_packet_contradicting_successful_terminal_is_validation_failure(self, _health):
        check = "python3 -m compileall -q intentionally-valid.py"
        receipt = self.dispatch(
            "failed-check-contradiction", documentation_policy="none", required_checks=[check],
        )
        self.record_ended_acp_required_check(receipt, check, exit_code=0)
        result_path, packet = self.result_packet(receipt, status="FAILED")
        atomic_write_json(result_path, packet)

        self.controller.ingest_result(result_path)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])

        self.assertEqual(outcome["failure_class"], "VALIDATION_FAILURE")
        decision = self.controller.db.query(
            "SELECT failure_class,action,status FROM retry_decisions WHERE attempt_id=?",
            (receipt["attempt_id"],),
        )[0]
        self.assertEqual(
            (decision["failure_class"], decision["action"], decision["status"]),
            ("VALIDATION_FAILURE", "FAIL", "FINAL"),
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_failed_packet_without_matching_terminal_evidence_is_unknown_and_requires_approval(self, _health):
        check = "python3 -m compileall -q missing-terminal-evidence.py"
        receipt = self.dispatch(
            "failed-check-missing", documentation_policy="none", required_checks=[check],
        )
        result_path, packet = self.result_packet(receipt, status="FAILED")
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        missing = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(missing["failure_class"], "UNKNOWN_FAILURE")

        mismatched = self.dispatch(
            "failed-check-mismatched", documentation_policy="none", required_checks=[check],
        )
        self.record_ended_acp_required_check(
            mismatched, check, exit_code=1, dispatch_id="dispatch-not-owned-by-attempt",
        )
        result_path, packet = self.result_packet(mismatched, status="FAILED")
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        mismatch = self.controller.verify_attempt(mismatched["attempt_id"])
        self.assertEqual(mismatch["failure_class"], "UNKNOWN_FAILURE")
        decisions = self.controller.db.query(
            "SELECT failure_class,action,status FROM retry_decisions WHERE task_id IN (?,?) ORDER BY task_id",
            (receipt["task_id"], mismatched["task_id"]),
        )
        self.assertEqual(
            [(row["failure_class"], row["action"], row["status"]) for row in decisions],
            [
                ("UNKNOWN_FAILURE", "APPROVAL_REQUIRED", "WAITING_APPROVAL"),
                ("UNKNOWN_FAILURE", "APPROVAL_REQUIRED", "WAITING_APPROVAL"),
            ],
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_direct_acp_verification_releases_ownership_before_verifying(self, _health):
        receipt = self.dispatch("direct-acp-verify", documentation_policy="none")
        runner_id = "runner-direct-verify"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "direct-acp-verify", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "EXITED", 999999, "not-this-boot", "0", "t" * 64, "now", "now"),
            )
        result_path, packet = self.result_packet(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(outcome["outcome"], "READY_FOR_INTEGRATION")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "RELEASED")
        self.controller.reconcile_runtime()
        self.assertEqual(self.controller.db.query("SELECT status FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["status"], "NO_CHANGE")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_changed_acp_result_waits_for_controller_candidate_after_normal_exit(self, _health):
        receipt = self.dispatch(
            "changed-result-awaits-finalization", documentation_policy="none", allowed_write_scope=["README.md"],
        )
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("controller must finalize this\n", encoding="utf-8")
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("runner-await-finalization", "changed-result-awaits-finalization", receipt["attempt_id"], receipt["dispatch_id"],
                 "omp-acp", 1, "c" * 64, "EXITED", identity.pid, identity.boot_id, identity.start_ticks,
                 "t" * 64, "now", "now"),
            )
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            reconciled = self.controller.reconcile_runtime()
            with self.assertRaisesRegex(ConductorError, "awaits explicit controller candidate"):
                self.controller.verify_attempt(receipt["attempt_id"])
        self.assertNotIn(receipt["attempt_id"], reconciled["verified_attempts"])
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", ("changed-result-awaits-finalization",))[0]["state"], TaskState.RESULT_PENDING)
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "RELEASED")
        self.assertEqual(self.controller.db.query("SELECT result_commit_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["result_commit_sha"], "")
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            verified = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(verified["outcome"], "READY_FOR_INTEGRATION")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_verification_binds_controller_candidate_sha_without_rewriting_worker_packet(self, _health):
        receipt = self.dispatch("verified-candidate", documentation_policy="none", allowed_write_scope=["README.md"])
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("candidate\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        candidate = self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])["candidate_sha"]
        self.controller.verify_attempt(receipt["attempt_id"])
        branch = self.controller.db.query("SELECT head_sha FROM branches WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        verification = json.loads(self.controller.db.query(
            "SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["verification_json"])
        raw = json.loads(self.controller.db.query(
            "SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["result_packet_json"])
        self.assertEqual(branch["head_sha"], candidate)
        self.assertEqual(verification["candidate_sha"], candidate)
        self.assertEqual(raw["result_commit_sha"], "")

    def _changed_candidate(self, task_id, **dispatch_arguments):
        receipt = self.dispatch(task_id, documentation_policy="none", allowed_write_scope=["README.md"], **dispatch_arguments)
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],))[0]["worktree_path"])
        (worktree / "README.md").write_text("candidate\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        return receipt

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_changed_result_with_no_required_checks_is_refused_unless_the_deployment_opts_in(self, _health):
        """FR-36: an empty check list used to pass verification without verifying anything."""
        self.controller.settings = replace(self.controller.settings, allow_unchecked_results=False)
        receipt = self._changed_candidate("unchecked")
        outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertIn("declares no required checks", outcome["reason"])
        self.assertIn("forgecommand run", outcome["reason"])
        self.assertNotIn("task add TASK_ID", outcome["reason"])
        self.assertIn("--check COMMAND", outcome["reason"])
        self.assertNotIn("controller.json", outcome["reason"])
        self.assertEqual("POLICY_DENIAL", self.controller.db.query("SELECT failure_class FROM retry_decisions WHERE attempt_id=?", (receipt["attempt_id"],))[0]["failure_class"])
        evidence = json.loads(self.controller.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["verification_json"])
        self.assertEqual(("FAILED", []), (evidence["status"], evidence["checks"]))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_changed_result_with_a_declared_check_verifies_without_the_opt_in(self, _health):
        self.controller.settings = replace(self.controller.settings, allow_unchecked_results=False)
        receipt = self._changed_candidate("checked", required_checks=["true"])
        self.assertNotEqual("REWORK", self.controller.verify_attempt(receipt["attempt_id"])["outcome"])
        evidence = json.loads(self.controller.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["verification_json"])
        self.assertEqual(("VERIFIED", ["true"]), (evidence["status"], [check["command"] for check in evidence["checks"]]))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_check_that_times_out_is_a_timeout_failure_not_an_internal_controller_failure(self, _health):
        from forgecommand.verification import CheckResult
        receipt = self._changed_candidate("slow-check", required_checks=["sleep 999"])
        with patch("forgecommand.controller.run_checks", return_value=[CheckResult("sleep 999", False, 124, "check exceeded its 900 second limit and was stopped", timed_out=True)]):
            outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertIn("timed out", outcome["reason"])
        self.assertEqual("TIMEOUT", self.controller.db.query("SELECT failure_class FROM retry_decisions WHERE attempt_id=?", (receipt["attempt_id"],))[0]["failure_class"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_result_for_an_earlier_attempt_cannot_advance_a_running_task(self, _health):
        """FR-36: only a STALLED task checked the attempt number, so a stale result could move a task that had moved on."""
        receipt = self.dispatch("moved-on")
        path, packet = self.result_packet(receipt)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET current_attempt=2 WHERE task_id='moved-on'")
        atomic_write_json(path, packet)
        with self.assertRaisesRegex(ConductorError, "does not belong to the task's current attempt"):
            self.controller.ingest_result(path)
        row = self.controller.db.query("SELECT t.state task_state,a.status,a.result_packet_json FROM tasks t JOIN attempts a ON a.task_id=t.task_id WHERE t.task_id='moved-on'")[0]
        self.assertEqual((TaskState.RUNNING.value, None), (row["task_state"], row["result_packet_json"]), "nothing was recorded for the stale result")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_prepared_finalization_refuses_foreign_commit_without_expected_tree(self, _health):
        receipt = self.dispatch("foreign-finalization", allowed_write_scope=["README.md"])
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path,base_sha FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("worker claimed\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet.update(result_commit_sha="", changed_files=["README.md"])
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        attempt = self.controller.db.query("SELECT base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        digest = acp_sha256({"attempt_id": receipt["attempt_id"], "base_sha": attempt["base_sha"], "expected_paths": ["README.md"]})
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO candidate_finalizations(attempt_id,task_id,base_sha,expected_paths_json,
                   manifest_digest,state,created_at) VALUES(?,?,?,?,?,'PREPARED',?)""",
                (receipt["attempt_id"], "foreign-finalization", attempt["base_sha"], '["README.md"]', digest, "now"),
            )
        subprocess.run(["git", "-C", worktree, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-qm", "foreign candidate"], check=True)
        with self.assertRaises(ConductorError):
            self.controller.finalize_candidate(receipt["attempt_id"], expected_paths=["README.md"])
        intent = self.controller.db.query("SELECT state,candidate_sha FROM candidate_finalizations WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        self.assertEqual(intent["state"], "PREPARED")
        self.assertIsNone(intent["candidate_sha"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_no_change_result_rejects_dirty_candidate_worktree(self, _health):
        receipt = self.dispatch("dirty-no-change", documentation_policy="none")
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["worktree_path"])
        (worktree / "README.md").write_text("unreported change\n", encoding="utf-8")
        result_path, packet = self.result_packet(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(outcome["outcome"], "REWORK")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_result_waits_for_terminal_stop_evidence(self, _health):
        receipt = self.dispatch("terminal-stop")
        identity = process_identity(os.getpid())
        self.assertIsNotNone(identity)
        runner_id = "runner-terminal-stop"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "terminal-stop", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                 "c" * 64, "EXITED", identity.pid, identity.boot_id, identity.start_ticks, "t" * 64, "now", "now"),
            )
            connection.execute(
                """INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,
                   tool_call_id,request_digest,command_policy_version,arguments_digest,working_directory_digest,
                   environment_names_json,operation_digest,decision,reason,state,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("terminal-stop-proof", runner_id, receipt["attempt_id"], receipt["dispatch_id"], "session",
                 "tool", "r" * 64, "beta-2.0-v1", "a" * 64, "w" * 64, "[]", "o" * 64,
                 "ALLOW_ONCE", "test", "RUNNING", "now"),
            )
        result_path, packet = self.result_packet(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            with self.assertRaises(ConductorError):
                self.controller.verify_attempt(receipt["attempt_id"])
            reconciled = self.controller.reconcile_runtime()
        self.assertNotIn(receipt["attempt_id"], reconciled["verified_attempts"])
        self.assertIn(f"{receipt['worker_id']}:ACP_TERMINAL_STOP_UNPROVEN", reconciled["missing_workers"])
        self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0]["state"], "ACTIVE")

    def commit_candidate(self, receipt, relative="feature.txt", content="candidate\n"):
        worktree = Path(self.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0][0])
        target = worktree / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
        subprocess.run(["git", "-C", worktree, "add", relative], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-qm", "candidate"], check=True)
        sha = subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip()
        path, packet = self.result_packet(receipt, status="SUCCESS")
        packet["result_commit_sha"] = sha
        packet["changed_files"] = [relative]
        return path, packet, worktree, sha

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_verified_run_owned_candidate_enters_automated_review_from_doc_checkpoint(self, _health):
        receipt = self.dispatch_run_owned()
        result_path, packet, _, _ = self.commit_candidate(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)

        outcome = self.controller.verify_attempt(receipt["attempt_id"])

        self.assertEqual(outcome["outcome"], "AUTOMATED_REVIEW")
        self.assertEqual(
            self.controller.db.query(
                "SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],)
            )[0]["state"],
            TaskState.AUTOMATED_REVIEW,
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_success_with_an_empty_controller_computed_diff_is_rework_not_approval(self, _health):
        receipt = self.dispatch_run_owned(task_id="empty-success")
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],))[0][0])
        subprocess.run(["git", "-C", worktree, "commit", "-q", "--allow-empty", "-m", "nothing changed"], check=True)
        sha = subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip()
        result_path, packet = self.result_packet(receipt, status="SUCCESS")
        packet["result_commit_sha"] = sha
        packet["changed_files"] = []
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)

        outcome = self.controller.verify_attempt(receipt["attempt_id"])

        self.assertEqual(outcome["outcome"], "REWORK")
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],))[0]["state"], TaskState.REWORK)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_checks_never_run_against_an_unclean_candidate_worktree(self, _health):
        receipt = self.dispatch_run_owned(task_id="dirty-candidate")
        result_path, packet, worktree, _sha = self.commit_candidate(receipt)
        (worktree / "stray-untracked.txt").write_text("not part of the candidate\n")
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("checks must not run")):
            outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(outcome["outcome"], "REWORK")
        self.assertIn("not clean", outcome["reason"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_automated_review_receives_small_controller_generated_candidate_diff(self, _health):
        receipt = self.dispatch_run_owned()
        result_path, packet, _, _ = self.commit_candidate(receipt, content="VALUE = 'candidate'\n")
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        self.controller.verify_attempt(receipt["attempt_id"])
        router = LegacyReviewRouter()
        router.legacy.return_value = (
            StructuredReview("PASS", "reviewed bounded patch", (), ()), "CODEX", "example-model-a",
        )
        self.controller.review_router = router

        outcome = self.controller.run_automated_review(receipt["attempt_id"])

        self.assertEqual(outcome["outcome"], "PASS")
        request = router.legacy.call_args.args[0]
        diff = request.evidence["candidate_diff"]
        expected = self.controller.git.review_diff_bytes(
            Path(receipt["worktree_path"]), request.base_sha, request.candidate_sha,
        )
        self.assertEqual(diff["sha256"], __import__("hashlib").sha256(expected).hexdigest())
        self.assertEqual(diff["byte_count"], len(expected))
        self.assertFalse(diff["truncated"])
        self.assertIn("+VALUE = 'candidate'", diff["preview"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_review_diff_preview_is_truncated_but_keeps_full_integrity_digest(self, _health):
        receipt = self.dispatch_run_owned()
        result_path, packet, _, _ = self.commit_candidate(receipt, content="x = 'bounded'\n" * 2000)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        self.controller.verify_attempt(receipt["attempt_id"])
        row = self.controller._automated_review_context(receipt["attempt_id"])

        _, evidence = self.controller._review_evidence(row)

        diff = evidence["candidate_diff"]
        self.assertTrue(diff["truncated"])
        self.assertLessEqual(len(diff["preview"].encode("utf-8")), self.controller.MAX_REVIEW_DIFF_PREVIEW_BYTES)
        self.assertEqual(len(diff["sha256"]), 64)
        self.assertGreater(diff["byte_count"], self.controller.MAX_REVIEW_DIFF_PREVIEW_BYTES)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_review_diff_generation_failure_escalates_without_calling_reviewer(self, _health):
        receipt = self.dispatch_run_owned()
        result_path, packet, _, _ = self.commit_candidate(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        self.controller.verify_attempt(receipt["attempt_id"])
        router = LegacyReviewRouter()
        self.controller.review_router = router

        with patch.object(self.controller.git, "review_diff_bytes", side_effect=ConductorError("blocked")):
            outcome = self.controller.run_automated_review(receipt["attempt_id"])

        self.assertEqual(outcome["outcome"], "HUMAN_REVIEW_REQUIRED")
        router.legacy.assert_not_called()
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],)
        )[0]["state"], TaskState.HUMAN_APPROVAL_REQUIRED)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_secret_in_controller_generated_diff_escalates_without_reviewer(self, _health):
        receipt = self.dispatch_run_owned()
        result_path, packet, _, _ = self.commit_candidate(
            receipt, content="TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n",
        )
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        self.controller.verify_attempt(receipt["attempt_id"])
        router = LegacyReviewRouter()
        self.controller.review_router = router

        outcome = self.controller.run_automated_review(receipt["attempt_id"])

        self.assertEqual(outcome["outcome"], "HUMAN_REVIEW_REQUIRED")
        router.legacy.assert_not_called()
        persisted = self.controller.db.query(
            "SELECT feedback_json FROM automated_reviews WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["feedback_json"]
        self.assertNotIn("ghp_", persisted or "")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recover_resumes_verified_doc_checkpoint_without_rerunning_checks(self, _health):
        receipt = self.dispatch_run_owned()
        result_path, packet, _, _ = self.commit_candidate(receipt)
        atomic_write_json(result_path, packet)
        self.controller.ingest_result(result_path)
        with patch.object(
            self.controller,
            "_continue_post_verification",
            side_effect=RuntimeError("simulated process stop after verification"),
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated process stop"):
                self.controller.verify_attempt(receipt["attempt_id"])

        verification = json.loads(self.controller.db.query(
            "SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["verification_json"])
        self.assertEqual(verification["status"], "VERIFIED")
        self.assertEqual(
            self.controller.db.query(
                "SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],)
            )[0]["state"],
            TaskState.DOC_IMPACT_CHECK,
        )

        restarted = Controller.from_root(self.root)
        restarted.run_automated_review = Mock(return_value={"outcome": "PASS"})
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("checks rerun")):
            recovered = restarted.recover()

        self.assertIn(receipt["attempt_id"], recovered["automated_continued"])
        restarted.run_automated_review.assert_called_once_with(receipt["attempt_id"], local_only=False)
        self.assertEqual(
            restarted.db.query(
                "SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],)
            )[0]["state"],
            TaskState.AUTOMATED_REVIEW,
        )

    def test_dependency_readiness_requires_acceptance(self):
        self.controller.add_task(task_id="A", repository_id="example/forgecommand", objective="a", risk_class="LOW")
        self.controller.add_task(task_id="B", repository_id="example/forgecommand", objective="b", risk_class="LOW", dependencies=["A"])
        self.assertEqual(self.controller.refresh_ready(), ["A"])
        states = {row["task_id"]: row["state"] for row in self.controller.db.query("SELECT task_id,state FROM tasks")}
        self.assertEqual(states, {"A": "READY", "B": "QUEUED"})

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_reconcile_normally_exited_acp_runner_preserves_worktree_and_requires_result(self, _health):
        receipt = self.dispatch(task_id="ACP")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("runner-acp", "ACP", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                 "c" * 64, "EXITED", 999999, "not-this-host", "0", "t" * 64, "now", "now"),
            )
        result = self.controller.reconcile_runtime()
        self.assertEqual(result["missing_results"], [receipt["worker_id"]])
        self.assertEqual(self.controller.db.query("SELECT state FROM runtime_runs WHERE runner_id='runner-acp'")[0]["state"], "EXITED")
        self.assertEqual(self.controller.db.query("SELECT state FROM worktrees WHERE worktree_id=?", (receipt["worktree_id"],))[0]["state"], "PRESERVED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancel_requested_normally_exited_acp_runner_releases_owned_capacity(self, _health):
        """A durable normal supervisor exit is sufficient cancellation proof."""
        receipt = self.dispatch("cancel-normal-acp")
        self.controller.herdr.close_workspace = lambda _workspace: {"result": {}}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.refresh_capabilities()
        runner_id = "runner-cancel-normal-acp"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp' WHERE worker_id=?", (receipt["worker_id"],))
            connection.execute(
                """INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at)
                   VALUES(?,?,?,?,?,?,?)""",
                ("claim-cancel-normal-acp", PANE_ADAPTER_ID + ":local-primary", "cancel-normal-acp",
                 receipt["attempt_id"], 1, "ACTIVE", "now"),
            )
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "cancel-normal-acp", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                 "c" * 64, "EXITED", 999999, "not-this-host", "0", "t" * 64, "now", "now"),
            )
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            canceled = self.controller.cancel_task("cancel-normal-acp")
        self.assertEqual(canceled["state"], TaskState.CANCELED)
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],)
        )[0]["state"], "RELEASED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM capability_claims WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]["state"], "RELEASED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM runtime_runs WHERE runner_id=?", (runner_id,)
        )[0]["state"], "EXITED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_dispatch_starts_only_after_durable_ownership_and_cancels_through_bound_handle(self, _health):
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        # R18-ACP-APPROVAL-MATCH: the required check is pre-allowed only for a launched copy proven older than 18.11.0, so the
        # stored copy carries that release: the base.yml assertion below then also proves dispatch passes the stored copy's version.
        stand_in_agent_tool(self.controller, version="omp/18.0.6")
        original_create_attempt = self.controller.create_attempt

        def create_scoped_attempt(task_id):
            # This deterministic test supplies an immutable scoped packet to a
            # fake ACP supervisor; it deliberately does not launch OMP.  The
            # legacy packet builder is used only to construct the fixture.
            self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
            try:
                packet = original_create_attempt(task_id)
            finally:
                self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
            packet["read_scope"] = ["README.md"]
            with self.controller.db.transaction() as connection:
                connection.execute(
                    "UPDATE attempts SET task_packet_json=? WHERE attempt_id=?",
                    (json.dumps(packet, sort_keys=True), packet["attempt_id"]),
                )
            return packet

        self.controller.create_attempt = create_scoped_attempt
        observed = {"durable_before_start": False, "models_file_before_start": False, "stopped": False}

        class FakeRunner:
            def stop(self, token):
                observed["stopped"] = bool(token)
                return bool(token)

        def fake_start(*, runner_id, token, launch, prompt, control_socket_path, task_packet, worktree, worker_identity, model_identity, agent_tool=None):
            attempt_id = runner_id.removeprefix("runner-")
            observed["durable_before_start"] = all((
                bool(self.controller.db.query("SELECT 1 FROM workers WHERE worker_id=?", (f"worker-{attempt_id}",))),
                bool(self.controller.db.query("SELECT 1 FROM leases WHERE attempt_id=? AND state='ACTIVE'", (attempt_id,))),
                bool(self.controller.db.query("SELECT 1 FROM runtime_runs WHERE runner_id=? AND state='PREPARED'", (runner_id,))),
            ))
            models_path = control_socket_path.parent / "state" / "models.yml"
            observed["models_file_before_start"] = models_path.is_file()
            self.assertEqual(models_path.stat().st_mode & 0o777, 0o600)
            self.assertIn("baseUrl: http://127.0.0.1:8001/v1", models_path.read_text(encoding="utf-8"))
            base_path = control_socket_path.parent / "config" / "base.yml"
            self.assertIn(
                'match: "python3 -m unittest discover -s tests -q"',
                base_path.read_text(encoding="utf-8"),
            )
            process = process_identity(os.getpid())
            self.assertIsNotNone(process)
            self.controller.acp_store.transition(runner_id, "PREPARED", "STARTING", pid=os.getpid(), process=process)
            self.controller.acp_store.transition(runner_id, "STARTING", "READY", session_id="session")
            self.controller.acp_store.transition(runner_id, "READY", "RUNNING")
            runner = FakeRunner()
            self.controller._acp_runners[runner_id] = (runner, token)
            return "session", runner

        self.controller._start_acp_runtime = fake_start
        receipt = self.dispatch(
            task_id="ACP-DISPATCH",
            required_checks=["python3 -m unittest discover -s tests -q"],
        )
        self.assertTrue(observed["durable_before_start"])
        self.assertTrue(observed["models_file_before_start"])
        self.assertIsNone(receipt["herdr_pane_id"])
        self.assertTrue(receipt["runner_id"])
        self.assertEqual(self.controller.db.query("SELECT state FROM runtime_runs WHERE runner_id=?", (receipt["runner_id"],))[0]["state"], "RUNNING")
        canceled = self.controller.cancel_task("ACP-DISPATCH")
        self.assertTrue(observed["stopped"])
        self.assertEqual(canceled["state"], TaskState.CANCELED)
        self.assertEqual(self.controller.db.query("SELECT state FROM runtime_runs WHERE runner_id=?", (receipt["runner_id"],))[0]["state"], "EXITED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_version_preflight_leaves_no_owned_capacity_state(self, _health):
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.add_task(
            task_id="ACP-PREFLIGHT", repository_id="example/forgecommand", objective="check",
            risk_class="LOW",
        )
        self.controller.refresh_ready()
        self.controller.refresh_capabilities()
        # Create the immutable packet through the legacy fixture path, then
        # test the ACP preflight that occurs before any ownership allocation.
        packet = self.controller.create_attempt("ACP-PREFLIGHT")
        packet["assigned_capability_id"] = PANE_ADAPTER_ID + ":local-primary"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE attempts SET task_packet_json=? WHERE attempt_id=?",
                (json.dumps(packet, sort_keys=True), packet["attempt_id"]),
            )
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")

        with self.assertRaisesRegex(ConductorError, "No qualified agent tool"):      # FC-48c: with no verdict naming a stored tool, nothing is claimed
            self.controller.dispatch_task("ACP-PREFLIGHT")

        self.assertEqual(self.controller.db.query(
            "SELECT * FROM capability_claims WHERE state='ACTIVE'"
        ), [])
        for table in ("workers", "leases", "runtime_runs", "worktrees", "branches"):
            self.assertEqual(self.controller.db.query(f"SELECT * FROM {table}"), [], table)

    def _acp_dispatch_ready(self, task_id):
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.add_task(
            task_id=task_id, repository_id="example/forgecommand", objective="check",
            risk_class="LOW", allowed_write_scope=["README.md"],
            required_checks=["python3 -m unittest discover -s tests -q"],
        )
        self.controller.refresh_ready()
        self.controller.refresh_capabilities()
        packet = self.controller.create_attempt(task_id)
        packet["read_scope"] = ["README.md"]
        packet["assigned_capability_id"] = PANE_ADAPTER_ID + ":local-primary"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE attempts SET task_packet_json=? WHERE attempt_id=?",
                (json.dumps(packet, sort_keys=True), packet["attempt_id"]),
            )
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        stand_in_agent_tool(self.controller)
        return packet["attempt_id"]

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_refusal_before_any_runner_exists_reaches_the_person_as_itself(self, _health):
        attempt_id = self._acp_dispatch_ready("ACP-PRELAUNCH")
        with patch("forgecommand.controller.OMPACPLaunch.build", side_effect=PolicyBlocked("a policy refused this launch")):
            with self.assertRaisesRegex(PolicyBlocked, "a policy refused this launch"):
                self.controller.dispatch_task("ACP-PRELAUNCH")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='DISPATCH_STOP_UNPROVEN'"))
        self.assertEqual("CREATED", self.controller.db.query("SELECT status FROM attempts WHERE attempt_id=?", (attempt_id,))[0]["status"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM capability_claims WHERE state='ACTIVE'"))
        for table in ("workers", "leases", "runtime_runs", "worktrees"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_missing_runtime_row_with_a_worktree_row_still_fails_closed(self, _health):
        self._acp_dispatch_ready("ACP-ROWLESS")

        def lose_the_row(*args, **kwargs):
            with self.controller.db.transaction() as connection:
                connection.execute("DELETE FROM runtime_runs")
            raise RuntimeError("runtime record lost")

        launch = OMPACPLaunch(("/isolated/omp", "acp"), {"PATH": "/usr/bin:/bin"})
        self.controller._start_acp_runtime = lose_the_row
        with patch("forgecommand.controller.OMPACPLaunch.build", return_value=launch):
            with self.assertRaisesRegex(ConductorError, "authenticated stop was not proven"):
                self.controller.dispatch_task("ACP-ROWLESS")
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='DISPATCH_STOP_UNPROVEN'"))
        self.assertTrue(self.controller.db.query("SELECT 1 FROM worktrees"))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_supervisor_startup_gap_retains_capacity_until_shutdown_is_proven(self, _health):
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.add_task(
            task_id="ACP-STARTUP-GAP", repository_id="example/forgecommand", objective="check",
            risk_class="LOW", allowed_write_scope=["README.md"],
            required_checks=["python3 -m unittest discover -s tests -q"],
        )
        self.controller.refresh_ready()
        self.controller.refresh_capabilities()
        packet = self.controller.create_attempt("ACP-STARTUP-GAP")
        packet["read_scope"] = ["README.md"]
        packet["assigned_capability_id"] = PANE_ADAPTER_ID + ":local-primary"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE attempts SET task_packet_json=? WHERE attempt_id=?",
                (json.dumps(packet, sort_keys=True), packet["attempt_id"]),
            )
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        stand_in_agent_tool(self.controller)

        class FakeSupervisor:
            pid = os.getpid()
            def poll(self):
                return None
            def wait(self, timeout=None):
                return 0

        launched = []
        self.controller._acp_supervisor_popen = lambda *args, **kwargs: launched.append(args[0]) or FakeSupervisor()
        launch = OMPACPLaunch(("/isolated/omp", "acp"), {"PATH": "/usr/bin:/bin"})
        with patch("forgecommand.controller.OMPACPLaunch.build", return_value=launch) as build, \
             patch("forgecommand.controller.time.monotonic", side_effect=(0, 16)), \
             patch("forgecommand.controller.os.killpg"):
            with self.assertRaisesRegex(ConductorError, "authenticated stop was not proven"):
                self.controller.dispatch_task("ACP-STARTUP-GAP")

        self.assertTrue(launched)
        # H-05: the controller hands the isolated worker's bridge its configured endpoint map, which the supervisor's grant check reads.
        handed = build.call_args.kwargs["endpoint_urls"]
        self.assertEqual(self.controller.settings.endpoint_urls(), handed)
        self.assertIn("local-primary", handed)
        runtime = self.controller.db.query(
            "SELECT state,pid,boot_id,process_start_ticks FROM runtime_runs"
        )[0]
        self.assertEqual(runtime["state"], "STARTING")
        self.assertEqual(runtime["pid"], os.getpid())
        self.assertTrue(runtime["boot_id"])
        self.assertTrue(runtime["process_start_ticks"])
        self.assertEqual(len(self.controller.db.query(
            "SELECT * FROM capability_claims WHERE state='ACTIVE'"
        )), 1)
        self.assertEqual(len(self.controller.db.query(
            "SELECT * FROM leases WHERE state='ACTIVE'"
        )), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    @patch("forgecommand.controller.HerdrRuntime.health", return_value={"healthy": True})
    @patch(
        "forgecommand.controller.HerdrRuntime.snapshot",
        return_value=HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=()),
    )
    def test_scheduler_reloads_drained_acp_transport_and_rebinds_legacy_capability(
        self, _snapshot, _runtime_health, _health,
    ):
        """A long-running service must not launch a ready task using stale TUI settings."""
        brief = TaskBrief.legacy(
            task_id="reload-acp", repository_id="example/forgecommand",
            objective="prove ACP dispatch selection", write_scope=["README.md"],
            checks=["python3 -m unittest discover -s tests -q"],
            created_at=datetime(2026, 9, 21, tzinfo=UTC).isoformat(),
        )
        spec = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "test-planner",
            "brief_digest": brief.digest, "repository_id": brief.repository_id,
            "nodes": [{
                "node_id": "reload", "task_type": "verification", "title": "Reload ACP",
                "objective": brief.goal, "dependencies": [], "read_scope": ["README.md"],
                "write_scope": ["README.md"], "required_tools": ["read", "bash"],
                "model_role": "verification", "minimum_context": 32768, "slots": 1,
                "checks": ["python3 -m unittest discover -s tests -q"],
                "required_inputs": ["brief", "repository_context"],
                "outputs": [{"artifact_id": "evidence", "media_type": "application/json", "description": "evidence"}],
            }],
        })
        summary = self.controller.submit_objective(brief, risk_class="LOW", plan_spec=spec)
        task_id = summary["tasks"][0]["task_id"]
        self.controller.refresh_ready()
        self.assertEqual(summary["tasks"][0]["assigned_capability_id"], PANE_ADAPTER_ID + ":local-small")
        self.controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        stand_in_agent_tool(self.controller)
        observed = {"durable": False, "legacy_start": False, "control_socket_path": None}

        def fake_acp_start(*, runner_id, token, launch, prompt, control_socket_path, task_packet, worktree, worker_identity, model_identity, agent_tool=None):
            observed["control_socket_path"] = str(control_socket_path)
            observed["durable"] = bool(self.controller.db.query(
                "SELECT 1 FROM runtime_runs WHERE runner_id=? AND state='PREPARED'", (runner_id,),
            ))
            generated_catalog = (control_socket_path.parent / "config" / "models.yml").read_text(encoding="utf-8")
            self.assertIn("example-provider:", generated_catalog)
            self.assertIn("- id: example-small", generated_catalog)
            self.assertIn("supportsDeveloperRole: false", generated_catalog)
            self.assertIn("supportsMultipleSystemMessages: false", generated_catalog)
            self.assertIn("contextWindow: 32768", generated_catalog)
            self.assertIn("maxTokens: 4096", generated_catalog)
            identity = process_identity(os.getpid())
            self.assertIsNotNone(identity)
            self.controller.acp_store.transition(runner_id, "PREPARED", "STARTING", pid=os.getpid(), process=identity)
            self.controller.acp_store.transition(runner_id, "STARTING", "READY", session_id="session-reloaded")
            self.controller.acp_store.transition(runner_id, "READY", "RUNNING")
            return "session-reloaded", None

        self.controller._start_acp_runtime = fake_acp_start
        self.controller.herdr.create_workspace = lambda **_: self.fail("legacy Herdr launch must not run")
        self.controller.herdr.start_omp = lambda *_args, **_kwargs: observed.__setitem__("legacy_start", True)
        receipts = self.controller.dispatch_ready()
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        self.assertTrue(observed["durable"])
        self.assertFalse(observed["legacy_start"])
        self.assertLess(len(observed["control_socket_path"].encode("utf-8")), 108)
        # FR-16: the runner directory is a verified private directory under the user's runtime directory (or the per-user /tmp fallback).
        private_bases = (os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/nonexistent"), "forgecommand") + os.sep, str(__import__("forgecommand.runner_dirs", fromlist=["TMP_BASE"]).TMP_BASE) + "/forgecommand-acp-")
        self.assertTrue(observed["control_socket_path"].startswith(private_bases), observed["control_socket_path"])
        self.assertEqual(0o700, os.stat(os.path.dirname(os.path.dirname(observed["control_socket_path"]))).st_mode & 0o777)
        self.assertIsNone(receipt["herdr_pane_id"])
        self.assertTrue(receipt["runner_id"])
        worker = self.controller.db.query("SELECT runtime_kind,configuration_json FROM workers WHERE worker_id=?", (receipt["worker_id"],))[0]
        self.assertEqual(worker["runtime_kind"], "omp-acp")
        worker_configuration = json.loads(worker["configuration_json"])
        self.assertEqual(worker_configuration["runtime_adapter"], "omp-acp")
        self.assertEqual(worker_configuration["inference_model_identity"], "example-provider/example-small")
        self.assertFalse(worker_configuration["omp_supports_developer_role"])
        self.assertFalse(worker_configuration["omp_supports_multiple_system_messages"])
        self.assertEqual(worker_configuration["omp_context_capacity"], 32768)
        self.assertEqual(worker_configuration["omp_max_output_tokens"], 4096)
        assigned = self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0]
        self.assertEqual(assigned["assigned_capability_id"], "omp-acp:local-small")

    def test_dispatch_configuration_reload_blocked_presentation_is_one_contiguous_edge(self):
        """A repeated unsafe reload is one durable outage, then may edge again."""
        original = self.controller.settings
        blocked = replace(original, root=original.root / "different-controller-root")
        with patch("forgecommand.controller.Settings.from_root", return_value=blocked):
            self.assertFalse(self.controller._refresh_dispatch_configuration())
            self.assertFalse(self.controller._refresh_dispatch_configuration())
        blocked_audits = self.controller.db.query(
            "SELECT audit_id FROM audit_events WHERE event_type='DISPATCH_CONFIGURATION_RELOAD_BLOCKED'"
        )
        self.assertEqual(1, len(blocked_audits))
        presentations = self.controller.db.query(
            "SELECT details_json FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT'"
        )
        self.assertEqual(1, len(presentations))
        self.assertIn(str(blocked_audits[0]["audit_id"]), presentations[0]["details_json"])
        with patch("forgecommand.controller.Settings.from_root", return_value=original):
            self.assertTrue(self.controller._refresh_dispatch_configuration())
        with patch("forgecommand.controller.Settings.from_root", return_value=blocked):
            self.assertFalse(self.controller._refresh_dispatch_configuration())
        self.assertEqual(2, len(self.controller.db.query(
            "SELECT 1 FROM audit_events WHERE event_type='DISPATCH_CONFIGURATION_RELOAD_BLOCKED'"
        )))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_captures_result_evidence_before_reconciling_cancellation(self, _health):
        receipt = self.dispatch(task_id="RESULT-FIRST")
        result_path, result = self.result_packet(receipt)
        atomic_write_json(result_path, result)
        self.controller.transition(
            "RESULT-FIRST", TaskState.CANCEL_REQUESTED, actor="human", reason="test cancellation race",
        )
        self.controller.herdr.close_workspace = lambda _workspace: {"result": {}}
        recovered = self.controller.recover()
        self.assertIn(receipt["attempt_id"], recovered["recovered_results"])
        attempt = self.controller.db.query(
            "SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]
        self.assertEqual(json.loads(attempt["result_packet_json"])["attempt_id"], receipt["attempt_id"])
        self.assertEqual(
            self.controller.db.query("SELECT state FROM tasks WHERE task_id='RESULT-FIRST'")[0]["state"],
            TaskState.CANCELED,
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_acp_start_uses_detached_supervisor_not_direct_omp_process(self, _health):
        # A clean controller root intentionally contains only copied control
        # files, not a source checkout.  The supervisor must import the
        # package that launched the controller and still reach READY/RUNNING.
        self.assertFalse((self.root / "src").exists())
        receipt = self.dispatch(task_id="SUPERVISOR")
        runner_id = "runner-supervisor"
        runner_dir = self.root / ".runtime" / "acp" / "runners" / runner_id
        runner_dir.mkdir(parents=True, mode=0o700)
        token = b"t" * 32
        (runner_dir / "token").write_bytes(token)
        os.chmod(runner_dir / "token", 0o600)
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,
                   protocol_version,configuration_digest,state,control_socket_path,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, "SUPERVISOR", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                 "c" * 64, "PREPARED", str(runner_dir / "control.sock"), acp_sha256(token), "now"),
            )

        class FakeSupervisor:
            pid = os.getpid()
            def poll(self):
                return None

        def start_supervisor(*args, **kwargs):
            start_supervisor.__dict__["argv"] = args[0]
            start_supervisor.__dict__["environment"] = kwargs["env"]
            self.assertEqual(
                kwargs["env"]["PYTHONPATH"],
                str(Path(__file__).resolve().parents[1] / "src"),
            )
            with self.controller.db.transaction() as connection:
                connection.execute(
                    "UPDATE runtime_runs SET state='RUNNING',session_id='session' WHERE runner_id=?",
                    (runner_id,),
                )
            return FakeSupervisor()

        self.controller._acp_supervisor_popen = start_supervisor
        launch = OMPACPLaunch(("/isolated/omp", "acp"), {"PATH": "/usr/bin:/bin"})
        session_id, runner = self.controller._start_acp_runtime(
            runner_id=runner_id, token=token, launch=launch, prompt="bounded prompt",
            control_socket_path=runner_dir / "control.sock", task_packet={"attempt_id": receipt["attempt_id"]},
            worktree=Path(receipt["worktree_path"]), worker_identity=receipt["worker_id"], model_identity="model", agent_tool=stand_in_agent_tool(self.controller),
        )
        self.assertEqual(session_id, "session")
        written = json.loads((runner_dir / "supervisor.json").read_text())      # FC-48c: the supervisor is told the stored copy and its hash
        self.assertEqual((str(self.controller.settings.root), 64), (written["omp_executable"][:len(str(self.controller.settings.root))], len(written["agent_tool_sha256"])))
        self.assertIsNone(runner)
        argv = start_supervisor.__dict__["argv"]
        self.assertEqual(argv[1:4], ["-P", "-m", "forgecommand.runtime.acp_supervisor"])      # (-P: the working directory is not put on the import path)
        self.assertNotIn("/isolated/omp", argv)
        self.assertNotEqual(start_supervisor.__dict__["environment"]["PYTHONPATH"], str(self.root / "src"))
        # FR-09: the supervisor configuration carries the inference bridge it must serve (None for the host network).
        self.assertIsNone(json.loads((runner_dir / "supervisor.json").read_text())["inference_forward"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_operation_approval_is_bound_to_the_persisted_attempt_worktree(self, _health):
        receipt = self.dispatch(allowed_write_scope=["src/**"])
        allowed = self.controller.decide_operation_approval(receipt["attempt_id"], {
            "sessionId": "acp-session",
            "toolCall": {
                "toolCallId": "edit-src", "kind": "edit",
                "rawInput": {"path": str(Path(receipt["worktree_path"]) / "src" / "module.py")},
            },
            "options": [{"optionId": "once", "kind": "allow_once"}],
        })
        denied = self.controller.decide_operation_approval(receipt["attempt_id"], {
            "sessionId": "acp-session",
            "toolCall": {
                "toolCallId": "edit-git", "kind": "edit",
                "rawInput": {"path": str(Path(receipt["worktree_path"]) / ".git" / "config")},
            },
            "options": [{"optionId": "once", "kind": "allow_once"}],
        })

        self.assertEqual(allowed.decision, "ALLOW_ONCE")
        self.assertEqual(denied.decision, "DENY")
        rows = self.controller.db.query(
            "SELECT task_id,dispatch_id,worktree_path,policy_digest FROM operation_approvals "
            "WHERE attempt_id=? ORDER BY requested_at", (receipt["attempt_id"],),
        )
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["task_id"], "D")
        self.assertEqual(rows[0]["dispatch_id"], receipt["dispatch_id"])
        self.assertEqual(rows[0]["worktree_path"], receipt["worktree_path"])
        self.assertEqual(len(rows[0]["policy_digest"]), 64)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_dependency_packet_base_contains_accepted_predecessor(self, _health):
        upstream = self.dispatch(task_id="A")
        upstream_path, upstream_packet = self.result_packet(upstream)
        atomic_write_json(upstream_path, upstream_packet)
        self.controller.ingest_result(upstream_path)
        self.controller.verify_attempt(upstream["attempt_id"])
        accepted = self.controller.integrate_task("A")

        self.controller.add_task(
            task_id="B", repository_id="example/forgecommand", objective="b",
            risk_class="LOW", dependencies=["A"],
        )
        self.assertEqual(self.controller.refresh_ready(), ["B"])
        packet = self.controller.create_attempt("B")

        self.assertEqual(
            packet["dependencies"],
            [{"depends_on_task_id": "A", "accepted_sha": accepted["integration_sha"]}],
        )
        self.assertTrue(self.controller.git.is_ancestor(
            self.repo, accepted["integration_sha"], packet["base_sha"],
        ))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_dispatch_refuses_dependency_sha_outside_base_without_owned_state(self, _health):
        self.controller.add_task(
            task_id="A", repository_id="example/forgecommand", objective="a", risk_class="LOW",
        )
        self.controller.add_task(
            task_id="B", repository_id="example/forgecommand", objective="b",
            risk_class="LOW", dependencies=["A"],
        )
        subprocess.run(["git", "-C", self.repo, "switch", "-qc", "accepted-only"], check=True)
        (self.repo / "upstream.txt").write_text("accepted\n")
        subprocess.run(["git", "-C", self.repo, "add", "upstream.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "accepted upstream"], check=True)
        accepted_sha = subprocess.check_output(
            ["git", "-C", self.repo, "rev-parse", "HEAD"], text=True,
        ).strip()
        subprocess.run(["git", "-C", self.repo, "switch", "-q", "main"], check=True)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED' WHERE task_id='A'")
            connection.execute(
                "UPDATE dependencies SET accepted_sha=? WHERE task_id='B' AND depends_on_task_id='A'",
                (accepted_sha,),
            )

        self.assertEqual(self.controller.refresh_ready(), ["B"])
        with self.assertRaisesRegex(ConductorError, "not contained in the dispatch base: A"):
            self.controller.create_attempt("B")
        self.assertEqual(self.controller.db.query("SELECT * FROM attempts WHERE task_id='B'"), [])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_attempt_creation_is_idempotent(self, _health):
        self.controller.add_task(task_id="A", repository_id="example/forgecommand", objective="a", risk_class="LOW")
        self.controller.refresh_ready()
        first = self.controller.create_attempt("A")
        second = self.controller.create_attempt("A")
        self.assertEqual(first["dispatch_id"], second["dispatch_id"])
        self.assertEqual(len(self.controller.db.query("SELECT * FROM attempts")), 1)
        template = first["result_template"]
        self.assertEqual(set(template), RESULT_REQUIRED)
        for field in ("task_id", "attempt_id", "dispatch_id", "base_sha"):
            self.assertEqual(template[field], first[field])
        self.assertEqual(template["started_at"], first["started_at"])
        self.assertEqual(template["worker_identity"], f"worker-{first['attempt_id']}")
        self.assertEqual(template["status"], "")

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_unavailable_inference_endpoint_refuses_dispatch_without_owned_state(self, _health):
        self.controller.add_task(
            task_id="OFFLINE", repository_id="example/forgecommand", objective="offline", risk_class="LOW",
        )
        self.controller.refresh_ready()

        with self.assertRaisesRegex(ConductorError, "endpoint is unavailable"):
            self.controller.create_attempt("OFFLINE")

        task = self.controller.db.query(
            "SELECT state,current_attempt FROM tasks WHERE task_id='OFFLINE'"
        )[0]
        self.assertEqual((task["state"], task["current_attempt"]), ("READY", 0))
        for table in ("attempts", "workers", "worktrees", "branches", "leases"):
            self.assertEqual(self.controller.db.query(f"SELECT * FROM {table}"), [])

    @patch("forgecommand.controller.netbird_available", return_value=False)
    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_gitlab_connectivity_failure_blocks_only_affected_task(self, _health, _netbird):
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        gitlab = dict(registry["repositories"]["example/forgecommand"])
        gitlab.update(
            provider="gitlab", owner_or_namespace="internal",
            remote_url="ssh://git@gitlab.example.test/internal/repo.git",
            network_requirement="netbird", credential_profile="internal_gitlab",
        )
        registry["repositories"]["internal/repo"] = gitlab
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
        self.controller.add_task(
            task_id="GITLAB", repository_id="internal/repo", objective="internal", risk_class="LOW",
        )
        self.controller.add_task(
            task_id="GITHUB", repository_id="example/forgecommand", objective="personal", risk_class="LOW",
        )
        self.controller.refresh_ready()

        with self.assertRaisesRegex(ConductorError, "BLOCKED_REMOTE_CONNECTIVITY"):
            self.controller.create_attempt("GITLAB")

        gitlab_task = self.controller.db.query(
            "SELECT state,current_attempt FROM tasks WHERE task_id='GITLAB'"
        )[0]
        self.assertEqual(
            (gitlab_task["state"], gitlab_task["current_attempt"]),
            ("BLOCKED_REMOTE_CONNECTIVITY", 0),
        )
        self.assertEqual(self.controller.db.query("SELECT * FROM attempts WHERE task_id='GITLAB'"), [])
        github_packet = self.controller.create_attempt("GITHUB")
        self.assertEqual(github_packet["task_id"], "GITHUB")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_emergency_stop_blocks_dispatch(self, _health):
        self.controller.add_task(task_id="A", repository_id="example/forgecommand", objective="a", risk_class="LOW")
        self.controller.refresh_ready()
        self.controller.set_switch("emergency_stop", True)
        with self.assertRaises(ConductorError):
            self.controller.create_attempt("A")

    def test_shadow_blocks_remote_action(self):
        with self.assertRaises(PolicyBlocked):
            self.controller.remote_action("publish")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_dispatch_owns_one_worktree_branch_worker_and_lease(self, _health):
        receipt = self.dispatch()
        self.assertEqual(receipt["state"], "RUNNING")
        self.assertFalse(receipt["idempotent_replay"])
        self.assertEqual(len(self.controller.db.query("SELECT * FROM worktrees")), 1)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM branches")), 1)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM workers")), 1)
        self.assertEqual(len(self.controller.db.query("SELECT * FROM leases")), 1)
        replay = self.controller.dispatch_task("D")
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(replay["dispatch_id"], receipt["dispatch_id"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancellation_stops_worker_and_preserves_partial_work(self, _health):
        receipt = self.dispatch()
        worktree = Path(receipt["worktree_path"])
        (worktree / "partial.txt").write_text("useful partial work\n")
        closed = []
        self.controller.herdr.close_workspace = lambda workspace_id: closed.append(workspace_id) or {"result": {}}

        result = self.controller.cancel_task("D")

        self.assertEqual(closed, ["w1"])
        self.assertEqual(result["state"], "CANCELED")
        self.assertTrue(result["worktree_preserved"])
        self.assertIn("partial.txt", result["partial_state"]["status_porcelain"])
        self.assertTrue((worktree / "partial.txt").exists())
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "CANCELED")
        self.assertEqual(self.controller.db.query("SELECT state FROM workers")[0][0], "CANCELED")
        self.assertEqual(self.controller.db.query("SELECT state FROM worktrees")[0][0], "PRESERVED")
        self.assertEqual(self.controller.db.query("SELECT state FROM branches")[0][0], "PRESERVED")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "RELEASED")
        self.assertEqual(self.controller.db.query("SELECT status FROM attempts")[0][0], "CANCELED")
        event = self.controller.db.query(
            "SELECT details_json FROM audit_events WHERE event_type='CANCELLATION_COMPLETED'"
        )[0]
        self.assertIn("partial.txt", json.loads(event["details_json"])["partial_state"]["status_porcelain"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancellation_fails_closed_when_worker_stop_is_unconfirmed(self, _health):
        receipt = self.dispatch()
        self.controller.herdr.close_workspace = lambda *_: (_ for _ in ()).throw(RuntimeError("offline"))

        with self.assertRaisesRegex(ConductorError, "stop could not be confirmed"):
            self.controller.cancel_task("D")

        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "CANCEL_REQUESTED")
        self.assertEqual(self.controller.db.query("SELECT state FROM workers")[0][0], "RUNNING")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "ACTIVE")
        self.assertEqual(
            self.controller.db.query("SELECT event_type FROM audit_events ORDER BY audit_id DESC LIMIT 1")[0][0],
            "CANCELLATION_STOP_FAILED",
        )
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00',last_heartbeat='2000-01-01T00:00:00+00:00'"
            )
        self.assertEqual(self.controller.expire_stale_leases(), [])
        self.assertEqual(
            self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0][0],
            "ACTIVE",
        )
        self.controller.herdr.close_workspace = lambda *_: {"result": {}}
        result = self.controller.cancel_task("D")
        self.assertEqual(result["state"], "CANCELED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancellation_releases_only_supervisor_proven_failed_acp_run(self, _health):
        receipt = self.dispatch()
        runner_id = "runner-proven-failure"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                (receipt["worker_id"],),
            )
            connection.execute(
                "UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                (receipt["worktree_id"],),
            )
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,session_id,token_digest,started_at,
                   completed_at,evidence_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    runner_id, "D", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                    "c" * 64, "FAILED", 999999, "boot", "1", "session", "t" * 64, "now", "now",
                    json.dumps({"reason": "ACP request failed (-32602): invalid prompt", "runner_shutdown_proven": True}),
                ),
            )
        with patch("forgecommand.controller.process_absent", return_value=True):
            result = self.controller.cancel_task("D")
        self.assertEqual(result["state"], "CANCELED")
        runtime = self.controller.db.query("SELECT state,cancellation_evidence_json FROM runtime_runs WHERE runner_id=?", (runner_id,))[0]
        self.assertEqual(runtime["state"], "EXITED")
        self.assertEqual(
            json.loads(runtime["cancellation_evidence_json"])["cancellation"],
            "not_required_controller_failure_shutdown",
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancellation_keeps_failed_startup_capacity_when_orphan_is_unproven(self, _health):
        """A dead supervisor's generic startup reason cannot release a live child."""
        receipt = self.dispatch("orphan-startup")
        runner_id = "runner-orphan-startup"
        child = subprocess.Popen(["/bin/sleep", "30"], start_new_session=True)
        try:
            self.controller.herdr.health = lambda: {"healthy": True}
            self.controller.herdr.snapshot = lambda: HerdrSnapshot(
                version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
            )
            self.controller.refresh_capabilities()
            with self.controller.db.transaction() as connection:
                connection.execute(
                    """INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at)
                       VALUES(?,?,?,?,?,?,?)""",
                    ("claim-orphan-startup", PANE_ADAPTER_ID + ":local-primary", "orphan-startup", receipt["attempt_id"], 1, "ACTIVE", "now"),
                )
                connection.execute(
                    "UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                    (receipt["worker_id"],),
                )
                connection.execute(
                    "UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                    (receipt["worktree_id"],),
                )
                connection.execute(
                    """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                       configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,
                       completed_at,evidence_json)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        runner_id, "orphan-startup", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                        "c" * 64, "FAILED", 999999, "boot", "1", "t" * 64, "now", "now",
                        json.dumps({"reason": "ACP supervisor exited during startup"}),
                    ),
                )
            with patch("forgecommand.controller.process_absent", return_value=True):
                with self.assertRaisesRegex(ConductorError, "lacks authenticated cancellation evidence"):
                    self.controller.cancel_task("orphan-startup")
            self.assertIsNone(child.poll())
            self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='orphan-startup'")[0][0], "CANCEL_REQUESTED")
            self.assertEqual(self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0][0], "ACTIVE")
            self.assertEqual(len(self.controller.db.query(
                "SELECT * FROM capability_claims WHERE attempt_id=? AND state='ACTIVE'", (receipt["attempt_id"],),
            )), 1)
        finally:
            child.terminate()
            child.wait(timeout=5)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_reconciliation_and_expiry_keep_generic_failed_startup_capacity_protected(self, _health):
        """Shared ACP shutdown proof rejects a dead supervisor without child proof."""
        receipt = self.dispatch("orphan-startup-reconcile")
        runner_id = "runner-orphan-startup-reconcile"
        child = subprocess.Popen(["/bin/sleep", "30"], start_new_session=True)
        try:
            self.controller.herdr.health = lambda: {"healthy": True}
            self.controller.herdr.snapshot = lambda: HerdrSnapshot(
                version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
            )
            self.controller.refresh_capabilities()
            with self.controller.db.transaction() as connection:
                connection.execute(
                    """INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at)
                       VALUES(?,?,?,?,?,?,?)""",
                    ("claim-orphan-startup-reconcile", PANE_ADAPTER_ID + ":local-primary", "orphan-startup-reconcile", receipt["attempt_id"], 1, "ACTIVE", "now"),
                )
                connection.execute(
                    "UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                    (receipt["worker_id"],),
                )
                connection.execute(
                    "UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                    (receipt["worktree_id"],),
                )
                connection.execute(
                    """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                       configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,
                       completed_at,evidence_json)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        runner_id, "orphan-startup-reconcile", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                        "c" * 64, "FAILED", 999999, "boot", "1", "t" * 64, "now", "now",
                        json.dumps({"reason": "ACP supervisor exited during startup"}),
                    ),
                )
                connection.execute(
                    "UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00' WHERE lease_id=?",
                    (receipt["lease_id"],),
                )
            with patch("forgecommand.controller.process_identity", return_value=None), \
                 patch("forgecommand.controller.process_absent", return_value=True):
                reconciled = self.controller.reconcile_runtime()
                expired = self.controller.expire_stale_leases()
            self.assertIn(f"{receipt['worker_id']}:ACP_TERMINAL_STOP_UNPROVEN", reconciled["missing_workers"])
            self.assertEqual(expired, [])
            self.assertIsNone(child.poll())
            self.assertEqual(self.controller.db.query(
                "SELECT state FROM tasks WHERE task_id='orphan-startup-reconcile'"
            )[0][0], "RUNNING")
            self.assertEqual(self.controller.db.query(
                "SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],)
            )[0][0], "ACTIVE")
            self.assertEqual(self.controller.db.query(
                "SELECT state FROM capability_claims WHERE attempt_id=?", (receipt["attempt_id"],)
            )[0][0], "ACTIVE")
        finally:
            child.terminate()
            child.wait(timeout=5)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancellation_releases_exact_proven_prelaunch_spawn_failure(self, _health):
        """Only the controller's exact failed-Popen record is safe without a PID."""
        receipt = self.dispatch("prelaunch-failure")
        runner_id = "runner-prelaunch-failure"
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.refresh_capabilities()
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at)
                   VALUES(?,?,?,?,?,?,?)""",
                ("claim-prelaunch-failure", PANE_ADAPTER_ID + ":local-primary", "prelaunch-failure", receipt["attempt_id"], 1, "ACTIVE", "now"),
            )
            connection.execute(
                "UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                (receipt["worker_id"],),
            )
            connection.execute(
                "UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                (receipt["worktree_id"],),
            )
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,token_digest,started_at,completed_at,evidence_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    runner_id, "prelaunch-failure", receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1,
                    "c" * 64, "FAILED", "t" * 64, "now", "now",
                    json.dumps({"reason": "ACP supervisor did not start", "spawn_not_started": True}),
                ),
            )

        result = self.controller.cancel_task("prelaunch-failure")

        self.assertEqual(result["state"], TaskState.CANCELED)
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM runtime_runs WHERE runner_id=?", (runner_id,),
        )[0][0], "EXITED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],),
        )[0][0], "RELEASED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM capability_claims WHERE attempt_id=?", (receipt["attempt_id"],),
        )[0][0], "RELEASED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_and_expiry_release_exact_prelaunch_spawn_failure(self, _health):
        """A controller-recorded failed Popen does not pin capacity after restart."""
        evidence = {"reason": "ACP supervisor did not start", "spawn_not_started": True}
        reconciled_receipt = self.persist_no_pid_acp_failure(
            task_id="prelaunch-reconcile", runner_id="runner-prelaunch-reconcile", evidence=evidence,
        )

        reconciliation = self.controller.reconcile_runtime()

        self.assertEqual(reconciliation["missing_results"], [reconciled_receipt["worker_id"]])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (reconciled_receipt["lease_id"],),
        )[0][0], "RELEASED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM capability_claims WHERE attempt_id=?", (reconciled_receipt["attempt_id"],),
        )[0][0], "RELEASED")

        expired_receipt = self.persist_no_pid_acp_failure(
            task_id="prelaunch-expiry", runner_id="runner-prelaunch-expiry", evidence=evidence, expired=True,
        )

        self.assertEqual(self.controller.expire_stale_leases(), [expired_receipt["lease_id"]])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (expired_receipt["lease_id"],),
        )[0][0], "EXPIRED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM capability_claims WHERE attempt_id=?", (expired_receipt["attempt_id"],),
        )[0][0], "RELEASED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_keeps_unproven_no_pid_acp_failure_protected(self, _health):
        """A missing PID without the exact controller proof remains fail closed."""
        receipt = self.persist_no_pid_acp_failure(
            task_id="unproven-no-pid", runner_id="runner-unproven-no-pid",
            evidence={"reason": "unrecorded runtime failure"}, expired=True,
        )

        reconciliation = self.controller.reconcile_runtime()

        self.assertIn(f"{receipt['worker_id']}:ACP_TERMINAL_STOP_UNPROVEN", reconciliation["missing_workers"])
        self.assertEqual(self.controller.expire_stale_leases(), [])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],),
        )[0][0], "ACTIVE")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM capability_claims WHERE attempt_id=?", (receipt["attempt_id"],),
        )[0][0], "ACTIVE")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recover_reconciles_authenticated_failed_acp_runtime_once(self, _health):
        evidence = {
            "reason": "fixture setup could not create requested empty directory",
            "runner_shutdown_proven": True,
        }
        receipt = self.persist_authenticated_acp_failure(
            task_id="recover-proven-failed-acp", runner_id="runner-recover-proven-failed-acp",
            evidence=evidence,
        )
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            first = self.controller.recover()
            second = self.controller.recover()

        self.assertEqual(first["authenticated_failed_runtimes"], [receipt["worker_id"]])
        self.assertEqual(second["authenticated_failed_runtimes"], [])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id='recover-proven-failed-acp'"
        )[0][0], "STALLED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM workers WHERE worker_id=?", (receipt["worker_id"],)
        )[0][0], "MISSING_RESULT")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],)
        )[0][0], "RELEASED")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM capability_claims WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0][0], "RELEASED")
        self.assertEqual(self.controller.db.query(
            "SELECT status FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0][0], "MISSING_RESULT")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM worktrees WHERE worktree_id=?", (receipt["worktree_id"],)
        )[0][0], "PRESERVED")
        self.assertEqual(json.loads(self.controller.db.query(
            "SELECT evidence_json FROM runtime_runs WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0][0]), evidence)
        decisions = self.controller.db.query(
            "SELECT failure_class,action,status FROM retry_decisions WHERE attempt_id=?",
            (receipt["attempt_id"],),
        )
        self.assertEqual([tuple(item) for item in decisions], [("MISSING_RESULT", "RETRY", "PENDING")])
        self.assertEqual(self.controller.db.query(
            "SELECT COUNT(*) FROM audit_events WHERE attempt_id=? AND event_type='MISSING_RESULT'",
            (receipt["attempt_id"],),
        )[0][0], 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recover_keeps_unproven_failed_acp_runtime_protected(self, _health):
        receipt = self.persist_authenticated_acp_failure(
            task_id="recover-unproven-failed-acp", runner_id="runner-recover-unproven-failed-acp",
            evidence={"reason": "supervisor failure without authenticated shutdown"},
        )
        with patch("forgecommand.controller.process_identity", return_value=None), \
             patch("forgecommand.controller.process_absent", return_value=True):
            recovery = self.controller.recover()

        self.assertEqual(recovery["authenticated_failed_runtimes"], [])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id='recover-unproven-failed-acp'"
        )[0][0], "RUNNING")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],)
        )[0][0], "ACTIVE")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM capability_claims WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0][0], "ACTIVE")
        self.assertEqual(self.controller.db.query(
            "SELECT COUNT(*) FROM retry_decisions WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0][0], 0)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_resumes_requested_cancellation(self, _health):
        self.dispatch()
        self.controller.transition(
            "D", TaskState.CANCEL_REQUESTED, actor="human", reason="simulate controller interruption",
        )
        self.controller.herdr.close_workspace = lambda *_: {"result": {}}
        self.controller.herdr.list_agents = lambda: []

        recovery = self.controller.recover()

        self.assertEqual(recovery["cancellation_reconciled"][0]["state"], "CANCELED")
        self.assertEqual(recovery["cancellation_deferred"], [])
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "CANCELED")

    def test_queued_cancellation_is_immediate_and_idempotent(self):
        self.controller.add_task(
            task_id="Q", repository_id="example/forgecommand", objective="queued", risk_class="LOW",
        )
        result = self.controller.cancel_task("Q")
        self.assertEqual(result["state"], "CANCELED")
        self.assertFalse(result["worktree_preserved"])
        replay = self.controller.cancel_task("Q")
        self.assertTrue(replay["idempotent_replay"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_no_change_result_requires_verification_before_integration(self, _health):
        receipt = self.dispatch()
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.assertEqual(self.controller.ingest_result(path), "accepted")
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0][0], "RESULT_PENDING")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "RELEASED")
        result = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(result["outcome"], "READY_FOR_INTEGRATION")
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0][0], "READY_FOR_INTEGRATION")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_required_documentation_creates_blocking_job(self, _health):
        receipt = self.dispatch(documentation_policy="required")
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        result = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(result["outcome"], "DOCUMENTING")
        self.assertEqual(self.controller.db.query("SELECT status FROM documentation_jobs")[0][0], "QUEUED")

    def _verified_config_change(self, policy):
        receipt = self.dispatch(documentation_policy=policy)
        path, packet, _, _ = self.commit_candidate(receipt, "config/settings.py", "enabled = True\n")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        return receipt

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_auto_documentation_with_pane_runtime_still_documents(self, _health):
        receipt = self._verified_config_change("auto")
        result = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("DOCUMENTING", result["outcome"])
        self.assertIsNone(result["documentation_note"])
        self.assertEqual("QUEUED", self.controller.db.query("SELECT status FROM documentation_jobs")[0][0])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_auto_documentation_without_runtime_skips_with_note_and_audit(self, _health):
        receipt = self._verified_config_change("auto")
        self.controller.herdr = None
        result = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertIn(result["outcome"], {"AUTOMATED_REVIEW", "READY_FOR_INTEGRATION"})
        self.assertIn("Documentation may need updating", result["documentation_note"])
        self.assertNotIn("controller.json", result["documentation_note"])
        self.assertNotIn("legacy_pane_runtime", result["documentation_note"])
        row = self.controller.db.query("SELECT status,completed_at,impact FROM documentation_jobs")
        self.assertEqual(1, len(row))
        self.assertEqual("SKIPPED", row[0]["status"])
        self.assertTrue(row[0]["completed_at"])
        self.assertEqual(result["outcome"], self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],))[0][0])
        audit = self.controller.db.query("SELECT reason FROM audit_events WHERE event_type='DOCUMENTATION_SKIPPED'")
        self.assertEqual(1, len(audit))
        self.assertIn("Documentation may need updating", audit[0]["reason"])
        # replay: the same job id and evidence record nothing twice
        attempt = receipt["attempt_id"]
        task_row = self.controller.db.query("SELECT task_id FROM attempts WHERE attempt_id=?", (attempt,))[0]
        self.controller._record_documentation_skipped(task_row, attempt, row[0]["impact"], "again")
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM documentation_jobs")[0][0])
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type='DOCUMENTATION_SKIPPED'")[0][0])
        # the review card shows the note, and integration is not blocked by the skipped row
        from forgecommand import attention
        with self.controller.db.transaction(immediate=False) as connection:
            summary = attention.approval_summary(connection, self.controller.settings, receipt["task_id"])
        self.assertTrue(any("Documentation may need updating" in note for note in summary["notes"]))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_skipped_documentation_does_not_block_integration(self, _health):
        receipt = self._verified_config_change("auto")
        self.controller.herdr = None
        result = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("READY_FOR_INTEGRATION", result["outcome"])
        self.assertEqual("SIMULATED", self.controller.integrate_task("D")["outcome"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_required_documentation_is_unchanged_without_runtime(self, _health):
        receipt = self._verified_config_change("required")
        self.controller.herdr = None
        result = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("DOCUMENTING", result["outcome"])
        self.assertEqual("QUEUED", self.controller.db.query("SELECT status FROM documentation_jobs")[0][0])

    def _stranded_documenting(self):
        """A task left in DOCUMENTING with a QUEUED job, as an install from before the P8-01 skip would have it."""
        receipt = self._verified_config_change("auto")
        self.assertEqual("DOCUMENTING", self.controller.verify_attempt(receipt["attempt_id"])["outcome"])
        return receipt

    def _doc_state(self, receipt):
        return (self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],))[0][0],
                self.controller.db.query("SELECT status FROM documentation_jobs")[0][0])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_recover_moves_stranded_documenting_task_on_once(self, _health):
        receipt = self._stranded_documenting()
        self.controller.herdr = None
        result = self.controller.recover()
        self.assertEqual([receipt["task_id"]], result["stranded_documentation_skipped"])
        state, status = self._doc_state(receipt)
        self.assertIn(state, {"AUTOMATED_REVIEW", "READY_FOR_INTEGRATION"})
        self.assertEqual("SKIPPED", status)
        self.assertTrue(self.controller.db.query("SELECT completed_at FROM documentation_jobs")[0][0])
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type='DOCUMENTATION_SKIPPED'")[0][0])
        from forgecommand import attention
        with self.controller.db.transaction(immediate=False) as connection:
            summary = attention.approval_summary(connection, self.controller.settings, receipt["task_id"])
        self.assertTrue(any("Documentation may need updating" in note for note in summary["notes"]))
        self.assertEqual([], self.controller.recover()["stranded_documentation_skipped"])
        self.assertEqual((state, "SKIPPED"), self._doc_state(receipt))
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type='DOCUMENTATION_SKIPPED'")[0][0])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_recover_leaves_documenting_task_when_runtime_available(self, _health):
        receipt = self._stranded_documenting()
        self.assertEqual([], self.controller.recover()["stranded_documentation_skipped"])
        self.assertEqual(("DOCUMENTING", "QUEUED"), self._doc_state(receipt))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_maintenance_cycle_moves_stranded_documenting_task_on(self, _health):
        from forgecommand.service import run_maintenance_cycle
        receipt = self._stranded_documenting()
        # the cycle rebuilds the pane runtime from the saved settings, so state the "no runtime" fact at the seam instead
        with patch.object(self.controller, "_documentation_runtime_available", return_value=False):
            run_maintenance_cycle(self.controller)
        state, status = self._doc_state(receipt)
        self.assertNotEqual("DOCUMENTING", state)
        self.assertEqual("SKIPPED", status)
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type='DOCUMENTATION_SKIPPED'")[0][0])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_recover_finishes_skip_interrupted_before_the_task_moved(self, _health):
        receipt = self._stranded_documenting()
        with self.controller.db.transaction() as connection:   # a restart after the job was closed but before the task moved on
            connection.execute("UPDATE documentation_jobs SET status='SKIPPED'")
        self.assertEqual([receipt["task_id"]], self.controller.recover()["stranded_documentation_skipped"])
        self.assertNotEqual("DOCUMENTING", self._doc_state(receipt)[0])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p8_01_running_documentation_job_is_left_alone(self, _health):
        receipt = self._stranded_documenting()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE documentation_jobs SET status='RUNNING'")
        self.controller.herdr = None
        self.assertEqual([], self.controller.recover()["stranded_documentation_skipped"])
        self.assertEqual(("DOCUMENTING", "RUNNING"), self._doc_state(receipt))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_documentation_dispatch_reuses_original_worker_with_bounded_context(self, _health):
        receipt = self.dispatch(documentation_policy="required")
        path, packet, _, implementation_sha = self.commit_candidate(receipt, "feature.py", "enabled = True\n")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        job_id = self.controller.db.query("SELECT documentation_job_id FROM documentation_jobs")[0][0]
        prompts = []
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.prompt_agent = lambda pane, prompt: prompts.append((pane, prompt)) or {"result": {}}

        result = self.controller.dispatch_documentation(job_id)

        self.assertEqual(result["worker_pane_id"], "w1:p1")
        self.assertEqual(result["implementation_sha"], implementation_sha)
        self.assertEqual(self.controller.db.query("SELECT status FROM documentation_jobs")[0][0], "RUNNING")
        self.assertEqual(len(prompts), 1)
        self.assertEqual(prompts[0][0], "w1:p1")
        self.assertIn("Original task objective: edit", prompts[0][1])
        self.assertIn(f"Verified implementation commit: {implementation_sha}", prompts[0][1])
        self.assertIn("+enabled = True", prompts[0][1])
        self.assertIn('Relevant existing documentation paths: ["README.md"]', prompts[0][1])
        self.assertIn("Do not document planned, speculative, inferred, or unimplemented behavior", prompts[0][1])
        replay = self.controller.dispatch_documentation(job_id)
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(len(prompts), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_held_task_starts_no_documentation_worker_and_the_job_is_dispatched_after_the_release(self, _health):
        """FC-22.3 (D-064): a hold means no new worker starts for the task, documentation workers included.  The job stays QUEUED, nothing is recorded as a failure, and the same command dispatches it once released."""
        from forgecommand import task_holds
        from forgecommand.task_holds import TaskHeld
        receipt = self.dispatch(documentation_policy="required")
        path, packet, _, _sha = self.commit_candidate(receipt, "feature.py", "enabled = True\n")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        job_id = self.controller.db.query("SELECT documentation_job_id FROM documentation_jobs")[0][0]
        prompts = []
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.prompt_agent = lambda pane, prompt: prompts.append((pane, prompt)) or {"result": {}}
        task_holds.hold(self.controller, receipt["task_id"], reason="look first", actor="person")
        failures_before = self.controller.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type LIKE '%FAIL%'")[0][0]
        with self.assertRaisesRegex(TaskHeld, "held by a person, so no new step starts"):
            self.controller.dispatch_documentation(job_id)
        self.assertEqual([], prompts)
        self.assertEqual("QUEUED", self.controller.db.query("SELECT status FROM documentation_jobs")[0][0])
        self.assertEqual("DOCUMENTING", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],))[0][0])
        self.assertEqual(failures_before, self.controller.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type LIKE '%FAIL%'")[0][0])
        task_holds.release(self.controller, receipt["task_id"], actor="person")
        result = self.controller.dispatch_documentation(job_id)
        self.assertEqual("w1:p1", result["worker_pane_id"])
        self.assertEqual(1, len(prompts))
        self.assertEqual("RUNNING", self.controller.db.query("SELECT status FROM documentation_jobs")[0][0])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_documentation_dispatch_fails_closed_when_herdr_is_unavailable(self, _health):
        receipt = self.dispatch(documentation_policy="required")
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        job_id = self.controller.db.query("SELECT documentation_job_id FROM documentation_jobs")[0][0]
        self.controller.herdr.health = lambda: {"healthy": False}

        with self.assertRaisesRegex(ConductorError, "documentation dispatch refused"):
            self.controller.dispatch_documentation(job_id)

        self.assertEqual(self.controller.db.query("SELECT status FROM documentation_jobs")[0][0], "QUEUED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_dispatch_failure_preserves_worktree_for_recovery(self, _health):
        self.controller.add_task(task_id="F", repository_id="example/forgecommand", objective="edit", risk_class="LOW")
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {
            "result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}
        }
        def fail(*args, **kwargs):
            raise RuntimeError("injected start failure")
        self.controller.herdr.start_omp = fail
        with self.assertRaisesRegex(ConductorError, "partial state preserved"):
            self.controller.dispatch_task("F")
        task = self.controller.db.query("SELECT state FROM tasks WHERE task_id='F'")[0]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0][0])
        self.assertEqual(task["state"], "STALLED")
        self.assertTrue(worktree.exists())
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "RELEASED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_herdr_agent_name_respects_runtime_contract(self, _health):
        self.controller.add_task(
            task_id="VERY-LONG-TASK-NAME-THAT-EXCEEDS-HERDR-LIMIT", repository_id="example/forgecommand",
            objective="edit", risk_class="LOW",
        )
        self.controller.refresh_ready()
        names = []
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda pane, **kwargs: names.append(kwargs["name"])
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {}
        self.controller.dispatch_task("VERY-LONG-TASK-NAME-THAT-EXCEEDS-HERDR-LIMIT")
        self.assertLessEqual(len(names[0]), 32)
        self.assertRegex(names[0], r"^[a-z][a-z0-9_-]*$")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_no_change_integration_isolated_and_accepted(self, _health):
        receipt = self.dispatch()
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        main_before = subprocess.check_output(
            ["git", "-C", self.repo, "rev-parse", "main"], text=True,
        ).strip()
        result = self.controller.integrate_task("D")
        self.assertEqual(result["outcome"], "VERIFIED_NO_CHANGE")
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0][0], "ACCEPTED")
        presentation = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT'")
        self.assertEqual(1, len(presentation))
        self.assertEqual("COMPLETED_NO_CHANGE", json.loads(presentation[0]["details_json"])["condition"])
        self.assertEqual(
            subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip(),
            main_before,
        )
        self.assertTrue(Path(result["worktree_path"]).exists())
        self.assertTrue(self.controller.integrate_task("D")["idempotent_replay"])
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) AS count FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT'")[0]["count"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_no_change_empty_worker_sha_uses_only_controller_verified_base_for_integration(self, _health):
        receipt = self.dispatch()
        path, packet = self.result_packet(receipt)
        packet["result_commit_sha"] = ""
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        attempt = self.controller.db.query(
            "SELECT result_commit_sha,result_packet_json,verification_json FROM attempts WHERE attempt_id=?",
            (receipt["attempt_id"],),
        )[0]
        self.assertEqual(attempt["result_commit_sha"], "")
        self.assertEqual(json.loads(attempt["result_packet_json"])["result_commit_sha"], "")
        self.assertEqual(json.loads(attempt["verification_json"])["candidate_sha"], packet["base_sha"])
        main_before = subprocess.check_output(
            ["git", "-C", self.repo, "rev-parse", "main"], text=True,
        ).strip()
        result = self.controller.integrate_task("D")
        self.assertEqual(result["outcome"], "VERIFIED_NO_CHANGE")
        self.assertEqual(result["integration_sha"], packet["base_sha"])
        self.assertEqual(
            self.controller.db.query(
                "SELECT candidate_sha FROM integration_jobs WHERE integration_job_id=?",
                (result["integration_job_id"],),
            )[0]["candidate_sha"],
            packet["base_sha"],
        )
        self.assertEqual(
            subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip(),
            main_before,
        )
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0][0], "ACCEPTED")
        self.assertTrue(self.controller.integrate_task("D")["idempotent_replay"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_changed_candidate_is_simulated_without_mutating_main(self, _health):
        receipt = self.dispatch()
        path, packet, _, candidate_sha = self.commit_candidate(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        main_before = subprocess.check_output(
            ["git", "-C", self.repo, "rev-parse", "main"], text=True,
        ).strip()
        result = self.controller.integrate_task("D")
        self.assertEqual(result["outcome"], "SIMULATED")
        self.assertEqual(result["integration_sha"], candidate_sha)
        self.assertEqual(
            self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0][0],
            "HUMAN_APPROVAL_REQUIRED",
        )
        self.assertEqual(
            subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip(),
            main_before,
        )

    @patch("forgecommand.verification.check_argv_factory", passthrough_check_argv)
    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_compileall_checks_leave_candidate_and_integration_worktrees_without_bytecode(self, _health):
        check = "python3 -m compileall -q checked.py"
        receipt = self.dispatch(
            "private-check-cache", documentation_policy="none", allowed_write_scope=["checked.py"],
            required_checks=[check],
        )
        path, packet, candidate_worktree, _ = self.commit_candidate(
            receipt, "checked.py", "VALUE = 'checked'\n",
        )
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)

        verification = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(verification["outcome"], "READY_FOR_INTEGRATION")
        self.assertEqual(verification["checks"], [{"command": check, "passed": True, "returncode": 0}])
        self.assertFalse((candidate_worktree / "__pycache__").exists())

        integration = self.controller.integrate_task("private-check-cache")
        integration_worktree = Path(integration["worktree_path"])
        self.assertEqual(integration["outcome"], "SIMULATED")
        self.assertEqual(integration["checks"], [{"command": check, "passed": True, "returncode": 0}])
        self.assertFalse((integration_worktree / "__pycache__").exists())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_write_scope_violation_is_classified_without_message_matching(self, _health):
        receipt = self.dispatch(allowed_write_scope=["src/**"])
        path, packet, _, _ = self.commit_candidate(receipt, "outside.txt")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)

        result = self.controller.verify_attempt(receipt["attempt_id"])

        self.assertEqual(result["outcome"], "REWORK")
        decision = self.controller.db.query(
            "SELECT failure_class,action,status FROM retry_decisions"
        )[0]
        self.assertEqual(
            (decision["failure_class"], decision["action"], decision["status"]),
            ("WRITE_SCOPE_VIOLATION", "APPROVAL_REQUIRED", "WAITING_APPROVAL"),
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_stale_candidate_is_merged_and_reverified_in_isolation(self, _health):
        receipt = self.dispatch()
        path, packet, _, _ = self.commit_candidate(receipt, "candidate.txt")
        (self.repo / "main-only.txt").write_text("main\n")
        subprocess.run(["git", "-C", self.repo, "add", "main-only.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "advance main"], check=True)
        main_head = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip()
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        result = self.controller.integrate_task("D")
        integration = Path(result["worktree_path"])
        self.assertTrue(result["stale_base"])
        self.assertTrue((integration / "candidate.txt").exists())
        self.assertTrue((integration / "main-only.txt").exists())
        self.assertEqual(subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip(), main_head)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_documentation_candidate_must_pass_link_and_scope_checks(self, _health):
        receipt = self.dispatch(documentation_policy="required")
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0][0])
        (worktree / "README.md").write_text("Documented behavior.\n")
        subprocess.run(["git", "-C", worktree, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-qm", "docs"], check=True)
        docs_sha = subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip()
        job_id = self.controller.db.query("SELECT documentation_job_id FROM documentation_jobs")[0][0]
        result = self.controller.verify_documentation(job_id, docs_sha)
        self.assertEqual(result["outcome"], "READY_FOR_INTEGRATION")
        self.assertEqual(self.controller.db.query("SELECT status FROM documentation_jobs")[0][0], "VERIFIED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_repository_integration_writer_is_serialized(self, _health):
        receipt = self.dispatch()
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        second = self.dispatch(task_id="E")
        second_path, second_packet = self.result_packet(second)
        atomic_write_json(second_path, second_packet)
        self.controller.ingest_result(second_path)
        self.controller.verify_attempt(second["attempt_id"])
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO integration_jobs
                   (integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,status,created_at)
                   VALUES('busy','example/forgecommand','D',?,?,?,'RUNNING','now')""",
                (receipt["attempt_id"], packet["base_sha"], packet["base_sha"]),
            )
        with self.assertRaisesRegex(ConductorError, "integration writer is busy"):
            self.controller.integrate_task("E")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_textual_conflict_preserves_integration_worktree_for_rework(self, _health):
        receipt = self.dispatch()
        path, packet, _, _ = self.commit_candidate(receipt, "README.md", "candidate\n")
        (self.repo / "README.md").write_text("main\n")
        subprocess.run(["git", "-C", self.repo, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "conflicting main"], check=True)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        result = self.controller.integrate_task("D")
        self.assertEqual(result["outcome"], "REWORK")
        job = self.controller.db.query("SELECT status,worktree_path FROM integration_jobs")[0]
        self.assertEqual(job["status"], "FAILED")
        self.assertTrue(Path(job["worktree_path"]).exists())
        self.assertIn("<<<<<<<", (Path(job["worktree_path"]) / "README.md").read_text())
        decision = self.controller.db.query(
            "SELECT failure_class,action,status FROM retry_decisions"
        )[0]
        self.assertEqual(
            (decision["failure_class"], decision["action"], decision["status"]),
            ("MERGE_CONFLICT", "APPROVAL_REQUIRED", "WAITING_APPROVAL"),
        )

    def verified_candidate(self, task_id, relative, content):
        receipt = self.dispatch(task_id=task_id)
        path, packet, _, sha = self.commit_candidate(receipt, relative, content)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        return receipt, sha

    def task_state(self, task_id):
        return self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p7_02_rejected_change_redone_integrates_its_own_candidate_and_does_not_starve_the_repository(self, _health):
        first, first_sha = self.verified_candidate("D", "one.txt", "one\n")
        self.assertEqual("SIMULATED", self.controller.integrate_task("D")["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state("D"))
        self.controller.review_task("D", "reject", "redo it")      # (queues the second attempt itself: HO-WEB-15; a retry is no longer needed)
        self.assertEqual("QUEUED", self.task_state("D"))
        self.controller.refresh_ready()
        second = self.controller.dispatch_task("D")
        self.assertNotEqual(first["attempt_id"], second["attempt_id"])
        path, packet, _, second_sha = self.commit_candidate(second, "two.txt", "two\n")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(second["attempt_id"])
        self.assertEqual("READY_FOR_INTEGRATION", self.task_state("D"))
        self.verified_candidate("E", "other.txt", "other\n")
        outcome = self.controller.integrate_task("D")
        self.assertFalse(outcome.get("idempotent_replay"))
        self.assertEqual("SIMULATED", outcome["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state("D"))
        jobs = {row["attempt_id"]: row["candidate_sha"] for row in self.controller.db.query("SELECT attempt_id,candidate_sha FROM integration_jobs WHERE task_id='D'")}
        self.assertEqual({first["attempt_id"]: first_sha, second["attempt_id"]: second_sha}, jobs)
        # the repository is not held: the other task integrates on the next pass
        self.controller.integrate_ready()
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state("E"))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p7_02_same_attempt_replay_stays_idempotent(self, _health):
        self.verified_candidate("D", "one.txt", "one\n")
        first = self.controller.integrate_task("D")
        again = self.controller.integrate_task("D")
        self.assertTrue(again["idempotent_replay"])
        self.assertEqual(first["integration_job_id"], again["integration_job_id"])
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM integration_jobs")))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p7_02_same_attempt_handed_back_by_approval_integrates_under_a_new_job_id(self, _health):
        self.verified_candidate("D", "one.txt", "one\n")
        first = self.controller.integrate_task("D")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='READY_FOR_INTEGRATION' WHERE task_id='D'")
        outcome = self.controller.integrate_task("D")
        self.assertFalse(outcome.get("idempotent_replay"))
        self.assertNotEqual(first["integration_job_id"], outcome["integration_job_id"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state("D"))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p7_04_controller_fault_returns_the_task_without_spending_an_attempt_and_repeats_alert(self, _health):
        receipt, _sha = self.verified_candidate("D", "one.txt", "one\n")
        for count in (1, 2):
            with patch.object(self.controller.git, "create_worktree", side_effect=OSError("disk gone")):
                outcome = self.controller.integrate_task("D")
            self.assertEqual("READY_FOR_INTEGRATION", outcome["outcome"])
            self.assertTrue(outcome["controller_fault"])
            self.assertFalse(outcome["alert"])
            self.assertEqual("READY_FOR_INTEGRATION", self.task_state("D"))
            self.assertEqual(count, len(self.controller.db.query("SELECT 1 FROM integration_jobs WHERE status='FAILED'")))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM retry_decisions"))
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM attempts")))
        with patch.object(self.controller.git, "create_worktree", side_effect=OSError("disk gone")):
            outcome = self.controller.integrate_task("D")
        self.assertTrue(outcome["alert"])
        self.assertEqual("READY_FOR_INTEGRATION", self.task_state("D"))
        alerts = self.controller.db.query("SELECT reason FROM audit_events WHERE event_type='INTEGRATION_FAILED' AND details_json LIKE '%\"alert\": true%'")
        self.assertEqual(1, len(alerts))
        self.assertIn("forgecommand integrate D", alerts[0]["reason"])
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM audit_events WHERE details_json LIKE '%\"BLOCKED\"%' AND task_id='D'")))
        # the repository slot is not held by the faulting task: a second task in the same repository proceeds
        self.verified_candidate("E", "other.txt", "other\n")
        self.controller.integrate_ready()
        self.assertEqual("READY_FOR_INTEGRATION", self.task_state("D"))
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state("E"))
        self.assertEqual(3, len(self.controller.db.query("SELECT 1 FROM integration_jobs WHERE task_id='D'")))
        # a person's direct retry still runs and a success ends the streak
        self.assertEqual("SIMULATED", self.controller.integrate_task("D")["outcome"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p7_04_a_controller_fault_then_success_integrates_the_same_attempt(self, _health):
        self.verified_candidate("D", "one.txt", "one\n")
        with patch.object(self.controller.git, "create_worktree", side_effect=OSError("disk gone")):
            self.controller.integrate_task("D")
        outcome = self.controller.integrate_task("D")
        self.assertEqual("SIMULATED", outcome["outcome"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_p7_04_a_failed_check_still_goes_to_rework(self, _health):
        receipt = self.dispatch(required_checks=["true"])
        path, packet, _, _ = self.commit_candidate(receipt, "one.txt", "one\n")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        from forgecommand.verification import CheckResult
        failing = [CheckResult(command="true", passed=False, returncode=1, output="")]
        with patch("forgecommand.integration.run_checks", return_value=failing):
            outcome = self.controller.integrate_task("D")
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertEqual("REWORK", self.task_state("D"))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_public_candidate_with_seeded_secret_is_policy_blocked(self, _health):
        repository_id = "example/forgecommand"
        self.controller.registry.repositories[repository_id] = replace(
            self.controller.registry.repositories[repository_id], visibility="public"
        )
        receipt = self.dispatch()
        path, packet, _, _ = self.commit_candidate(
            receipt, "feature.txt", "token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n",
        )
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        result = self.controller.integrate_task("D")
        self.assertEqual(result["outcome"], "POLICY_BLOCKED")
        self.assertIn("github-token", result["reason"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_broken_relative_documentation_link_requires_rework(self, _health):
        receipt = self.dispatch(documentation_policy="required")
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0][0])
        (worktree / "README.md").write_text("[missing](docs/missing.md)\n")
        subprocess.run(["git", "-C", worktree, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-qm", "broken docs"], check=True)
        docs_sha = subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip()
        job_id = self.controller.db.query("SELECT documentation_job_id FROM documentation_jobs")[0][0]
        result = self.controller.verify_documentation(job_id, docs_sha)
        self.assertEqual(result["outcome"], "REWORK")
        self.assertIn("broken documentation link", result["reason"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_resumes_a_durably_claimed_integration(self, _health):
        receipt = self.dispatch()
        path, packet, _, candidate_sha = self.commit_candidate(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        attempt = self.controller.db.query(
            "SELECT attempt_number,base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]
        branch = self.controller.git.integration_branch_name(
            "example/forgecommand", "D", attempt["attempt_number"],
        )
        worktree = self.controller.settings.integration_dir / "example-forgecommand" / "D" / "attempt-1"
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO integration_jobs
                   (integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,
                    status,created_at,branch_name,worktree_path)
                   VALUES(?,?,?,?,?,?,'RUNNING','now',?,?)""",
                (
                    f"integration-{receipt['attempt_id']}", "example/forgecommand", "D",
                    receipt["attempt_id"], candidate_sha, attempt["base_sha"], branch, str(worktree),
                ),
            )
            connection.execute("UPDATE tasks SET state='INTEGRATING' WHERE task_id='D'")
        self.controller.herdr.list_agents = lambda: []
        recovery = self.controller.recover()
        self.assertEqual(recovery["integration_reconciled"][0]["outcome"], "SIMULATED")
        self.assertEqual(self.controller.db.query("SELECT status FROM integration_jobs")[0][0], "SIMULATED")
        self.assertEqual(
            self.controller.db.query("SELECT state FROM tasks WHERE task_id='D'")[0][0],
            "HUMAN_APPROVAL_REQUIRED",
        )

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_resumes_a_pre_rebrand_integration_branch_name(self, _health):
        """READ_COMPATIBILITY: a stored legacy ``herdr-integration/`` ref is resumed exactly as persisted."""
        receipt = self.dispatch()
        path, packet, _, candidate_sha = self.commit_candidate(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        attempt = self.controller.db.query(
            "SELECT attempt_number,base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0]
        new_name = self.controller.git.integration_branch_name("example/forgecommand", "D", attempt["attempt_number"])
        self.assertTrue(new_name.startswith("forgecommand-integration/"))
        legacy = "herdr-integration/example-user-example-forgecommand/D/attempt-1"
        worktree = self.controller.settings.integration_dir / "example-user-example-forgecommand" / "D" / "attempt-1"
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO integration_jobs
                   (integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,
                    status,created_at,branch_name,worktree_path)
                   VALUES(?,?,?,?,?,?,'RUNNING','now',?,?)""",
                (f"integration-{receipt['attempt_id']}", "example/forgecommand", "D",
                 receipt["attempt_id"], candidate_sha, attempt["base_sha"], legacy, str(worktree)),
            )
            connection.execute("UPDATE tasks SET state='INTEGRATING' WHERE task_id='D'")
        self.controller.herdr.list_agents = lambda: []
        recovery = self.controller.recover()
        self.assertEqual(recovery["integration_reconciled"][0]["outcome"], "SIMULATED")
        row = self.controller.db.query("SELECT branch_name,status FROM integration_jobs")[0]
        self.assertEqual((row["branch_name"], row["status"]), (legacy, "SIMULATED"))
        refs = subprocess.check_output(["git", "-C", self.repo, "branch", "--list", "*integration*"], text=True)
        self.assertIn(legacy, refs)
        self.assertNotIn("forgecommand-integration", refs)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_emergency_stop_blocks_integration_and_recovery_resume(self, _health):
        receipt = self.dispatch()
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        self.controller.set_switch("emergency_stop", True)
        with self.assertRaisesRegex(ConductorError, "persistent controller switch"):
            self.controller.integrate_task("D")
        self.assertEqual(self.controller.integrate_ready(), [])
        self.assertEqual(self.controller.db.query("SELECT * FROM integration_jobs"), [])
        branch = self.controller.git.integration_branch_name("example/forgecommand", "D", 1)
        worktree = self.controller.settings.integration_dir / "example-forgecommand" / "D" / "attempt-1"
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO integration_jobs
                   (integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,
                    status,created_at,branch_name,worktree_path)
                   VALUES(?,?,?,?,?,?,'RUNNING','now',?,?)""",
                (
                    f"integration-{receipt['attempt_id']}", "example/forgecommand", "D",
                    receipt["attempt_id"], packet["base_sha"], packet["base_sha"], branch, str(worktree),
                ),
            )
            connection.execute("UPDATE tasks SET state='INTEGRATING' WHERE task_id='D'")
        self.controller.herdr.list_agents = lambda: []
        recovery = self.controller.recover()
        self.assertEqual(recovery["integration_deferred"], ["D"])
        self.assertEqual(recovery["integration_reconciled"], [])
        self.assertFalse(worktree.exists())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_lost_heartbeat_stalls_owned_state_and_preserves_worktree(self, _health):
        receipt = self.dispatch()
        self._seed_active_claim(receipt)
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00',last_heartbeat='2000-01-01T00:00:00+00:00'"
            )
        # Proof case: a fresh Herdr snapshot no longer lists the worker pane.
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        result = self.controller.reconcile_runtime()
        self.assertEqual(result["expired_leases"], [receipt["lease_id"]])
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "STALLED")
        self.assertEqual(self.controller.db.query("SELECT state FROM workers")[0][0], "STALLED")
        self.assertEqual(self.controller.db.query("SELECT state FROM worktrees")[0][0], "PRESERVED")
        self.assertEqual(self.controller.db.query("SELECT status FROM attempts")[0][0], "LEASE_EXPIRED")
        self.assertEqual(self.controller.db.query("SELECT state FROM capability_claims")[0][0], "RELEASED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_stall_and_retry_decision_commit_atomically(self, _health):
        receipt = self.dispatch(task_id="ATOMIC")
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00'")
        with patch.object(Controller, "_record_failure_in_transaction", side_effect=RuntimeError("crash before decision")):
            # FR-01: a row-level crash is isolated (logged and audited once) instead of escaping the maintenance
            # pass; the atomicity guarantee below is unchanged.
            self.assertEqual([], self.controller.expire_stale_leases())
        faults = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='CONTROLLER_PHASE_FAULT'")
        self.assertEqual(["expire_stale_leases.row"], [json.loads(row["details_json"])["phase"] for row in faults])
        # The stall rolled back with the missing decision: nothing is half-recorded.
        self.assertEqual("RUNNING", self.controller.db.query("SELECT state FROM tasks")[0][0])
        self.assertEqual("ACTIVE", self.controller.db.query("SELECT state FROM leases WHERE lease_id=?", (receipt["lease_id"],))[0][0])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM retry_decisions"))
        self.assertEqual([receipt["lease_id"]], self.controller.expire_stale_leases())
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM retry_decisions")))

    def _seed_active_claim(self, receipt):
        """Give the legacy herdr-tui dispatch the ACTIVE capacity claim a claimed dispatch holds."""
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.controller.refresh_capabilities()
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (f"claim-{receipt['attempt_id']}", PANE_ADAPTER_ID + ":local-primary", "D", receipt["attempt_id"], 1, "ACTIVE", "now"),
            )

    def _expire_tui_lease(self, receipt):
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00',last_heartbeat='2000-01-01T00:00:00+00:00'"
            )

    def _assert_capacity_held(self, receipt, proof_code):
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "ACTIVE")
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "RUNNING")
        self.assertEqual(self.controller.db.query("SELECT state FROM capability_claims")[0][0], "ACTIVE")
        self.assertEqual(self.controller.db.query("SELECT state FROM worktrees")[0][0], "ACTIVE")
        events = self.controller.db.query(
            "SELECT details_json FROM audit_events WHERE event_type='CAPACITY_RELEASE_WITHHELD' AND attempt_id=?",
            (receipt["attempt_id"],),
        )
        self.assertEqual(1, len(events))
        self.assertEqual(proof_code, json.loads(events[0][0])["proof_code"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM retry_decisions"))

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_expired_herdr_lease_without_snapshot_proof_keeps_capacity_active(self, _health):
        receipt = self.dispatch()
        self._seed_active_claim(receipt)
        self._expire_tui_lease(receipt)
        self.controller.herdr.snapshot = lambda: (_ for _ in ()).throw(RuntimeError("offline"))
        result = self.controller.reconcile_runtime()
        self.assertEqual(result["expired_leases"], [])
        self.assertIn("HERDR_UNAVAILABLE", result["missing_workers"])
        self._assert_capacity_held(receipt, "RUNTIME_SNAPSHOT_UNAVAILABLE")
        # A repeated pass neither releases nor repeats the durable record.
        self.assertEqual(self.controller.expire_stale_leases(), [])
        self._assert_capacity_held(receipt, "RUNTIME_SNAPSHOT_UNAVAILABLE")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_expired_herdr_lease_with_pane_still_listed_keeps_capacity_active(self, _health):
        receipt = self.dispatch()
        self._seed_active_claim(receipt)
        self._expire_tui_lease(receipt)
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=({"pane_id": "w1:p1"},), agents=(),
        )
        self.assertEqual(self.controller.expire_stale_leases(), [])
        self._assert_capacity_held(receipt, "WORKER_PANE_STILL_PRESENT")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_expired_herdr_lease_with_unrecorded_pane_keeps_capacity_active(self, _health):
        receipt = self.dispatch()
        self._seed_active_claim(receipt)
        self._expire_tui_lease(receipt)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET herdr_pane_id=NULL")
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        self.assertEqual(self.controller.expire_stale_leases(), [])
        self._assert_capacity_held(receipt, "WORKER_PANE_IDENTITY_UNRECORDED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_latest_expired_attempt_result_is_recovered_before_retry(self, _health):
        receipt = self.dispatch(task_id="LATE")
        path, packet, _, sha = self.commit_candidate(receipt)
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00',"
                "last_heartbeat='2000-01-01T00:00:00+00:00'"
            )
        self.assertEqual(self.controller.expire_stale_leases(), [receipt["lease_id"]])
        atomic_write_json(path, packet)
        self.controller.herdr.list_agents = lambda: []

        recovery = self.controller.recover()

        self.assertEqual(recovery["recovered_results"], [receipt["attempt_id"]])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id='LATE'"
        )[0][0], "READY_FOR_INTEGRATION")
        self.assertEqual(self.controller.db.query(
            "SELECT result_commit_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
        )[0][0], sha)
        self.assertEqual(self.controller.db.query(
            "SELECT event_type FROM audit_events WHERE attempt_id=? "
            "AND event_type='LATE_RESULT_RECOVERED'", (receipt["attempt_id"],)
        )[0][0], "LATE_RESULT_RECOVERED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_recovery_ingests_result_before_expiring_lease(self, _health):
        receipt = self.dispatch()
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00'")
        self.controller.herdr.list_agents = lambda: []
        recovery = self.controller.recover()
        self.assertEqual(recovery["recovered_results"], [receipt["attempt_id"]])
        self.assertEqual(recovery["expired_leases"], [])
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "READY_FOR_INTEGRATION")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "RELEASED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_runtime_done_without_result_stalls_attempt(self, _health):
        receipt = self.dispatch()
        self._seed_active_claim(receipt)
        done = HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(),
            agents=({"pane_id": "w1:p1", "agent_status": "done"},),
        )
        gone = HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=())
        # The pane reported ``done`` and is absent from the fresh proof snapshot.
        snapshots = iter((done, gone))
        self.controller.herdr.snapshot = lambda: next(snapshots)
        result = self.controller.reconcile_runtime()
        self.assertEqual(result["missing_results"], [receipt["worker_id"]])
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "STALLED")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "RELEASED")
        self.assertEqual(self.controller.db.query("SELECT status FROM attempts")[0][0], "MISSING_RESULT")
        self.assertEqual(self.controller.db.query("SELECT state FROM capability_claims")[0][0], "RELEASED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_runtime_done_with_pane_still_present_keeps_capacity_visible(self, _health):
        receipt = self.dispatch()
        self._seed_active_claim(receipt)
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=({"pane_id": "w1:p1"},),
            agents=({"pane_id": "w1:p1", "agent_status": "done"},),
        )
        result = self.controller.reconcile_runtime()
        self.assertEqual(result["missing_results"], [])
        self.assertIn(f"{receipt['worker_id']}:DONE_PANE_NOT_PROVEN_GONE", result["missing_workers"])
        self._assert_capacity_held(receipt, "WORKER_PANE_STILL_PRESENT")
        self.assertEqual(self.controller.db.query("SELECT status FROM attempts")[0][0], "RUNNING")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_live_acp_reconciliation_uses_canonical_heartbeat_activities(self, _health):
        """A healthy ACP runner must not invent a new lease activity enum."""
        receipt = self.dispatch(task_id="ACP-HEARTBEAT")
        runner_id = "runner-acp-heartbeat"
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                (receipt["worker_id"],),
            )
            connection.execute(
                "UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                (receipt["worktree_id"],),
            )
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,
                   protocol_version,configuration_digest,state,pid,boot_id,process_start_ticks,
                   control_socket_path,token_digest,session_id,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    runner_id, "ACP-HEARTBEAT", receipt["attempt_id"], receipt["dispatch_id"],
                    "omp-acp", 1, "c" * 64, "RUNNING", os.getpid(), "boot", "1",
                    str(self.root / "control.sock"), "t" * 64, "session", "now",
                ),
            )
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(
            version="0.9.0", protocol=22, workspaces=(), panes=(), agents=(),
        )
        with patch("forgecommand.controller.process_matches", return_value=True), \
             patch.object(self.controller, "_load_acp_runner_token", return_value=b"token"), \
             patch("forgecommand.controller.ACPProcessRunner.request_control", return_value={"status": "RUNNING"}):
            running = self.controller.reconcile_runtime()
            with self.controller.db.transaction() as connection:
                connection.execute(
                    "UPDATE tasks SET state=? WHERE task_id='ACP-HEARTBEAT'",
                    (TaskState.RESULT_PENDING,),
                )
            with patch("forgecommand.controller.process_identity", return_value=object()), \
                 patch("forgecommand.controller.process_absent", return_value=False):
                pending = self.controller.reconcile_runtime()

        self.assertEqual(running["heartbeats"], [receipt["worker_id"]])
        self.assertEqual(pending["heartbeats"], [receipt["worker_id"]])
        activities = [row["activity"] for row in self.controller.db.query(
            "SELECT activity FROM heartbeats WHERE lease_id=? ORDER BY heartbeat_id",
            (receipt["lease_id"],),
        )]
        self.assertEqual(activities, ["thinking", "idle"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_malformed_result_is_rejected_without_crashing_reconciliation(self, _health):
        receipt = self.dispatch()
        path = Path(self.controller.db.query("SELECT result_path FROM attempts")[0][0])
        atomic_write_json(path, {"invalid": True})
        self.controller.herdr.snapshot = lambda: (_ for _ in ()).throw(RuntimeError("offline"))
        result = self.controller.reconcile_runtime()
        self.assertEqual(result["rejected_results"], [receipt["attempt_id"]])
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "REWORK")
        self.assertEqual(self.controller.db.query("SELECT state FROM leases")[0][0], "RELEASED")
        self.assertEqual(self.controller.db.query("SELECT status FROM attempts")[0][0], "RESULT_REJECTED")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_result_ingest_rejects_branch_name_and_head_candidates(self, _health):
        for index, movable in enumerate(("main", "HEAD", "agent/D/attempt-1", "abc1234", "A" * 40)):
            receipt = self.dispatch(task_id=f"movable-{index}")
            path, packet = self.result_packet(receipt, status="SUCCESS")
            packet["result_commit_sha"] = movable
            atomic_write_json(path, packet)
            with self.assertRaisesRegex(ConductorError, "full lowercase hexadecimal commit SHA"):
                self.controller.ingest_result(path)
            self.assertIsNone(self.controller.db.query(
                "SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],)
            )[0][0])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_documentation_verification_rejects_movable_candidate_names(self, _health):
        receipt = self.dispatch(documentation_policy="required")
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        job_id = self.controller.db.query("SELECT documentation_job_id FROM documentation_jobs")[0][0]
        for movable in ("HEAD", "main", "abc1234"):
            with self.assertRaisesRegex(ConductorError, "full lowercase hexadecimal commit SHA"):
                self.controller.verify_documentation(job_id, movable)
        self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "DOCUMENTING")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_integration_merges_exactly_the_verified_sha_even_if_branch_moves(self, _health):
        receipt = self.dispatch()
        path, packet, worktree, candidate_sha = self.commit_candidate(receipt, "candidate.txt")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        # A worker-controlled branch moves after verification with unverified content.
        (worktree / "unverified.txt").write_text("not verified\n")
        subprocess.run(["git", "-C", worktree, "add", "unverified.txt"], check=True)
        subprocess.run(["git", "-C", worktree, "commit", "-qm", "moved"], check=True)
        result = self.controller.integrate_task("D")
        self.assertEqual(result["outcome"], "SIMULATED")
        self.assertEqual(result["integration_sha"], candidate_sha)
        self.assertFalse((Path(result["worktree_path"]) / "unverified.txt").exists())

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_integration_refuses_stored_candidate_that_disagrees_with_verified_sha(self, _health):
        receipt = self.dispatch()
        path, packet, _, _ = self.commit_candidate(receipt, "candidate.txt")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        for stored in ("main", "HEAD", "b" * 40):
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE attempts SET result_commit_sha=? WHERE attempt_id=?", (stored, receipt["attempt_id"]))
            with self.assertRaises(ConductorError):
                self.controller.integrate_task("D")
            self.assertEqual(self.controller.db.query("SELECT state FROM tasks")[0][0], "READY_FOR_INTEGRATION")
            self.assertEqual(self.controller.db.query("SELECT COUNT(*) FROM integration_jobs")[0][0], 0)


if __name__ == "__main__":
    unittest.main()
