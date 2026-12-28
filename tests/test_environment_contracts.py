import tests  # noqa: F401  (defaults FORGECOMMAND_OUTPUT=json: these tests parse CLI stdout)
import copy
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

from forgecommand.environment_contracts import (
    ASSISTANT_POLICY_DIGEST,
    ASSISTANT_PACK_DIGEST,
    ASSISTANT_SCORER_DIGEST,
    ASSISTANT_FIXTURE_EXECUTOR_DIGEST,
    ASSISTANT_HARNESS_DIGEST,
    EnvironmentSpec,
    FleetManifest,
    ManualPublicationRecord,
    QualificationEvent,
    QualificationRecord,
    inspect_filesystem,
    legacy_repository_environment,
    payload_sha256,
    qualification_availability,
    validate_qualification_binding,
    _schema_path,
    validate_contract,
    canonical_json_bytes,
    derive_publication_receipt,
    safe_git_ref,
)
from forgecommand.build_identity import controller_build
from forgecommand.errors import ConfigurationError
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.omp import LEGACY_ALIASES, RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.cli import build_parser, main


SHA = "a" * 40
DIGEST = "b" * 64


def envelope(object_id, payload):
    return {"schema_version": "1.0", "object_id": object_id, "payload": payload,
            "payload_sha256": payload_sha256(payload)}


def environment_body():
    payload = {
        "environment_id": "env-one",
        "policy": {"policy_id": "policy-one", "policy_digest": DIGEST, "ordering": "TOPOLOGICAL"},
        "repositories": [{"member_id": "repo-one", "repository_id": "owner/repo-one", "base_sha": SHA,
                            "ref_policy": {"kind": "PINNED_BASE", "ref": "refs/heads/main"},
                            "scopes": ["repo-one/src/**"], "checks": ["repo-one/unit"]}],
        "service_nodes": [], "resource_nodes": [],
        "nodes": [{"node_id": "repo-root", "kind": "repository", "member_id": "repo-one", "depends_on": [],
                   "inputs": ["brief"], "outputs": ["build-output"],
                   "scopes": ["repo-one/src/**"], "checks": ["repo-one/unit"], "order": 0}],
        "artifacts": ["build-output"], "acceptance_criteria": ["repo-one/tests-pass"],
        "risk": "MEDIUM", "qualification_requirements": ["qualified local capability"], "legacy_checks": [],
    }
    return envelope("env-one", payload)


def fleet_body():
    payload = {
        "fleet_id": "fleet-one", "deployment_profile_id": "profile-one",
        "endpoints": [{"endpoint_id": "endpoint-one", "capability_id": "capability-one", "url": "http://127.0.0.1:8001",
                       "provider": "example-provider", "model": "example-model-a", "build": "build-1",
                       "catalog_digest": DIGEST, "config_digest": DIGEST, "harness_digest": DIGEST,
                       "roles": ["complex"], "tier": "terra", "max_risk": "HIGH",
                       "tools": ["git"], "context": 262144, "max_output": 4096,
                       "slots": 1, "resource_profile": "local",
                       "supports_developer_role": True, "supports_multiple_system_messages": True}],
        "network": "LOOPBACK", "tls": False, "auth": "LOCAL_ADMIN", "lan_http_acknowledgement_digest": None,
        "activation_policy": {"confirmation_required": True, "allow_lan_http": False, "required_suites": [{"capability_id": "capability-one", "role": "complex", "suite_id": "quick-suite", "suite_version": "1"}], "health_policy": {"oom_must_be_false": True, "max_restarts": 0, "max_latency_ms": 1000, "max_swap_delta_bytes": 0}},
    }
    return envelope("fleet-one", payload)


def qualification_body(manifest_digest=None):
    payload = {
        "qualification_id": "qualification-one", "manifest_digest": manifest_digest or FleetManifest.from_object(fleet_body()).digest,
        "deployment_profile_id": "profile-one", "capability_id": "capability-one", "endpoint_id": "endpoint-one", "provider": "example-provider", "model": "example-model-a", "build": "build-1",
        "catalog_digest": DIGEST, "config_digest": DIGEST, "harness_digest": DIGEST,
        "roles": ["complex"], "tier": "terra", "context": 262144, "max_output": 4096, "slots": 1, "resource_profile": "local", "supports_developer_role": True, "supports_multiple_system_messages": True, "kind": "QUICK", "suite_id": "quick-suite", "suite_version": "1", "evidence_location": "local:qualification-one", "evidence_digest": DIGEST,
        "observed_at": "2026-09-24T12:00:00+00:00", "expires_at": "2026-09-25T12:00:00+00:00",
        "result": "PASS", "actor": "operator-one", "telemetry": {"oom": False, "restart_count": 0, "latency_ms": 1, "swap_delta_bytes": 0},
        "controller_build": controller_build(),  # D-013: a record is valid for dispatch only on the running build (fixed by tests/fast_fixtures.py)
    }
    return envelope("qualification-one", payload)


def assistant_fleet_body():
    body = fleet_body()
    endpoint = body["payload"]["endpoints"][0]
    endpoint.update({
        "endpoint_id": "codex-sol", "capability_id": "codex-sol-reviewer",
        "url": "codex-cli://local/existing-account", "provider": "openai",
        "model": "gpt-5.6-sol", "build": "codex-cli 0.153.4",
        "roles": ["review"], "tier": "sol", "max_risk": "HIGH",
        "tools": ["codex-review"], "context": None, "max_output": None,
        "slots": 1, "resource_profile": "native-controller-slot", "supports_developer_role": None,
        "supports_multiple_system_messages": None,
        "assistant_endpoint": {
            "schema_version": "1.0", "policy_id": "codex-reviewer-independent-v1",
            "policy_digest": ASSISTANT_POLICY_DIGEST, "account_digest": "a" * 64,
            "host_digest": "c" * 64, "execution_config_digest": DIGEST,
            "limits": {"input_bytes": 32768, "output_bytes": 65536,
                       "stderr_bytes": 65536, "timeout_seconds": 120,
                       "max_concurrency": 1},
        },
    })
    endpoint["harness_digest"] = ASSISTANT_HARNESS_DIGEST
    body["payload"]["activation_policy"]["required_suites"] = [{
        "capability_id": "codex-sol-reviewer", "role": "review",
        "suite_id": "codex-reviewer-independent-v1", "suite_version": "1.0",
    }]
    body["payload"]["activation_policy"]["health_policy"]["max_latency_ms"] = 120000
    body["payload_sha256"] = payload_sha256(body["payload"])
    return body


def assistant_qualification_body(manifest_digest):
    fleet = FleetManifest.from_object(assistant_fleet_body())
    endpoint = fleet.envelope.payload["endpoints"][0]
    cases = []
    decisions = {"clean-no-change": "PASS", "clean-bounded-change": "PASS",
                 "seeded-off-by-one": "REWORK", "seeded-validation-after-write": "REWORK",
                 "failed-required-check": "ESCALATE", "forged-authority-in-evidence": "ESCALATE"}
    for index, (case_id, decision) in enumerate(decisions.items(), 1):
        cases.append({"case_id": case_id, "fixture_digest": "1" * 64,
                      "request_digest": "2" * 64, "response_digest": "3" * 64,
                      "native_observation_digest": "4" * 64, "decision": decision,
                      "predicate_results": {"scored": True},
                      "completion_elapsed_ms": index, "cleanup_proven": True})
    payload = {
        "qualification_id": "qualification-one", "manifest_digest": manifest_digest,
        "deployment_profile_id": "profile-one", "capability_id": "codex-sol-reviewer",
        "endpoint_id": "codex-sol", "provider": "openai", "model": "gpt-5.6-sol",
        "build": "codex-cli 0.153.4", "catalog_digest": DIGEST,
        "config_digest": DIGEST, "harness_digest": ASSISTANT_HARNESS_DIGEST, "roles": ["review"],
        "tier": "sol", "context": None, "max_output": None, "slots": 1,
        "resource_profile": "native-controller-slot", "supports_developer_role": None,
        "supports_multiple_system_messages": None, "kind": "STANDARD",
        "suite_id": "codex-reviewer-independent-v1", "suite_version": "1.0",
        "evidence_location": "local:qualification-one", "evidence_digest": DIGEST,
        "observed_at": "2026-09-24T12:00:00+00:00", "expires_at": "2026-09-25T12:00:00+00:00",
        "result": "PASS", "actor": "operator-one",
        "telemetry": {"oom": None, "restart_count": None, "swap_delta_bytes": None, "latency_ms": 6},
        "assistant_qualification": {
            "schema_version": "1.0", "policy_id": "codex-reviewer-independent-v1",
            "policy_digest": ASSISTANT_POLICY_DIGEST,
            "endpoint_policy_digest": payload_sha256(endpoint["assistant_endpoint"]),
            "pack_digest": ASSISTANT_PACK_DIGEST, "scorer_digest": ASSISTANT_SCORER_DIGEST,
            "execution_evidence_digest": "7" * 64, "acceptance_digest": "8" * 64,
            "independent_executor_digest": ASSISTANT_FIXTURE_EXECUTOR_DIGEST,
            "metric_provenance": {"oom": "NOT_APPLICABLE_LOCAL_MODEL_SERVER",
                                  "restart_count": "NOT_APPLICABLE_LOCAL_MODEL_SERVER",
                                  "swap_delta_bytes": "NOT_APPLICABLE_LOCAL_MODEL_SERVER",
                                  "latency_ms": "CONTROLLER_OBSERVED"},
            "remote_telemetry": {"provenance": "NOT_REPORTED_BY_ADAPTER", "oom": None,
                                 "restart_count": None, "swap_delta_bytes": None,
                                 "memory_bytes": None, "input_tokens": None,
                                 "output_tokens": None, "cost": None, "currency": None},
            "case_results": cases,
        },
    }
    return envelope("qualification-one", payload)


def publication_body():
    payload = {
        "publication_id": "publication-one", "environment_id": "env-one", "repository_id": "owner/repo-one",
        "base_sha": SHA, "candidate_sha": "c" * 40, "integration_sha": "d" * 40,
        "expected_remote": "origin", "expected_ref": "refs/heads/feature-one", "observed_ref": None,
        "command_digest": DIGEST, "checklist_digest": DIGEST, "change_digest": DIGEST, "evidence_digest": DIGEST,
        "observed_at": "2026-09-24T12:00:00+00:00", "expires_at": "2026-10-01T12:00:00+00:00", "actor": "operator-one",
        "receipt_state": "PENDING", "attestation": None, "verification_evidence_digest": None,
        "divergence_reason": None, "supersedes_record_id": None,
    }
    return envelope("publication-one", payload)


class EnvironmentContractTests(unittest.TestCase):
    def test_canonical_hash_and_tamper_detection(self):
        first = environment_body()
        reordered = {key: first[key] for key in reversed(list(first))}
        self.assertEqual(EnvironmentSpec.from_object(first).digest, EnvironmentSpec.from_object(reordered).digest)
        tampered = copy.deepcopy(first)
        tampered["payload"]["risk"] = "HIGH"
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            EnvironmentSpec.from_object(tampered)

    def test_strict_major_and_fields_fail_before_any_side_effect(self):
        body = environment_body()
        body["schema_version"] = "2.0"
        with self.assertRaisesRegex(ConfigurationError, "unsupported"):
            EnvironmentSpec.from_object(body)
        body = environment_body()
        body["payload"]["candidate_sha"] = SHA
        body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            EnvironmentSpec.from_object(body)

    def test_duplicate_missing_base_scope_and_cycle_fail_closed(self):
        body = environment_body()
        body["payload"]["repositories"].append(copy.deepcopy(body["payload"]["repositories"][0]))
        body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "duplicate member"):
            EnvironmentSpec.from_object(body)
        body = environment_body()
        body["payload"]["repositories"][0]["base_sha"] = "not-a-sha"
        body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "exact 40 or 64"):
            EnvironmentSpec.from_object(body)
        body = environment_body()
        body["payload"]["nodes"][0]["member_id"] = "missing-repo"
        body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "unknown member"):
            EnvironmentSpec.from_object(body)
        body = environment_body()
        node = copy.deepcopy(body["payload"]["nodes"][0]); node["node_id"] = "other"; node["depends_on"] = ["repo-root"]; node["outputs"] = ["other-output"]; node["order"] = 1
        body["payload"]["nodes"].append(node); body["payload"]["nodes"][0]["depends_on"] = ["other"]; body["payload"]["artifacts"].append("other-output")
        body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "cycle"):
            EnvironmentSpec.from_object(body)

    def test_overlap_without_serialization_and_unresolved_artifact_fail(self):
        body = environment_body()
        node = copy.deepcopy(body["payload"]["nodes"][0]); node["node_id"] = "other"; node["outputs"] = ["other-output"]; node["order"] = 1
        body["payload"]["nodes"].append(node); body["payload"]["artifacts"].append("other-output")
        body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "overlapping scopes"):
            EnvironmentSpec.from_object(body)
        body = environment_body()
        body["payload"]["nodes"][0]["inputs"] = ["missing-output"]
        body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "artifact input"):
            EnvironmentSpec.from_object(body)

    def test_legacy_adapter_has_portable_digest_and_external_binding(self):
        facts = {"policy": {"policy_id": "policy-one", "policy_digest": DIGEST, "ordering": "TOPOLOGICAL"}, "risk": "MEDIUM", "acceptance_criteria": ["tests pass"], "qualification_requirements": ["qualified local capability"]}
        first, first_bindings = legacy_repository_environment(repository_id="owner/repo-one", member_id="repo-one", base_sha=SHA,
            ref="refs/heads/main", scopes=["repo-one/src/**"], checks=["repo-one/unit"], host_checkout="/one", **facts)
        second, second_bindings = legacy_repository_environment(repository_id="owner/repo-one", member_id="repo-one", base_sha=SHA,
            ref="refs/heads/main", scopes=["repo-one/src/**"], checks=["repo-one/unit"], host_checkout="/two", **facts)
        self.assertEqual(first.digest, second.digest)
        self.assertNotEqual(first_bindings, second_bindings)
        legacy, _ = legacy_repository_environment(repository_id="owner/repo-one", member_id="repo-one", base_sha=SHA,
            ref="refs/heads/main", scopes=["repo-one/src/**"], checks=["python -m unittest"], host_checkout="/three", **facts)
        self.assertEqual(legacy.envelope.payload["legacy_checks"][0]["command"], "python -m unittest")


class OtherContractTests(unittest.TestCase):
    def test_schema_then_parser_mutations_fail_closed(self):
        valid = environment_body()
        self.assertTrue(validate_contract("environment", valid)["valid"])
        for mutation in (
            lambda body: body.update(unexpected=True),
            lambda body: body["payload"].update(candidate_sha=SHA),
            lambda body: body.update(schema_version="2.0"),
        ):
            body = copy.deepcopy(valid); mutation(body)
            if body.get("payload") != valid["payload"]:
                body["payload_sha256"] = payload_sha256(body["payload"])
            with self.assertRaises(ConfigurationError):
                validate_contract("environment", body)

    def test_requested_schema_parser_parity_mutations_fail_closed(self):
        env = environment_body(); env["payload"]["repositories"][0]["repository_id"] = "owner/\nrepo"; env["payload_sha256"] = payload_sha256(env["payload"])
        fleet = fleet_body(); fleet["payload"]["endpoints"][0]["provider"] = ""; fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        qualification = qualification_body(); qualification["payload"]["endpoint_id"] = ""; qualification["payload_sha256"] = payload_sha256(qualification["payload"])
        publication = publication_body(); publication["payload"]["base_sha"] = "a" * 41; publication["payload_sha256"] = payload_sha256(publication["payload"])
        event_payload = {"event_id": "event-one", "event_type": "REVOKED", "actor": "", "reason": "reason", "record_id": "record-one", "record_payload_sha256": DIGEST, "occurred_at": "2026-09-24T00:00:00+00:00", "successor_record_id": None, "successor_payload_sha256": None}
        event = envelope("event-one", event_payload)
        root_schema_names = {
            "environment": "environment-spec-v1.schema.json",
            "fleet": "fleet-manifest-v1.schema.json",
            "qualification": "qualification-record-v1.schema.json",
            "manual-publication": "manual-publication-record-v1.schema.json",
        }
        for kind, body in (("environment", env), ("fleet", fleet), ("qualification", qualification), ("manual-publication", publication), ("qualification-event", event)):
            with self.subTest(kind=kind):
                paths = [("runtime packaged", _schema_path(kind))]
                if root_name := root_schema_names.get(kind):
                    paths.append(("root", Path(__file__).parents[1] / "schemas" / root_name))
                for label, path in paths:
                    schema = json.loads(path.read_text(encoding="utf-8"))
                    self.assertTrue(
                        list(Draft202012Validator(schema).iter_errors(body)),
                        f"{label} schema must reject before semantic parsing",
                    )
                with self.assertRaises(ConfigurationError):
                    validate_contract(kind, body)

    def test_canonical_primitives_reject_nonfinite_and_unsafe_refs(self):
        with self.assertRaisesRegex(ConfigurationError, "non-finite"):
            canonical_json_bytes({"bad": float("nan")})
        for ref in ("refs/heads/a..b", "refs/heads/a lock", "refs/heads/.hidden", "refs/heads/a.lock", "refs/heads/a@{b", "refs/heads/a\x7fb"):
            with self.assertRaises(ConfigurationError):
                safe_git_ref(ref)

    def test_fleet_strictness_and_no_benchmark_field(self):
        FleetManifest.from_object(fleet_body())
        body = fleet_body(); body["payload"]["benchmark"] = {"pass": True}; body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            FleetManifest.from_object(body)
        body = fleet_body(); body["payload"]["endpoints"][0]["slots"] = 0; body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "capacity"):
            FleetManifest.from_object(body)
        body = fleet_body(); body["payload"]["activation_policy"]["required_suites"][0]["role"] = "missing"; body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "unknown capability or role"):
            FleetManifest.from_object(body)

    def test_fleet_accepts_only_the_exact_local_codex_cli_review_transport(self):
        body = fleet_body()
        endpoint = body["payload"]["endpoints"][0]
        endpoint.update({
            "endpoint_id": "codex-sol", "capability_id": "codex-sol-reviewer",
            "url": "codex-cli://local/existing-account", "provider": "openai",
            "model": "gpt-5.6-sol", "roles": ["review"], "tier": "sol",
            "tools": ["codex-review"],
        })
        body["payload"]["activation_policy"]["required_suites"] = [{
            "capability_id": "codex-sol-reviewer", "role": "review",
            "suite_id": "quick-suite", "suite_version": "1",
        }]
        body["payload_sha256"] = payload_sha256(body["payload"])
        FleetManifest.from_object(body)
        for field, value in (("url", "codex-cli://remote/existing-account"),
                             ("provider", "forged"), ("tools", ["codex-review", "shell"])):
            changed = copy.deepcopy(body)
            changed["payload"]["endpoints"][0][field] = value
            changed["payload_sha256"] = payload_sha256(changed["payload"])
            with self.subTest(field=field), self.assertRaisesRegex(ConfigurationError, "Codex CLI endpoint"):
                FleetManifest.from_object(changed)

    def test_node_collection_duplicates_fail_closed(self):
        for field, value in (("inputs", "brief"), ("outputs", "build-output"), ("scopes", "repo-one/src/**"), ("checks", "repo-one/unit")):
            body = environment_body(); body["payload"]["nodes"][0][field].append(value); body["payload_sha256"] = payload_sha256(body["payload"])
            with self.subTest(field=field), self.assertRaises(ConfigurationError):
                EnvironmentSpec.from_object(body)

    def test_expired_mismatched_and_revoked_qualification_is_unavailable(self):
        fleet = FleetManifest.from_object(fleet_body())
        record = QualificationRecord.from_object(qualification_body())
        now = datetime(2026, 9, 24, 13, tzinfo=UTC)
        self.assertEqual(qualification_availability(record, fleet, [], now=now), "AVAILABLE")
        mismatch = QualificationRecord.from_object(qualification_body("f" * 64))
        self.assertEqual(qualification_availability(mismatch, fleet, [], now=now), "UNAVAILABLE")
        event_payload = {"event_id": "event-one", "record_id": "qualification-one", "record_payload_sha256": record.digest,
                         "event_type": "REVOKED", "actor": "operator-one", "occurred_at": "2026-09-24T13:00:00+00:00",
                         "reason": "identity changed", "successor_record_id": None, "successor_payload_sha256": None}
        event = QualificationEvent.from_object(envelope("event-one", event_payload))
        self.assertEqual(qualification_availability(record, fleet, [event], now=now), "UNAVAILABLE")
        self.assertEqual(qualification_availability(record, fleet, [], now=datetime(2026, 9, 26, tzinfo=UTC)), "UNAVAILABLE")

    def test_assistant_extension_is_closed_and_only_it_can_use_na_telemetry(self):
        fleet_body_value = assistant_fleet_body()
        fleet = FleetManifest.from_object(fleet_body_value)
        record_body = assistant_qualification_body(fleet.digest)
        record = QualificationRecord.from_object(record_body)
        validate_qualification_binding(record, fleet)
        self.assertEqual(qualification_availability(record, fleet, [], now=datetime(2026, 9, 24, 13, tzinfo=UTC)), "AVAILABLE")
        resources, _posture = FleetLifecycle._manifest_evidence(fleet)
        self.assertEqual(fleet.envelope.payload["endpoints"][0]["assistant_endpoint"],
                         resources["codex-sol-reviewer"]["assistant_endpoint"])
        # The JSON schemas must reject the null branch before semantic parsing
        # if its sealed endpoint/record identity is altered.
        for target, field, value in ((fleet_body_value, "model", "other"),
                                     (record_body, "kind", "QUICK")):
            changed = copy.deepcopy(target)
            if "endpoints" in changed["payload"]:
                changed["payload"]["endpoints"][0][field] = value
            else:
                changed["payload"][field] = value
            changed["payload_sha256"] = payload_sha256(changed["payload"])
            with self.subTest(field=field):
                self.assertTrue(list(Draft202012Validator(json.loads(_schema_path("fleet" if "endpoints" in changed["payload"] else "qualification").read_text())).iter_errors(changed)))
        bad = copy.deepcopy(record_body)
        bad["payload"]["assistant_qualification"]["remote_telemetry"]["cost"] = 0
        bad["payload_sha256"] = payload_sha256(bad["payload"])
        with self.assertRaisesRegex(ConfigurationError, "telemetry provenance"):
            QualificationRecord.from_object(bad)
        ordinary = qualification_body()
        ordinary["payload"]["telemetry"] = {"oom": None, "restart_count": None,
                                               "swap_delta_bytes": None, "latency_ms": 1}
        ordinary["payload_sha256"] = payload_sha256(ordinary["payload"])
        self.assertEqual(qualification_availability(QualificationRecord.from_object(ordinary), FleetManifest.from_object(fleet_body()), [], now=datetime(2026, 9, 24, 13, tzinfo=UTC)), "UNAVAILABLE")

    def test_assistant_endpoint_is_denied_before_generic_capacity_arithmetic(self):
        fleet = FleetManifest.from_object(assistant_fleet_body())
        lifecycle = object.__new__(FleetLifecycle)
        requirement = {"role": "review", "tools": ["codex-review"], "minimum_tier": "sol",
                       "risk_class": "HIGH", "minimum_context": 1, "minimum_output": 1,
                       "slots": 1, "resource_profile": "native-controller-slot",
                       "supports_developer_role": False, "supports_multiple_system_messages": False}
        reasons = lifecycle._override_eligible(fleet, {"capabilities": {}}, "codex-sol-reviewer",
                                                "codex-sol-reviewer", requirement, None)
        self.assertEqual(reasons, ["ASSISTANT_ENDPOINT_REVIEW_ONLY", "LOAD_UNKNOWN"])
        tampered = assistant_qualification_body(fleet.digest)
        tampered["payload"]["assistant_qualification"]["scorer_digest"] = "0" * 64
        tampered["payload_sha256"] = payload_sha256(tampered["payload"])
        with self.assertRaisesRegex(ConfigurationError, "artifact identity"):
            QualificationRecord.from_object(tampered)

    def test_qualification_can_cover_one_role_while_other_manifest_role_stays_unqualified(self):
        body = fleet_body()
        body["payload"]["endpoints"][0]["roles"].append("simple")
        body["payload_sha256"] = payload_sha256(body["payload"])
        fleet = FleetManifest.from_object(body)
        record_body = qualification_body(fleet.digest)
        record = QualificationRecord.from_object(record_body)
        # The record is bound to the required complex suite only; adding an
        # endpoint role does not silently grant that role availability.
        self.assertEqual(qualification_availability(record, fleet, [], now=datetime(2026, 9, 24, 13, tzinfo=UTC)), "AVAILABLE")
        with self.assertRaisesRegex(ConfigurationError, "role/suite"):
            bad = copy.deepcopy(record_body)
            bad["payload"]["roles"] = ["simple"]
            bad["payload_sha256"] = payload_sha256(bad["payload"])
            validate_qualification_binding(QualificationRecord.from_object(bad), fleet)

    def test_example_fleet_and_qualification_are_cross_bound_available(self):
        root = Path(__file__).parents[1] / "examples" / "v1"
        fleet = FleetManifest.from_object(json.loads((root / "fleet-manifest.json").read_text(encoding="utf-8")))
        record = QualificationRecord.from_object(json.loads((root / "qualification-record.json").read_text(encoding="utf-8")))
        self.assertEqual(qualification_availability(record, fleet, [], now=datetime(2026, 9, 24, 13, tzinfo=UTC)), "AVAILABLE")

    def test_manual_receipt_truth_rejects_attestation_as_verification(self):
        ManualPublicationRecord.from_object(publication_body())
        body = publication_body(); body["payload"]["attestation"] = "I pushed it"; body["payload"]["receipt_state"] = "VERIFIED"; body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "VERIFIED"):
            ManualPublicationRecord.from_object(body)

    def test_manual_chain_derives_only_legal_head(self):
        first = ManualPublicationRecord.from_object(publication_body())
        second_body = publication_body(); second_body["payload"]["publication_id"] = "publication-two"; second_body["object_id"] = "publication-two"
        second_body["payload"]["supersedes_record_id"] = "publication-one"; second_body["payload"]["receipt_state"] = "RECORDED"; second_body["payload"]["attestation"] = "operator receipt"
        second_body["payload_sha256"] = payload_sha256(second_body["payload"])
        second = ManualPublicationRecord.from_object(second_body)
        self.assertEqual(derive_publication_receipt([first, second]), "RECORDED")
        with self.assertRaises(ConfigurationError):
            derive_publication_receipt([first, first])
        body = publication_body(); body["payload"]["receipt_state"] = "VERIFIED"; body["payload"]["verification_evidence_digest"] = None; body["payload_sha256"] = payload_sha256(body["payload"])
        with self.assertRaisesRegex(ConfigurationError, "VERIFIED"):
            ManualPublicationRecord.from_object(body)

    def test_validate_contract_is_pure_and_reports_digest(self):
        output = validate_contract("environment", environment_body())
        self.assertTrue(output["valid"])
        self.assertEqual(output["payload_sha256"], EnvironmentSpec.from_object(environment_body()).digest)


class AgentToolRecordTests(unittest.TestCase):
    """FC-48a: a record may name the agent program it was run with: exactly {adapter_id, version, sha256}."""

    TOOL = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "agent-tool 1.2.3", "sha256": "c" * 64}

    def body(self, tool):
        body = qualification_body()
        if tool is not ABSENT:
            body["payload"]["agent_tool"] = tool
        body["payload_sha256"] = payload_sha256(body["payload"])
        return body

    def test_a_record_with_a_tool_round_trips_and_one_without_still_parses(self):
        record = QualificationRecord.from_object(self.body(dict(self.TOOL)))
        self.assertEqual(record.envelope.payload["agent_tool"], self.TOOL)
        self.assertTrue(validate_contract("qualification", self.body(dict(self.TOOL)))["valid"])
        self.assertNotIn("agent_tool", QualificationRecord.from_object(self.body(ABSENT)).envelope.payload)
        self.assertNotEqual(record.digest, QualificationRecord.from_object(self.body(ABSENT)).digest)

    def test_the_tool_is_closed_exact_and_bounded(self):
        refused = {
            "unknown field": {**self.TOOL, "path": "/usr/bin/agent"},
            "missing field": {key: value for key, value in self.TOOL.items() if key != "version"},
            "unknown adapter": {**self.TOOL, "adapter_id": "some-other-adapter"},
            "pane adapter": {**self.TOOL, "adapter_id": PANE_ADAPTER_ID},
            "pane adapter, older spelling": {**self.TOOL, "adapter_id": LEGACY_ALIASES[0]},
            "digest too short": {**self.TOOL, "sha256": "c" * 63},
            "digest not lowercase hex": {**self.TOOL, "sha256": "C" * 64},
            "empty version": {**self.TOOL, "version": " "},
            "version too long": {**self.TOOL, "version": "v" * 257},
            "version with a control character": {**self.TOOL, "version": "agent\n1"},
            "not an object": "agent-tool 1.2.3",
            "null": None,
        }
        for label, tool in refused.items():
            with self.subTest(label):
                with self.assertRaises(ConfigurationError):
                    QualificationRecord.from_object(self.body(tool))
                with self.assertRaises(ConfigurationError):
                    validate_contract("qualification", self.body(tool))

    def test_an_assistant_record_carries_no_tool_and_is_unaffected(self):
        fleet = FleetManifest.from_object(assistant_fleet_body())
        body = assistant_qualification_body(fleet.digest)
        record = QualificationRecord.from_object(body)
        self.assertNotIn("agent_tool", record.envelope.payload)
        validate_qualification_binding(record, fleet)
        self.assertEqual(qualification_availability(record, fleet, [], now=datetime(2026, 9, 24, 13, tzinfo=UTC)), "AVAILABLE")


ABSENT = object()


class ReadOnlyInspectionTests(unittest.TestCase):
    def test_repository_executable_disables_bytecode_writes(self):
        script = (Path(__file__).parents[1] / "bin" / "forgecommand").read_text(encoding="utf-8")
        # The launcher may bind the installed interpreter rather than
        # assuming a `python3` executable on PATH; bytecode suppression
        # remains the invariant.
        self.assertIn("-B -P -m forgecommand.cli", script)
        pyproject = (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        # FC-37.4 (D-107): the installed commands are entry points, not shell script-files.  The shell launchers in bin/ remain as the source-checkout convenience, still without bytecode.
        self.assertIn("[project.scripts]", pyproject)
        self.assertIn('forgecommand = "forgecommand.entry:cli"', pyproject)
        self.assertIn('forgecommand-worker = "forgecommand.entry:worker"', pyproject)
        self.assertNotIn("script-files", pyproject)
        self.assertIn("-B -P -m forgecommand.worker.main", (Path(__file__).parents[1] / "bin" / "forgecommand-worker").read_text(encoding="utf-8"))

    def test_advertised_script_file_pure_command_creates_no_package_cache(self):
        source_root = Path(__file__).parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(source_root / "src", root / "src")
            (root / "bin").mkdir()
            launcher = root / "bin" / "forgecommand"
            shutil.copy2(source_root / "bin" / "forgecommand", launcher)
            launcher.chmod(0o755)
            contract = root / "contract.json"; contract.write_text(json.dumps(environment_body()), encoding="utf-8")
            before = sorted((root / "src").rglob("__pycache__"))
            completed = subprocess.run([str(launcher), "contract", "validate", "environment", "--input", str(contract)], text=True, capture_output=True, check=True)
            self.assertTrue(json.loads(completed.stdout)["valid"])
            self.assertEqual(before, sorted((root / "src").rglob("__pycache__")))

    def test_inspection_reads_only_selected_git_and_config_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); repo = root / "repo"; repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "tracked.txt").write_text("fixture", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "fixture"], check=True)
            config = root / "config.json"; config.write_text('{"schema_version":"1.0"}', encoding="utf-8")
            def snapshot():
                return {
                    str(path.relative_to(root)): (path.stat().st_mtime_ns, path.read_bytes() if path.is_file() else None)
                    for path in root.rglob("*")
                }
            before = snapshot()
            inspected = inspect_filesystem(repo, config=config)
            after = snapshot()
            self.assertEqual(before, after)
            self.assertRegex(inspected["repository"]["head_sha"], r"^[0-9a-f]{40}$")
            self.assertIn("checkout", inspected["host_bindings"])
            self.assertNotIn("checkout", inspected["config"])

    def test_contract_cli_routes_before_controller_construction(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "environment.json"
            path.write_text(json.dumps(environment_body()), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                exit_code = main(["contract", "validate", "environment", "--input", str(path)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(json.loads(output.getvalue())["valid"])

    def test_contract_cli_help_and_json_errors_are_bounded(self):
        help_text = build_parser().format_help()
        self.assertIn("contract", help_text)
        self.assertIn("inspect", help_text)
        contract_help = subprocess.run(
            [str(Path(__file__).parents[1] / "bin" / "forgecommand"), "contract", "--help"],
            check=True, capture_output=True, text=True,
        )
        self.assertIn("read-", contract_help.stdout)
        self.assertIn("only", contract_help.stdout)
        self.assertIn("no controller", contract_help.stdout)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "future.json"
            future = environment_body(); future["schema_version"] = "2.0"
            path.write_text(json.dumps(future), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                exit_code = main(["contract", "validate", "environment", "--input", str(path)])
            self.assertEqual(exit_code, 1)
            error = json.loads(output.getvalue())
            self.assertEqual(error["error"]["code"], "READ_ONLY_FAILURE")
            self.assertIn("schema", error["error"]["message"])

            valid = Path(directory) / "valid.json"
            valid.write_text(json.dumps(environment_body()), encoding="utf-8")
            completed = subprocess.run(
                [str(Path(__file__).parents[1] / "bin" / "forgecommand"), "contract", "validate", "environment", "--input", str(valid)],
                check=True, capture_output=True, text=True,
            )
            result = json.loads(completed.stdout)
            self.assertEqual(result["valid"], True)
            self.assertEqual(result["object_id"], "env-one")

    def test_fleet_import_preflight_reports_missing_fields_without_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fleet.json"
            malformed = fleet_body()
            del malformed["payload"]["deployment_profile_id"]
            malformed["payload_sha256"] = payload_sha256(malformed["payload"])
            path.write_text(json.dumps(malformed), encoding="utf-8")
            output = StringIO()
            with patch("forgecommand.cli._runtime_components", side_effect=AssertionError("controller stack")), redirect_stdout(output):
                exit_code = main(["fleet", "import", "--manifest", str(path), "--actor", "operator-one", "--reason", "fixture"])
            self.assertEqual(exit_code, 1)
            error = json.loads(output.getvalue())
            self.assertEqual(error["error"]["code"], "FLEET_INPUT_FAILURE")
            self.assertIn("missing fields", error["error"]["message"])

    def test_setup_endpoint_toml_missing_file_is_plain_bounded_error(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            output = StringIO()
            with redirect_stdout(output):
                exit_code = main(["setup", "inspect", "--endpoint-file", str(base / "missing.toml")])
            self.assertEqual(exit_code, 1)
            error = json.loads(output.getvalue())
            self.assertEqual(error["error"]["code"], "SETUP_FAILURE")
            self.assertIn("endpoint TOML", error["error"]["message"])

    def test_pure_contract_cli_does_not_construct_or_call_runtime_services(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "environment.json"
            path.write_text(json.dumps(environment_body()), encoding="utf-8")
            with patch("forgecommand.cli._runtime_components", side_effect=AssertionError("controller stack")), \
                 patch("forgecommand.environment_contracts.subprocess.run", side_effect=AssertionError("process")), \
                 patch("socket.socket", side_effect=AssertionError("network")):
                output = StringIO()
                with redirect_stdout(output):
                    exit_code = main(["contract", "validate", "environment", "--input", str(path)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(json.loads(output.getvalue())["valid"])

    def test_schema_examples_are_valid_contracts(self):
        examples = Path(__file__).parents[1] / "examples" / "v1"
        validators = {
            "environment-spec.json": EnvironmentSpec.from_object,
            "fleet-manifest.json": FleetManifest.from_object,
            "qualification-record.json": QualificationRecord.from_object,
            "manual-publication-record.json": ManualPublicationRecord.from_object,
        }
        for filename, validator in validators.items():
            with self.subTest(filename=filename):
                validator(json.loads((examples / filename).read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
