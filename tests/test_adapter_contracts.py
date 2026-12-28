"""Pure Slice 10.3 adapter profile and registry regressions."""
from __future__ import annotations

import json
import unittest
from importlib.resources import files

from jsonschema import Draft202012Validator
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from forgecommand.adapter_contracts import (
    ASSISTANT_PROTOCOL,
    AdapterConformanceDescriptor,
    AdapterRegistry,
    AssistantAdapterProfile,
    DeterministicFakeAssistant,
    DeterministicFakeRuntime,
    RuntimeAdapterProfile,
    builtin_registry,
    normalize_legacy_adapter_selection,
)
from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import ConfigurationError


DIGEST = "a" * 64


def envelope(object_id: str, payload: dict[str, object]) -> dict[str, object]:
    return {"schema_version": "1.0", "object_id": object_id, "payload": payload,
            "payload_sha256": payload_sha256(payload)}


def qualification() -> dict[str, object]:
    return {
        "fleet_id": "fleet-one", "manifest_digest": DIGEST, "capability_id": "capability-one",
        "activation_event_id": "activation-one", "activation_event_digest": DIGEST,
        "activation_epoch": 1, "qualification_id": "qualification-one",
        "qualification_digest": DIGEST, "expires_at": "2026-10-01T00:00:00+00:00",
    }


def assistant_body(*, adapter_id: str = "codex-default-v1", kind: str = "codex-cli",
                   roles: list[str] | None = None, qualified: bool = False) -> dict[str, object]:
    cli = kind != "openai-compatible-local"
    return {
        "adapter_id": adapter_id, "adapter_kind": kind, "adapter_protocol": ASSISTANT_PROTOCOL,
        "executable": "/opt/forgecommand/codex" if cli else None,
        "endpoint_binding": None if cli else {
            "manifest_id": "manifest-one", "manifest_digest": DIGEST, "endpoint_id": "endpoint-one",
            "target_sha256": DIGEST, "catalog_observation_id": "catalog-one",
            "catalog_observation_digest": DIGEST, "model_id": "model-one",
        },
        "provider": "openai", "model": "gpt-test", "build": "codex-cli test",
        "harness_digest": DIGEST, "configuration_digest": DIGEST,
        "roles": roles if roles is not None else ["planner"],
        "capabilities": {"structured_output": True, "tools_disabled": True, "read_only": True,
                         "cancellation": True, "offline": False, "usage_reporting": False},
        "limits": {"timeout_seconds": 30, "input_bytes": 1024, "output_bytes": 1024,
                   "stderr_bytes": 1024, "max_concurrency": 1},
        "network_policy": "PROVIDER_REQUIRED" if cli else "LOCAL_ONLY",
        "credential_profile_id": None,
        "qualification_binding": qualification() if qualified else None,
    }


def runtime_body() -> dict[str, object]:
    return {
        "runtime_adapter_id": "omp-acp-default-v1", "adapter_kind": "omp-acp",
        "adapter_protocol": "acp-1", "executable": "/opt/forgecommand/omp",
        "executable_digest": DIGEST, "build": "omp 1.0", "configuration_digest": DIGEST,
        "capabilities": {"discovery": True, "readiness": True, "create": True, "deliver": True,
                         "observe": True, "cancel": True, "reconcile": True,
                         "structured_result": True, "usage_reporting": False, "offline": True},
        "limits": {"message_bytes": 1024, "file_bytes": 1024, "attempt_write_bytes": 1024,
                   "output_bytes": 1024, "runtime_seconds": 60, "max_concurrency": 1},
        "sandbox": "bubblewrap-networkless-v1", "command_policy": "beta-2.0-v1",
        "credential_profile_id": None,
    }


class AdapterProfileTests(unittest.TestCase):
    def test_profile_schemas_are_strict_at_every_object_level(self):
        schema_dir = Path(__file__).resolve().parents[1] / "src/forgecommand/schemas"
        for name in ("assistant-adapter-profile-v1.schema.json", "runtime-adapter-profile-v1.schema.json"):
            schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(schema)

            def walk(node):
                if not isinstance(node, dict):
                    return
                if node.get("type") == "object":
                    self.assertFalse(node.get("additionalProperties", True), name)
                for child in node.get("properties", {}).values():
                    walk(child)
                for child in node.get("items", [] if isinstance(node.get("items"), list) else [node.get("items")]):
                    walk(child)

            walk(schema)

    def test_nested_binding_unknown_keys_are_rejected_by_schema(self):
        body = envelope("local-one", assistant_body(kind="openai-compatible-local", adapter_id="local-one", qualified=True))
        body["payload"]["endpoint_binding"]["unexpected"] = True  # type: ignore[index]
        with self.assertRaisesRegex(ConfigurationError, "schema rejected"):
            AssistantAdapterProfile.from_object(body)

    def test_assistant_schema_canonical_digest_and_built_in_compatibility(self):
        body = envelope("codex-default-v1", assistant_body())
        reversed_body = {key: body[key] for key in reversed(tuple(body))}
        first = AssistantAdapterProfile.from_object(body)
        second = AssistantAdapterProfile.from_object(reversed_body)
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.envelope.object_id, "codex-default-v1")
        body["payload"]["provider"] = "mutated"  # type: ignore[index]
        self.assertEqual(first.envelope.payload["provider"], "openai")
        with self.assertRaises(TypeError):
            first.envelope.payload["limits"]["timeout_seconds"] = 1  # type: ignore[index]
        replay = first.to_object()
        self.assertEqual(payload_sha256(replay["payload"]), first.digest)
        self.assertEqual(AssistantAdapterProfile.from_object(replay).digest, first.digest)
        replay["payload"]["limits"]["timeout_seconds"] = 1
        self.assertEqual(first.envelope.payload["limits"]["timeout_seconds"], 30)
        self.assertEqual(first.to_object()["payload"]["limits"]["timeout_seconds"], 30)

    def test_runtime_schema_and_digest(self):
        body = runtime_body()
        profile = RuntimeAdapterProfile.from_object(envelope("omp-acp-default-v1", body))
        self.assertEqual(profile.digest, payload_sha256(body))

    def test_unknown_key_major_kind_and_unsafe_bounds_fail_closed(self):
        body = envelope("codex-default-v1", assistant_body())
        body["schema_version"] = "2.0"
        with self.assertRaisesRegex(ConfigurationError, "schema"):
            AssistantAdapterProfile.from_object(body)
        payload = assistant_body()
        payload["unexpected"] = True
        with self.assertRaisesRegex(ConfigurationError, "schema rejected"):
            AssistantAdapterProfile.from_object(envelope("codex-default-v1", payload))
        payload = assistant_body()
        payload["adapter_kind"] = "arbitrary-cli"
        # The schema no longer enumerates kinds; the registry refuses an unregistered one.
        with self.assertRaisesRegex(ConfigurationError, "kind or protocol is unsupported"):
            AssistantAdapterProfile.from_object(envelope("codex-default-v1", payload))
        payload = assistant_body()
        payload["limits"]["timeout_seconds"] = 86401  # type: ignore[index]
        with self.assertRaisesRegex(ConfigurationError, "schema rejected"):
            AssistantAdapterProfile.from_object(envelope("codex-default-v1", payload))

    def test_identity_and_binding_invariants_are_strict(self):
        payload = assistant_body(adapter_id="other")
        with self.assertRaisesRegex(ConfigurationError, "equal"):
            AssistantAdapterProfile.from_object(envelope("codex-default-v1", payload))
        payload = assistant_body(roles=["reviewer"])
        with self.assertRaisesRegex(ConfigurationError, "qualification_binding"):
            AssistantAdapterProfile.from_object(envelope("codex-default-v1", payload))
        payload = assistant_body(kind="openai-compatible-local", adapter_id="local-one", qualified=True)
        payload["endpoint_binding"]["extra"] = "no"  # type: ignore[index]
        with self.assertRaisesRegex(ConfigurationError, "endpoint_binding"):
            AssistantAdapterProfile.from_object(envelope("local-one", payload))
        payload = runtime_body()
        payload["executable"] = "omp"
        with self.assertRaisesRegex(ConfigurationError, "schema rejected"):
            RuntimeAdapterProfile.from_object(envelope("omp-acp-default-v1", payload))

    def test_reviewer_dual_qualification_digest_is_closed_and_reader_compatible(self):
        payload = assistant_body(adapter_id="codex-environment-review-v1", roles=["reviewer"], qualified=True)
        payload["configuration_digest"] = "b" * 64
        payload["qualification_binding"]["qualification_config_digest"] = DIGEST  # type: ignore[index]
        profile = AssistantAdapterProfile.from_object(envelope("codex-environment-review-v1", payload))
        self.assertEqual("b" * 64, profile.envelope.payload["configuration_digest"])
        self.assertEqual(DIGEST, profile.envelope.payload["qualification_binding"]["qualification_config_digest"])
        # The legacy nine-field binding remains accepted for its old equality
        # semantics; only the ten-field shape is restricted to Step 5B.
        legacy = assistant_body(kind="openai-compatible-local", adapter_id="local-one", qualified=True)
        AssistantAdapterProfile.from_object(envelope("local-one", legacy))
        for mutator in (
            lambda p: p.__setitem__("adapter_id", "other-reviewer"),
            lambda p: p.__setitem__("adapter_kind", "claude-code-cli"),
            lambda p: p.__setitem__("roles", ["planner"]),
            lambda p: p["qualification_binding"].__setitem__("qualification_config_digest", "A" * 64),
        ):
            candidate = json.loads(json.dumps(payload))
            mutator(candidate)
            with self.subTest(mutator=mutator), self.assertRaises(ConfigurationError):
                AssistantAdapterProfile.from_object(envelope("codex-environment-review-v1", candidate))
        payload = runtime_body()
        payload["command_policy"] = "future-policy"
        with self.assertRaisesRegex(ConfigurationError, "schema rejected"):
            RuntimeAdapterProfile.from_object(envelope("omp-acp-default-v1", payload))

    def test_legacy_normalization_is_in_memory_and_explicit(self):
        default = normalize_legacy_adapter_selection()
        self.assertEqual((default.planner_adapter_id, default.reviewer_adapter_id, default.runtime_adapter_id),
                         ("codex-default-v1", "codex-default-v1", None))
        self.assertEqual(default.runtime_transport, "herdr-tui")
        self.assertEqual(normalize_legacy_adapter_selection({"omp_execution_transport": "acp"}).runtime_adapter_id,
                         "omp-acp-default-v1")
        self.assertEqual(normalize_legacy_adapter_selection({"omp_execution_transport": "herdr-tui"}).runtime_adapter_id,
                         None)
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            normalize_legacy_adapter_selection({"omp_execution_transport": "acp", "endpoint": "http://x"})


class AdapterRegistryTests(unittest.TestCase):
    def test_compiled_registry_identity_and_unimplemented_provider_rejection(self):
        registry = builtin_registry()
        self.assertEqual(registry.identities(), ("codex-cli-v1", "omp-acp-v1"))
        codex = AssistantAdapterProfile.from_object(envelope("codex-default-v1", assistant_body()))
        self.assertEqual(registry.assistant_implementation(codex).implementation_id, "codex-cli-v1")
        runtime = RuntimeAdapterProfile.from_object(envelope("omp-acp-default-v1", runtime_body()))
        self.assertEqual(registry.runtime_implementation(runtime).implementation_id, "omp-acp-v1")
        with self.assertRaisesRegex(ConfigurationError, "descriptor-only"):
            registry.compiled_assistant_implementation(codex)
        with self.assertRaisesRegex(ConfigurationError, "descriptor-only"):
            registry.compiled_runtime_implementation(runtime)
        claude_payload = assistant_body(adapter_id="claude-one", kind="claude-code-cli", qualified=True)
        claude = AssistantAdapterProfile.from_object(envelope("claude-one", claude_payload))
        with self.assertRaisesRegex(ConfigurationError, "no compiled-in"):
            registry.assistant_implementation(claude)
        with self.assertRaisesRegex(ConfigurationError, "duplicate"):
            AdapterRegistry((DeterministicFakeAssistant(), DeterministicFakeAssistant()))
        with self.assertRaisesRegex(ConfigurationError, "duplicate.*dispatch"):
            AdapterRegistry((DeterministicFakeAssistant(), registry.descriptor("codex-cli-v1")))

    def test_local_binding_safety_and_mandatory_capabilities_fail_closed(self):
        payload = assistant_body(kind="openai-compatible-local", adapter_id="local-one", qualified=True)
        payload["qualification_binding"]["manifest_digest"] = "b" * 64  # type: ignore[index]
        # Fleet and EndpointManifest are separate canonical contracts; their
        # digests are linked only by durable replay evidence.
        AssistantAdapterProfile.from_object(envelope("local-one", payload))
        payload = assistant_body()
        payload["capabilities"]["read_only"] = False  # type: ignore[index]
        with self.assertRaisesRegex(ConfigurationError, "mandatory safety"):
            AssistantAdapterProfile.from_object(envelope("codex-default-v1", payload))
        payload = assistant_body(kind="openai-compatible-local", adapter_id="local-one", qualified=True)
        payload["credential_profile_id"] = "credential-one"
        with self.assertRaisesRegex(ConfigurationError, "unauthenticated"):
            AssistantAdapterProfile.from_object(envelope("local-one", payload))
        payload = runtime_body()
        payload["capabilities"]["cancel"] = False  # type: ignore[index]
        with self.assertRaisesRegex(ConfigurationError, "mandatory operation"):
            RuntimeAdapterProfile.from_object(envelope("omp-acp-default-v1", payload))

    def test_compiled_registration_requires_each_named_callable(self):
        class Incomplete:
            descriptor = AdapterConformanceDescriptor("incomplete-codex-v1", "assistant", "codex-cli", ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), False)
            def complete(self, request): return request
            cancel = None
        with self.assertRaisesRegex(ConfigurationError, "advertised callable"):
            AdapterRegistry((Incomplete(),))

    def test_compiled_retrieval_rechecks_callable_attributes_after_registration(self):
        implementation = DeterministicFakeAssistant()
        registry = AdapterRegistry((implementation,))
        profile = AssistantAdapterProfile.from_object(envelope("codex-default-v1", assistant_body()))
        implementation.cancel = None  # type: ignore[assignment]
        with self.assertRaisesRegex(ConfigurationError, "advertised callable"):
            registry.compiled_assistant_implementation(profile)

    def test_direct_schema_rejects_unsafe_path_and_obviously_invalid_timezone(self):
        assistant_schema = json.loads(files("forgecommand").joinpath("schemas", "assistant-adapter-profile-v1.schema.json").read_text())
        runtime_schema = json.loads(files("forgecommand").joinpath("schemas", "runtime-adapter-profile-v1.schema.json").read_text())
        for executable in ("/../codex", "/opt/../codex", "/opt/\u0001codex"):
            body = envelope("codex-default-v1", assistant_body())
            body["payload"]["executable"] = executable  # type: ignore[index]
            body["payload_sha256"] = payload_sha256(body["payload"])  # type: ignore[arg-type]
            self.assertFalse(Draft202012Validator(assistant_schema).is_valid(body), executable)
        runtime = envelope("omp-acp-default-v1", runtime_body())
        runtime["payload"]["executable"] = "/opt/../omp"  # type: ignore[index]
        runtime["payload_sha256"] = payload_sha256(runtime["payload"])  # type: ignore[arg-type]
        self.assertFalse(Draft202012Validator(runtime_schema).is_valid(runtime))
        local = envelope("local-one", assistant_body(kind="openai-compatible-local", adapter_id="local-one", qualified=True))
        local["payload"]["qualification_binding"]["expires_at"] = "not-a-time+99:99"  # type: ignore[index]
        local["payload_sha256"] = payload_sha256(local["payload"])  # type: ignore[arg-type]
        self.assertFalse(Draft202012Validator(assistant_schema).is_valid(local))

    def test_deterministic_fake_conformance_outcomes_preserve_null_telemetry(self):
        assistant = DeterministicFakeAssistant()
        expected = {
            "completion": "COMPLETED", "no-change": "NO_CHANGE", "malformed": "MALFORMED",
            "missing": "MISSING",
        }
        for fixture, outcome in expected.items():
            observation = assistant.complete({"fixture": fixture})
            self.assertEqual(observation.outcome, outcome)
            self.assertIsNone(observation.telemetry)
        self.assertEqual(assistant.complete({"fixture": "completion"}).output, {"kind": "fixture-completion"})
        self.assertIsNone(assistant.complete({"fixture": "no-change"}).output)
        self.assertEqual(assistant.cancel({"fixture": "cancel"}).outcome, "CANCELED")
        self.assertEqual(assistant.telemetry({"fixture": "null-telemetry"}).outcome, "NOT_REPORTED")
        runtime = DeterministicFakeRuntime()
        self.assertTrue(all(callable(getattr(runtime, operation)) for operation in runtime.descriptor.operations))
        self.assertIs(AdapterRegistry((runtime,)).compiled_runtime_implementation(
            RuntimeAdapterProfile.from_object(envelope("omp-acp-default-v1", runtime_body()))), runtime)
        self.assertEqual(runtime.invoke("cancel", {"fixture": "completion"}).outcome, "COMPLETED")
        self.assertEqual(runtime.invoke("cancel", {"fixture": "cancel"}).outcome, "CANCELED")
        self.assertIsNone(runtime.invoke("observe", {"fixture": "missing"}).telemetry)
        with self.assertRaisesRegex(ConfigurationError, "unsupported"):
            runtime.invoke("spawn", {"fixture": "completion"})
        with self.assertRaisesRegex(ConfigurationError, "malformed"):
            assistant.complete({"fixture": "completion", "secret": "never"})
