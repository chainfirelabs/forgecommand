"""Registry-driven profile validation: kinds, rules, and the Codex-specific checks live with their implementations."""
from __future__ import annotations

import unittest

from forgecommand.adapter_builtins import CODEX_CLI_KIND, codex_cli_rules
from forgecommand.adapter_contracts import (
    ASSISTANT_PROTOCOL, AdapterConformanceDescriptor, AdapterRegistry, AssistantAdapterProfile, AssistantProfileRules,
    builtin_registry, structural_registry,
)
from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import ConfigurationError
from tests.mock_assistant_adapters import BROKEN, ORBIT, QUILL

DIGEST = "a" * 64
OPS = ("complete", "cancel", "telemetry")


def profile(adapter_id: str, kind: str, *, qualified: bool = True, roles=("planner",), extended: bool = False, executable: str | None = "/opt/x/adapter") -> dict:
    binding = None
    if qualified:
        binding = {"fleet_id": "fleet-one", "manifest_digest": DIGEST, "capability_id": "capability-one", "activation_event_id": "activation-one",
                   "activation_event_digest": DIGEST, "activation_epoch": 1, "qualification_id": "qualification-one", "qualification_digest": DIGEST,
                   "expires_at": "2999-01-01T00:00:00+00:00"}
        if extended:
            binding["qualification_config_digest"] = DIGEST
    payload = {"adapter_id": adapter_id, "adapter_kind": kind, "adapter_protocol": ASSISTANT_PROTOCOL, "executable": executable, "endpoint_binding": None,
               "provider": "any-provider", "model": "any-model", "build": "b1", "harness_digest": DIGEST, "configuration_digest": DIGEST, "roles": list(roles),
               "capabilities": {"structured_output": True, "tools_disabled": True, "read_only": True, "cancellation": True, "offline": False, "usage_reporting": False},
               "limits": {"timeout_seconds": 1, "input_bytes": 1, "output_bytes": 1, "stderr_bytes": 1, "max_concurrency": 1},
               "network_policy": "PROVIDER_REQUIRED", "credential_profile_id": None, "qualification_binding": binding}
    return {"schema_version": "1.0", "object_id": adapter_id, "payload": payload, "payload_sha256": payload_sha256(payload)}


class RegistryDrivenValidationTests(unittest.TestCase):
    def test_an_unregistered_kind_is_refused_and_a_registered_one_accepted(self) -> None:
        body = profile("orbit-one", "acme-orbit-cli")
        with self.assertRaisesRegex(ConfigurationError, "kind or protocol is unsupported"):
            AssistantAdapterProfile.from_object(body)
        registry = builtin_registry().extend([ORBIT])
        self.assertEqual("orbit-one", AssistantAdapterProfile.from_object(body, registry).envelope.object_id)
        self.assertEqual("orbit-one", AssistantAdapterProfile.from_object(body, structural_registry()).envelope.object_id)
        self.assertNotIn("acme-orbit-v1", builtin_registry().identities(), "extending never mutates the built-in registry")

    def test_codex_exemptions_belong_to_the_codex_rules_and_cannot_be_borrowed_by_another_kind(self) -> None:
        registry = builtin_registry().extend([ORBIT])
        # The built-in planner profile may omit a qualification binding only as the Codex kind, planner role.
        AssistantAdapterProfile.from_object(profile("codex-default-v1", CODEX_CLI_KIND, qualified=False))
        with self.assertRaisesRegex(ConfigurationError, "qualification_binding is required"):
            AssistantAdapterProfile.from_object(profile("codex-default-v1", "acme-orbit-cli", qualified=False), registry)
        with self.assertRaisesRegex(ConfigurationError, "qualification_binding is required"):
            AssistantAdapterProfile.from_object(profile("codex-default-v1", CODEX_CLI_KIND, qualified=False, roles=("reviewer",)))
        # The extended reviewer binding is likewise Codex-kind, reviewer-role, named-profile only.
        AssistantAdapterProfile.from_object(profile("codex-environment-review-v1", CODEX_CLI_KIND, roles=("reviewer",), extended=True))
        for adapter_id, kind, roles in (("codex-environment-review-v1", "acme-orbit-cli", ("reviewer",)), ("codex-environment-review-v3", CODEX_CLI_KIND, ("reviewer",)),
                                        ("codex-environment-review-v1", CODEX_CLI_KIND, ("planner",))):
            with self.subTest(adapter_id=adapter_id, kind=kind, roles=roles), self.assertRaisesRegex(ConfigurationError, "extended qualification_binding is ineligible"):
                AssistantAdapterProfile.from_object(profile(adapter_id, kind, roles=roles, extended=True), registry)
        self.assertEqual(("codex-default-v1",), tuple(codex_cli_rules().unbound_ids))

    def test_an_implementation_can_supply_its_own_rules_or_a_validate_profile_hook(self) -> None:
        registry = builtin_registry().extend([ORBIT, QUILL])
        # Orbit declares executable="required": an endpoint-style profile is refused for that kind, accepted by generic Quill rules only with exactly one source.
        with self.assertRaisesRegex(ConfigurationError, "exactly one of executable or endpoint_binding|executable presence"):
            AssistantAdapterProfile.from_object(profile("orbit-two", "acme-orbit-cli", executable=None), registry)
        with self.assertRaisesRegex(ConfigurationError, "exactly one of executable or endpoint_binding"):
            AssistantAdapterProfile.from_object(profile("quill-two", "zeta-quill-cli", executable=None), registry)

        class Hooked:
            descriptor = AdapterConformanceDescriptor("hooked-v1", "assistant", "hooked-cli", ASSISTANT_PROTOCOL, OPS, False)
            def complete(self, request): return None
            def cancel(self, request): return None
            def telemetry(self, request): return None
            def validate_profile(self, profile_type, envelope):
                if envelope.payload["build"] != "required-build":
                    raise ConfigurationError("hooked adapters demand their own build string")
        hooked = builtin_registry().extend([Hooked()])
        with self.assertRaisesRegex(ConfigurationError, "own build string"):
            AssistantAdapterProfile.from_object(profile("hooked-one", "hooked-cli"), hooked)

    def test_descriptors_accept_any_kind_but_still_pin_the_protocol_and_operations(self) -> None:
        AdapterConformanceDescriptor("made-up-v1", "assistant", "made-up-kind", ASSISTANT_PROTOCOL, OPS, True)
        for kwargs in ({"adapter_protocol": "other-v1"}, {"operations": ("complete",)}, {"adapter_kind": "bad kind!"}):
            values = {"implementation_id": "made-up-v1", "profile_type": "assistant", "adapter_kind": "made-up-kind", "adapter_protocol": ASSISTANT_PROTOCOL, "operations": OPS, "supports_offline": True, **kwargs}
            with self.subTest(kwargs), self.assertRaises(ConfigurationError):
                AdapterConformanceDescriptor(**values)

    def test_two_implementations_cannot_claim_the_same_kind_and_descriptor_only_entries_cannot_run(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "duplicate"):
            AdapterRegistry([ORBIT, ORBIT])
        registry = builtin_registry()
        with self.assertRaisesRegex(ConfigurationError, "descriptor-only"):
            registry.compiled_for_id("codex-cli-v1")
        self.assertIs(ORBIT, builtin_registry().extend([ORBIT]).compiled_for_id("acme-orbit-v1"))
        with self.assertRaisesRegex(ConfigurationError, "not compiled in"):
            registry.descriptor("acme-orbit-v1")

    def test_generic_rules_object_is_data_not_a_provider_switch(self) -> None:
        rules = AssistantProfileRules()
        self.assertEqual((frozenset(), frozenset(), None), (rules.unbound_ids, rules.extended_binding_ids, rules.adapter_kind))
        self.assertEqual("broken-cli", BROKEN.descriptor.adapter_kind)
