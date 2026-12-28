"""Pure, versioned assistant and runtime adapter contracts.

Slice 10.3 keeps this module deliberately separate from controller selection,
SQLite, process execution, credential handling, and transport.  It provides
only canonical profile validation plus an in-memory implementation registry
that later slices may bind to durable controller-owned evidence.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Any, Iterable, Literal, Mapping, Protocol

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .environment_contracts import MAX_ITEMS, MAX_TEXT, canonical_json_bytes, payload_sha256
from .errors import ConfigurationError
from .legacy_translation import LEGACY_ASSISTANT_ADAPTER_ID, LEGACY_RUNTIME_ADAPTER_ID


PROFILE_VERSION = "1.0"
ASSISTANT_PROTOCOL = "herdr-structured-assistant-v1"
RUNTIME_PROTOCOL = "acp-1"
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_ROLES = frozenset({"planner", "reviewer"})
_NETWORK_POLICIES = frozenset({"PROVIDER_REQUIRED", "LOCAL_ONLY", "DENY_EXTERNAL"})
_ASSISTANT_CAPABILITIES = frozenset({"structured_output", "tools_disabled", "read_only", "cancellation", "offline", "usage_reporting"})
_RUNTIME_CAPABILITIES = frozenset({"discovery", "readiness", "create", "deliver", "observe", "cancel", "reconcile", "structured_result", "usage_reporting", "offline"})
_RUNTIME_OPERATIONS = ("validate", "discover", "readiness", "prepare", "start", "deliver", "observe", "cancel", "reconcile", "result", "usage")


def _exact(value: Any, fields: frozenset[str], name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigurationError(f"{name} must be an object")
    missing, extra = fields - set(value), set(value) - fields
    if missing or extra:
        detail = f"missing fields: {', '.join(sorted(missing))}" if missing else f"unknown fields: {', '.join(sorted(extra))}"
        raise ConfigurationError(f"{name} {detail}")
    return value


def _freeze_json(value: Any) -> Any:
    """Detach and recursively freeze one canonical JSON value."""
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json(item) for item in value)
    return value


def _thaw_json(value: Any) -> Any:
    """Return a detached JSON-native replay without exposing frozen storage."""
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


def _identifier(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ConfigurationError(f"{name} must be a stable identifier")
    return value


def _digest(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ConfigurationError(f"{name} must be a lowercase SHA-256 digest")
    return value


def _text(value: Any, name: str, *, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigurationError(f"{name} must be bounded safe text")
    return value


def _absolute_path(value: Any, name: str) -> str:
    value = _text(value, name, limit=4096)
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts or str(path) == "/":
        raise ConfigurationError(f"{name} must be a safe absolute path")
    return value


def _aware_time(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ConfigurationError(f"{name} must be timezone-aware ISO-8601")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be timezone-aware ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ConfigurationError(f"{name} must be timezone-aware ISO-8601")
    return parsed.astimezone(UTC).isoformat()


def _validate_schema(kind: str, value: Any) -> None:
    names = {
        "assistant": "assistant-adapter-profile-v1.schema.json",
        "runtime": "runtime-adapter-profile-v1.schema.json",
    }
    try:
        schema = json.loads(files("forgecommand").joinpath("schemas", names[kind]).read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(value)
    except KeyError as exc:
        raise ConfigurationError("unknown adapter profile kind") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"cannot load {kind} adapter schema") from exc
    except ValidationError as exc:
        location = ".".join(str(item) for item in exc.absolute_path) or "document"
        raise ConfigurationError(f"{kind} adapter schema rejected {location}") from exc


@dataclass(frozen=True)
class AdapterEnvelope:
    schema_version: str
    object_id: str
    payload: Mapping[str, Any]
    payload_sha256: str

    @classmethod
    def from_object(cls, value: Any, *, label: str) -> "AdapterEnvelope":
        # canonical_json_bytes first bounds nesting, keys, strings, and bytes
        # before the schema library is asked to traverse the object.
        snapshot = json.loads(canonical_json_bytes(value).decode("utf-8"))
        body = _exact(snapshot, frozenset({"schema_version", "object_id", "payload", "payload_sha256"}), label)
        if body["schema_version"] != PROFILE_VERSION:
            raise ConfigurationError(f"unsupported {label} schema_version")
        object_id = _identifier(body["object_id"], f"{label}.object_id")
        if not isinstance(body["payload"], dict):
            raise ConfigurationError(f"{label}.payload must be an object")
        supplied = _digest(body["payload_sha256"], f"{label}.payload_sha256")
        if supplied != payload_sha256(body["payload"]):
            raise ConfigurationError(f"{label}.payload_sha256 does not match canonical payload")
        return cls(PROFILE_VERSION, object_id, _freeze_json(body["payload"]), supplied)

    def to_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "object_id": self.object_id,
            "payload": _thaw_json(self.payload),
            "payload_sha256": self.payload_sha256,
        }


def _boolean_record(value: Any, fields: frozenset[str], name: str) -> Mapping[str, bool]:
    body = _exact(value, fields, name)
    if any(type(item) is not bool for item in body.values()):
        raise ConfigurationError(f"{name} values must be booleans")
    return body  # type: ignore[return-value]


def _positive_limits(value: Any, fields: frozenset[str], maximums: Mapping[str, int], name: str) -> Mapping[str, int]:
    body = _exact(value, fields, name)
    for field, maximum in maximums.items():
        item = body[field]
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= maximum:
            raise ConfigurationError(f"{name}.{field} is outside the supported bound")
    return body  # type: ignore[return-value]


def _endpoint_binding(value: Any) -> Mapping[str, str]:
    fields = frozenset({"manifest_id", "manifest_digest", "endpoint_id", "target_sha256", "catalog_observation_id", "catalog_observation_digest", "model_id"})
    body = _exact(value, fields, "AssistantAdapterProfile.endpoint_binding")
    for name in ("manifest_id", "endpoint_id", "catalog_observation_id", "model_id"):
        _identifier(body[name], f"AssistantAdapterProfile.endpoint_binding.{name}")
    for name in ("manifest_digest", "target_sha256", "catalog_observation_digest"):
        _digest(body[name], f"AssistantAdapterProfile.endpoint_binding.{name}")
    return body  # type: ignore[return-value]


def _qualification_binding(value: Any) -> Mapping[str, Any]:
    fields = frozenset({"fleet_id", "manifest_digest", "capability_id", "activation_event_id", "activation_event_digest", "activation_epoch", "qualification_id", "qualification_digest", "expires_at"})
    extended = fields | {"qualification_config_digest"}
    if not isinstance(value, Mapping) or frozenset(value) not in {fields, extended}:
        raise ConfigurationError("AssistantAdapterProfile.qualification_binding fields are invalid")
    body = dict(value)
    for name in ("fleet_id", "capability_id", "activation_event_id", "qualification_id"):
        _identifier(body[name], f"AssistantAdapterProfile.qualification_binding.{name}")
    for name in ("manifest_digest", "activation_event_digest", "qualification_digest"):
        _digest(body[name], f"AssistantAdapterProfile.qualification_binding.{name}")
    epoch = body["activation_epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ConfigurationError("AssistantAdapterProfile.qualification_binding.activation_epoch is invalid")
    _aware_time(body["expires_at"], "AssistantAdapterProfile.qualification_binding.expires_at")
    if "qualification_config_digest" in body:
        _digest(body["qualification_config_digest"], "AssistantAdapterProfile.qualification_binding.qualification_config_digest")
    return body


@dataclass(frozen=True)
class AssistantAdapterProfile:
    envelope: AdapterEnvelope

    @classmethod
    def from_object(cls, value: Any, registry: "AdapterRegistry | None" = None) -> "AssistantAdapterProfile":
        """Validate the kind-independent shape, then ask the registry for kind rules.

        ``registry=None`` means the compiled-in built-in kinds only.  A kind the
        registry does not know is refused; which kinds exist is registry data,
        not a closed set in this module.
        """
        _validate_schema("assistant", value)
        env = AdapterEnvelope.from_object(value, label="AssistantAdapterProfile")
        p = env.payload
        fields = frozenset({"adapter_id", "adapter_kind", "adapter_protocol", "executable", "endpoint_binding", "provider", "model", "build", "harness_digest", "configuration_digest", "roles", "capabilities", "limits", "network_policy", "credential_profile_id", "qualification_binding"})
        _exact(p, fields, "AssistantAdapterProfile.payload")
        if _identifier(p["adapter_id"], "AssistantAdapterProfile.adapter_id") != env.object_id:
            raise ConfigurationError("AssistantAdapterProfile adapter_id must equal object_id")
        _identifier(p["adapter_kind"], "AssistantAdapterProfile.adapter_kind")
        if p["adapter_protocol"] != ASSISTANT_PROTOCOL:
            raise ConfigurationError("AssistantAdapterProfile kind or protocol is unsupported")
        (registry or builtin_registry()).validate_profile("assistant", env)
        for name in ("provider", "model", "build"):
            _text(p[name], f"AssistantAdapterProfile.{name}")
        for name in ("harness_digest", "configuration_digest"):
            _digest(p[name], f"AssistantAdapterProfile.{name}")
        roles = p["roles"]
        if not isinstance(roles, tuple) or not roles or len(roles) > len(_ROLES) or set(roles) - _ROLES or len(set(roles)) != len(roles):
            raise ConfigurationError("AssistantAdapterProfile.roles is invalid")
        _boolean_record(p["capabilities"], _ASSISTANT_CAPABILITIES, "AssistantAdapterProfile.capabilities")
        _positive_limits(p["limits"], frozenset({"timeout_seconds", "input_bytes", "output_bytes", "stderr_bytes", "max_concurrency"}), {"timeout_seconds": 86400, "input_bytes": 1048576, "output_bytes": 1048576, "stderr_bytes": 1048576, "max_concurrency": 64}, "AssistantAdapterProfile.limits")
        if p["network_policy"] not in _NETWORK_POLICIES:
            raise ConfigurationError("AssistantAdapterProfile.network_policy is invalid")
        if p["credential_profile_id"] is not None:
            _identifier(p["credential_profile_id"], "AssistantAdapterProfile.credential_profile_id")
        capabilities = p["capabilities"]
        if not all(capabilities[name] for name in ("structured_output", "tools_disabled", "read_only", "cancellation")):
            raise ConfigurationError("AssistantAdapterProfile mandatory safety capabilities must be true")
        return cls(env)

    @property
    def digest(self) -> str:
        return self.envelope.payload_sha256

    def to_object(self) -> dict[str, Any]:
        return self.envelope.to_object()


@dataclass(frozen=True)
class RuntimeAdapterProfile:
    envelope: AdapterEnvelope

    @classmethod
    def from_object(cls, value: Any, registry: "AdapterRegistry | None" = None) -> "RuntimeAdapterProfile":
        _validate_schema("runtime", value)
        env = AdapterEnvelope.from_object(value, label="RuntimeAdapterProfile")
        p = env.payload
        fields = frozenset({"runtime_adapter_id", "adapter_kind", "adapter_protocol", "executable", "executable_digest", "build", "configuration_digest", "capabilities", "limits", "sandbox", "command_policy", "credential_profile_id"})
        _exact(p, fields, "RuntimeAdapterProfile.payload")
        if _identifier(p["runtime_adapter_id"], "RuntimeAdapterProfile.runtime_adapter_id") != env.object_id:
            raise ConfigurationError("RuntimeAdapterProfile runtime_adapter_id must equal object_id")
        _identifier(p["adapter_kind"], "RuntimeAdapterProfile.adapter_kind")
        if p["adapter_protocol"] != RUNTIME_PROTOCOL:
            raise ConfigurationError("RuntimeAdapterProfile kind or protocol is unsupported")
        (registry or builtin_registry()).validate_profile("runtime", env)
        _absolute_path(p["executable"], "RuntimeAdapterProfile.executable")
        for name in ("executable_digest", "configuration_digest"):
            _digest(p[name], f"RuntimeAdapterProfile.{name}")
        _text(p["build"], "RuntimeAdapterProfile.build")
        _boolean_record(p["capabilities"], _RUNTIME_CAPABILITIES, "RuntimeAdapterProfile.capabilities")
        _positive_limits(p["limits"], frozenset({"message_bytes", "file_bytes", "attempt_write_bytes", "output_bytes", "runtime_seconds", "max_concurrency"}), {"message_bytes": 1048576, "file_bytes": 1048576, "attempt_write_bytes": 16777216, "output_bytes": 2097152, "runtime_seconds": 86400, "max_concurrency": 64}, "RuntimeAdapterProfile.limits")
        if p["sandbox"] != "bubblewrap-networkless-v1" or p["command_policy"] != "beta-2.0-v1":
            raise ConfigurationError("RuntimeAdapterProfile sandbox or command_policy is unsupported")
        if p["credential_profile_id"] is not None:
            raise ConfigurationError("RuntimeAdapterProfile credential_profile_id must be null")
        if not all(p["capabilities"][name] for name in ("discovery", "readiness", "create", "deliver", "observe", "cancel", "reconcile", "structured_result", "offline")):
            raise ConfigurationError("RuntimeAdapterProfile mandatory operation capabilities must be true")
        return cls(env)

    @property
    def digest(self) -> str:
        return self.envelope.payload_sha256

    def to_object(self) -> dict[str, Any]:
        return self.envelope.to_object()


@dataclass(frozen=True)
class LegacyAdapterSelection:
    """Compatibility selection only; it does not route or persist anything."""

    planner_adapter_id: str = LEGACY_ASSISTANT_ADAPTER_ID
    reviewer_adapter_id: str = LEGACY_ASSISTANT_ADAPTER_ID
    runtime_adapter_id: str | None = None
    runtime_transport: str = "herdr-tui"


def normalize_legacy_adapter_selection(value: Mapping[str, Any] | None = None) -> LegacyAdapterSelection:
    """Return the stable IDs implicit in the pre-10.3 Codex/OMP behavior.

    The optional mapping is intentionally tiny so this pure compatibility shim
    cannot become an alternate configuration parser.  It accepts only the
    current runtime transport spelling and never probes an executable or a
    service.  ``herdr-tui`` remains a legacy controller path; its later
    runtime cutover is deliberately not implied by normalization.
    """
    if value is None:
        return LegacyAdapterSelection()
    body = _exact(value, frozenset({"omp_execution_transport"}), "legacy adapter selection")
    transport = body["omp_execution_transport"]
    if transport not in {"acp", "herdr-tui"}:
        raise ConfigurationError("legacy omp_execution_transport is unsupported")
    return LegacyAdapterSelection(runtime_adapter_id=LEGACY_RUNTIME_ADAPTER_ID if transport == "acp" else None, runtime_transport=transport)


ProfileType = Literal["assistant", "runtime"]


@dataclass(frozen=True)
class AdapterConformanceDescriptor:
    implementation_id: str
    profile_type: ProfileType
    adapter_kind: str
    adapter_protocol: str
    operations: tuple[str, ...]
    supports_offline: bool

    def __post_init__(self) -> None:
        _identifier(self.implementation_id, "adapter implementation_id")
        if self.profile_type not in {"assistant", "runtime"}:
            raise ConfigurationError("adapter profile type is invalid")
        if not isinstance(self.supports_offline, bool) or not self.operations or len(self.operations) > MAX_ITEMS or len(set(self.operations)) != len(self.operations):
            raise ConfigurationError("adapter conformance operations are invalid")
        _identifier(self.adapter_kind, "adapter kind")
        expected = (ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry")) if self.profile_type == "assistant" else (RUNTIME_PROTOCOL, _RUNTIME_OPERATIONS)
        if self.adapter_protocol != expected[0] or self.operations != expected[1]:
            raise ConfigurationError("adapter conformance descriptor is unsupported")


class AdapterImplementation(Protocol):
    descriptor: AdapterConformanceDescriptor


class ProfileRules:
    """Kind-specific profile rules supplied by an adapter implementation.

    The generic profile shape (identifiers, digests, limits, mandatory safety
    capabilities) is validated by the profile classes.  Everything that is
    specific to one adapter kind lives in a rules object, so a provider or
    runtime name never appears in the generic validation path.
    """

    profile_type: ProfileType

    def validate(self, envelope: AdapterEnvelope) -> None:  # pragma: no cover - interface
        raise NotImplementedError


@dataclass(frozen=True)
class AssistantProfileRules(ProfileRules):
    """Default assistant rules: a CLI or a local endpoint, always Fleet-qualified.

    ``executable`` is ``"required"`` for CLI adapters, ``"forbidden"`` for
    endpoint adapters, and ``"optional"`` otherwise (exactly one of an
    executable path or an endpoint binding must then be present).  Identifiers
    in ``unbound_ids`` may omit the qualification binding for the named roles;
    identifiers in ``extended_binding_ids`` may carry the ten-field binding for
    the named roles.  Both are empty unless an implementation opts in.
    """

    executable: str = "optional"
    local_only: bool = False
    unbound_ids: frozenset[str] = frozenset()
    unbound_roles: tuple[str, ...] = ()
    unbound_id_pattern: str | None = None    # profile ids matching this pattern are built-in compatibility profiles too (a planner profile named for its own configuration digest)
    extended_binding_ids: frozenset[str] = frozenset()
    extended_binding_roles: tuple[str, ...] = ()
    adapter_kind: str | None = None
    profile_type: ProfileType = "assistant"

    def validate(self, envelope: AdapterEnvelope) -> None:
        p = envelope.payload
        has_executable, has_endpoint = p["executable"] is not None, p["endpoint_binding"] is not None
        if self.executable == "required" and not has_executable or self.executable == "forbidden" and has_executable:
            raise ConfigurationError("AssistantAdapterProfile executable presence does not match its adapter kind")
        if has_executable == has_endpoint:
            raise ConfigurationError("AssistantAdapterProfile must declare exactly one of executable or endpoint_binding")
        if has_executable:
            _absolute_path(p["executable"], "AssistantAdapterProfile.executable")
        else:
            _endpoint_binding(p["endpoint_binding"])
        roles = p["roles"]
        qualification = p["qualification_binding"]
        if qualification is None:
            named = envelope.object_id in self.unbound_ids or (self.unbound_id_pattern is not None and re.fullmatch(self.unbound_id_pattern, envelope.object_id) is not None)
            if not (named and self.adapter_kind == p["adapter_kind"] and roles == self.unbound_roles):
                raise ConfigurationError("AssistantAdapterProfile qualification_binding is required outside built-in compatibility profiles")
        else:
            binding = _qualification_binding(qualification)
            if "qualification_config_digest" in binding and not (
                    envelope.object_id in self.extended_binding_ids
                    and self.adapter_kind == p["adapter_kind"] and roles == self.extended_binding_roles):
                raise ConfigurationError("AssistantAdapterProfile extended qualification_binding is ineligible")
        if self.local_only or (has_endpoint and not has_executable):
            if p["network_policy"] not in {"LOCAL_ONLY", "DENY_EXTERNAL"} or p["credential_profile_id"] is not None:
                raise ConfigurationError("AssistantAdapterProfile local v1 must be unauthenticated and local-only")


@dataclass(frozen=True)
class RuntimeProfileRules(ProfileRules):
    """Default runtime rules: the networkless sandbox and command-policy envelope."""

    profile_type: ProfileType = "runtime"

    def validate(self, envelope: AdapterEnvelope) -> None:
        p = envelope.payload
        if p["sandbox"] != "bubblewrap-networkless-v1" or p["command_policy"] != "beta-2.0-v1":
            raise ConfigurationError("RuntimeAdapterProfile sandbox or command_policy is unsupported")


class AdapterRegistry:
    """A registry of compiled-in and allowlisted implementations, not a plugin loader.

    The registry never imports anything.  The allowlist loader
    (``adapter_allowlist``) resolves digest-pinned entries and hands the
    resulting objects here.  Profile validation is delegated to the rules that
    belong to the profile's ``(profile_type, adapter_kind)``: explicit
    ``profile_rules`` first, then an implementation-provided
    ``validate_profile`` hook, then the generic defaults for a registered kind.
    """

    def __init__(self, implementations: Iterable[AdapterImplementation | AdapterConformanceDescriptor],
                 *, profile_rules: Mapping[tuple[str, str], ProfileRules] | None = None):
        entries: dict[str, AdapterConformanceDescriptor] = {}
        compiled: dict[str, AdapterImplementation] = {}
        dispatches: set[tuple[ProfileType, str, str]] = set()
        for implementation in implementations:
            descriptor = implementation if isinstance(implementation, AdapterConformanceDescriptor) else implementation.descriptor
            if descriptor.implementation_id in entries:
                raise ConfigurationError("duplicate adapter implementation_id")
            dispatch = (descriptor.profile_type, descriptor.adapter_kind, descriptor.adapter_protocol)
            if dispatch in dispatches:
                raise ConfigurationError("duplicate adapter implementation dispatch")
            entries[descriptor.implementation_id] = descriptor
            # Descriptors are catalog metadata only.  A compiled registration
            # must truthfully expose every operation it advertises.
            if not isinstance(implementation, AdapterConformanceDescriptor):
                self._require_callable_operations(implementation, descriptor)
                compiled[descriptor.implementation_id] = implementation
            dispatches.add(dispatch)
        self._entries = entries
        self._compiled = compiled
        self._rules = dict(profile_rules or {})

    def validate_profile(self, profile_type: ProfileType, envelope: AdapterEnvelope) -> None:
        """Apply the registered rules for this profile's kind or refuse it."""
        kind = envelope.payload["adapter_kind"]
        rules = self._rules.get((profile_type, kind))
        if rules is None:
            for descriptor in self._entries.values():
                if descriptor.profile_type == profile_type and descriptor.adapter_kind == kind:
                    implementation = self._compiled.get(descriptor.implementation_id)
                    hook = getattr(implementation, "validate_profile", None)
                    if callable(hook):
                        hook(profile_type, envelope)
                        rules = _NO_FURTHER_RULES
                    else:
                        rules = AssistantProfileRules() if profile_type == "assistant" else RuntimeProfileRules()
                    break
        if rules is None:
            label = "AssistantAdapterProfile" if profile_type == "assistant" else "RuntimeAdapterProfile"
            raise ConfigurationError(f"{label} kind or protocol is unsupported")
        rules.validate(envelope)

    def extend(self, implementations: Iterable[AdapterImplementation | AdapterConformanceDescriptor],
               *, profile_rules: Mapping[tuple[str, str], ProfileRules] | None = None) -> "AdapterRegistry":
        """Return a new registry holding this one's entries plus the given ones."""
        merged_rules = dict(self._rules)
        merged_rules.update(profile_rules or {})
        items: list[AdapterImplementation | AdapterConformanceDescriptor] = []
        for implementation_id, descriptor in self._entries.items():
            items.append(self._compiled.get(implementation_id, descriptor))
        items.extend(implementations)
        return AdapterRegistry(items, profile_rules=merged_rules)

    def compiled_for_id(self, implementation_id: str) -> AdapterImplementation:
        """Return the exact compiled object for an implementation ID."""
        descriptor = self.descriptor(implementation_id)
        return self._compiled_for(descriptor)

    def descriptor(self, implementation_id: str) -> AdapterConformanceDescriptor:
        try:
            return self._entries[_identifier(implementation_id, "adapter implementation_id")]
        except KeyError as exc:
            raise ConfigurationError("adapter implementation is not compiled in") from exc

    def identities(self) -> tuple[str, ...]:
        return tuple(sorted(self._entries))

    def assistant_implementation(self, profile: AssistantAdapterProfile) -> AdapterConformanceDescriptor:
        descriptor = self._implementation_for("assistant", profile.envelope.payload["adapter_kind"], profile.envelope.payload["adapter_protocol"])
        self._check_assistant_consistency(profile, descriptor)
        return descriptor

    def runtime_implementation(self, profile: RuntimeAdapterProfile) -> AdapterConformanceDescriptor:
        descriptor = self._implementation_for("runtime", profile.envelope.payload["adapter_kind"], profile.envelope.payload["adapter_protocol"])
        self._check_runtime_consistency(profile, descriptor)
        return descriptor

    def compiled_assistant_implementation(self, profile: AssistantAdapterProfile) -> AdapterImplementation:
        """Return the exact compiled registration after normal profile checks."""
        descriptor = self.assistant_implementation(profile)
        return self._compiled_for(descriptor)

    def compiled_runtime_implementation(self, profile: RuntimeAdapterProfile) -> AdapterImplementation:
        """Return the exact compiled registration after normal profile checks."""
        descriptor = self.runtime_implementation(profile)
        return self._compiled_for(descriptor)

    def _compiled_for(self, descriptor: AdapterConformanceDescriptor) -> AdapterImplementation:
        try:
            implementation = self._compiled[descriptor.implementation_id]
        except KeyError as exc:
            raise ConfigurationError("adapter implementation is descriptor-only") from exc
        self._require_callable_operations(implementation, descriptor)
        return implementation

    @staticmethod
    def _require_callable_operations(implementation: AdapterImplementation, descriptor: AdapterConformanceDescriptor) -> None:
        if any(not callable(getattr(implementation, operation, None)) for operation in descriptor.operations):
            raise ConfigurationError("adapter implementation does not provide every advertised callable operation")

    @staticmethod
    def _check_assistant_consistency(profile: AssistantAdapterProfile, descriptor: AdapterConformanceDescriptor) -> None:
        capabilities = profile.envelope.payload["capabilities"]
        required = {"complete": capabilities["structured_output"], "cancel": capabilities["cancellation"], "telemetry": capabilities["usage_reporting"]}
        if any(required[name] and name not in descriptor.operations for name in required) or (capabilities["offline"] and not descriptor.supports_offline):
            raise ConfigurationError("assistant profile capabilities are inconsistent with implementation")

    @staticmethod
    def _check_runtime_consistency(profile: RuntimeAdapterProfile, descriptor: AdapterConformanceDescriptor) -> None:
        capabilities = profile.envelope.payload["capabilities"]
        required = {"discover": capabilities["discovery"], "readiness": capabilities["readiness"], "prepare": capabilities["create"], "start": capabilities["create"], "deliver": capabilities["deliver"], "observe": capabilities["observe"], "cancel": capabilities["cancel"], "reconcile": capabilities["reconcile"], "result": capabilities["structured_result"], "usage": capabilities["usage_reporting"]}
        if any(required[name] and name not in descriptor.operations for name in required) or (capabilities["offline"] and not descriptor.supports_offline):
            raise ConfigurationError("runtime profile capabilities are inconsistent with implementation")

    def _implementation_for(self, profile_type: ProfileType, adapter_kind: str, adapter_protocol: str) -> AdapterConformanceDescriptor:
        for descriptor in self._entries.values():
            if descriptor.profile_type == profile_type and descriptor.adapter_kind == adapter_kind and descriptor.adapter_protocol == adapter_protocol:
                return descriptor
        raise ConfigurationError("adapter profile has no compiled-in implementation")


class _StructuralRegistry(AdapterRegistry):
    """Replay-only registry: validate shape, digests, and bindings but not kind rules.

    Kind rules were applied when a profile was registered.  Re-reading durable
    evidence must keep working after an allowlist changes, while the canonical
    form and digest of every stored profile are still re-proven.
    """

    def validate_profile(self, profile_type: Any, envelope: Any) -> None:
        return None


_STRUCTURAL_REGISTRY = _StructuralRegistry(())


def structural_registry() -> AdapterRegistry:
    return _STRUCTURAL_REGISTRY


class _NoFurtherRules(ProfileRules):
    profile_type = "assistant"

    def validate(self, envelope: AdapterEnvelope) -> None:
        return None


_NO_FURTHER_RULES = _NoFurtherRules()
_BUILTIN_REGISTRY: AdapterRegistry | None = None


def builtin_registry() -> AdapterRegistry:
    """The compiled-in implementations and the kind rules for the shipped built-ins.

    The shipped kinds and their rules live in ``adapter_builtins``; this module
    stays kind-neutral.  The result is immutable and cached.
    """
    global _BUILTIN_REGISTRY
    if _BUILTIN_REGISTRY is None:
        from .adapter_builtins import BUILTIN_DESCRIPTORS, BUILTIN_PROFILE_RULES
        _BUILTIN_REGISTRY = AdapterRegistry(BUILTIN_DESCRIPTORS, profile_rules=BUILTIN_PROFILE_RULES)
    return _BUILTIN_REGISTRY


@dataclass(frozen=True)
class FakeAdapterObservation:
    """Deterministic conformance observation; telemetry is deliberately nullable."""

    outcome: Literal["COMPLETED", "NO_CHANGE", "MALFORMED", "MISSING", "CANCELED", "NOT_REPORTED"]
    output: Mapping[str, Any] | None
    telemetry: None = None


_BUILTIN_NAMES = frozenset({"DeterministicFakeAssistant", "DeterministicFakeRuntime"})


def __getattr__(name: str) -> Any:
    """Keep the historical import path for the reference fakes.

    They are defined in ``adapter_builtins`` (an implementation module); this
    module stays free of any provider or runtime name.
    """
    if name in _BUILTIN_NAMES:
        from . import adapter_builtins
        return getattr(adapter_builtins, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
