from __future__ import annotations

import contextlib
import contextvars
import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .capabilities import is_known_tier, is_legacy_tier, normalize_tier
from .errors import ConfigurationError
from .filecache import StatKeyedCache
from .inference_policy import InferenceNetworkPolicy, active_grant_check, is_cleartext_refusal, is_loopback_host, static_host_refusal
from .legacy_translation import (
    LEGACY_DEFAULT_TIER, LEGACY_SETTINGS_DEFAULTS as _DEFAULTS, LEGACY_SETTINGS_KEYS as _LEGACY_KEYS, LEGACY_TIERS,
    legacy_routing, validate_environment_reviewer_form,
)
from .project_sources import GitHost, ProjectRoot
from .runtime.omp import PaneLaunchFiles, parse_pane_launch_files
from .writable_folders import WritableFolder


CAPABILITY_TIERS = LEGACY_TIERS
_SETTINGS_CACHE = StatKeyedCache()
_OBJECT_CACHE = StatKeyedCache()
# 1.2 is the first dispatch-eligible endpoint form; 1.3 is the same plus the optional per-endpoint ``identity_sources`` (D-018).
ELIGIBLE_ENDPOINT_SCHEMAS = ("1.2", "1.3")
IDENTITY_ENGINES = ("docker", "podman")
MAX_IDENTITY_FILES = 16
_CONTAINER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX_OMP_CONTEXT_TOKENS = 262144
MAX_OMP_OUTPUT_TOKENS = 16384
MAX_ENDPOINT_PICTURES = 4           # FC-32.4: the most pictures one request may carry to a local model that reads them (the same bound as the tools' attachment)


@dataclass(frozen=True)
class InferenceEndpoint:
    """A configured local model endpoint, never an inferred remote provider."""

    endpoint_id: str
    url: str
    harness: str
    model_identity: str
    served_model_id: str
    model_roles: tuple[str, ...]
    context_capacity: int
    supports_developer_role: bool | None
    supports_multiple_system_messages: bool | None
    max_output_tokens: int | None
    slots: int
    capability_tier: str
    cost_rank: int
    max_risk: str
    optional: bool
    # 1.2 is the dispatch-eligible form.  Older forms are retained solely for
    # existing legacy work and can never satisfy an EnvironmentSpec decision.
    schema_version: str
    provider: str | None
    build: str | None
    catalog_digest: str | None
    config_digest: str | None
    harness_digest: str | None
    resource_profile: str | None
    # Stage 13 (D-018): where this endpoint's harness and configuration identity is OBSERVED from (schema 1.3 only), held as
    # canonical JSON so the frozen endpoint stays hashable.  It is never part of the qualification identity itself.
    identity_sources_json: str | None = None
    # The legacy spelling a configuration file used for ``capability_tier`` (None when it already used the current name).  The
    # tier itself is always held by its current name; this only lets ``doctor`` tell the operator a file still uses an old one.
    declared_tier: str | None = None
    # FC-32.4: a local model that can read pictures.  Off by default; nothing changes until an operator sets it AND the Fleet's picture case (role ``vision``) has passed for this
    # endpoint.  ``max_pictures`` bounds how many pictures one request may carry to this endpoint.
    accepts_images: bool = False
    max_pictures: int = 1
    # R21-ENDPOINT-FILE-DIGESTS (schema 1.3 only): the path and sha256 of each configuration file behind ``config_digest``, never contents, as canonical JSON.
    # Like ``identity_sources`` it is never part of the qualified identity.  It is kept as written; ``config_files`` offers it only when it hashes to ``config_digest``.
    config_files_json: str | None = None

    def __post_init__(self) -> None:
        if is_legacy_tier(self.capability_tier):
            object.__setattr__(self, "declared_tier", self.capability_tier)
        if is_known_tier(self.capability_tier):
            object.__setattr__(self, "capability_tier", normalize_tier(self.capability_tier))

    @property
    def identity_sources(self) -> dict[str, Any] | None:
        return None if self.identity_sources_json is None else json.loads(self.identity_sources_json)

    @property
    def config_files(self) -> list[dict[str, str]] | None:
        """The stored per-file list, only when its hash is the recorded ``config_digest`` (a list that does not explain it is ignored, never refused)."""
        if self.config_files_json is None or not isinstance(self.config_digest, str):
            return None
        files = json.loads(self.config_files_json)
        rendered = json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")     # as canonical_json_bytes renders it
        return files if hashlib.sha256(rendered).hexdigest() == self.config_digest else None

    @property
    def environment_eligible(self) -> bool:
        return self.schema_version in ELIGIBLE_ENDPOINT_SCHEMAS

    def environment_identity(self) -> dict[str, object]:
        if not self.environment_eligible:
            raise ConfigurationError("legacy inference endpoint is ineligible for EnvironmentSpec")
        return {
            "endpoint_id": self.endpoint_id, "provider": self.provider,
            "build": self.build, "catalog_digest": self.catalog_digest,
            "config_digest": self.config_digest, "harness": self.harness,
            "harness_digest": self.harness_digest,
            "resource_profile": self.resource_profile,
            "model_identity": self.model_identity, "served_model_id": self.served_model_id,
        }

    def validate(self, policy: InferenceNetworkPolicy | None = None, disabled: list[tuple[str, str]] | None = None) -> None:
        """Refuse a malformed endpoint.  ``disabled`` is passed only by the load path: an endpoint whose only fault is cleartext (plain HTTP off loopback without
        the full plain-HTTP authorization) is then appended to it as (endpoint id, reason) and kept, instead of stopping the load; the connect-time checks
        refuse it, so nothing is ever sent.  Every other fault still raises."""
        if not self.endpoint_id or not self.harness or not self.model_identity or not self.served_model_id:
            raise ConfigurationError("inference endpoint identity fields must be non-empty")
        if type(self.accepts_images) is not bool:
            raise ConfigurationError(f"inference endpoint {self.endpoint_id!r}: accepts_images must be true or false (it is false when left out)")
        if isinstance(self.max_pictures, bool) or not isinstance(self.max_pictures, int) or not 1 <= self.max_pictures <= MAX_ENDPOINT_PICTURES:
            raise ConfigurationError(f"inference endpoint {self.endpoint_id!r}: max_pictures must be a whole number from 1 to {MAX_ENDPOINT_PICTURES} (it is 1 when left out)")
        if self.accepts_images:
            try:
                require_allowed_inference_url(self.url, policy, "inference endpoint URL")
            except ConfigurationError as exc:
                raise ConfigurationError(f"inference endpoint {self.endpoint_id!r} sets accepts_images, but its address is not on this machine or a declared private network ({exc}). "
                                         "Pictures are only ever sent to a local model: remove accepts_images, or point the endpoint at a local address.") from exc
            if "vision" not in self.model_roles:
                raise ConfigurationError(f"inference endpoint {self.endpoint_id!r} sets accepts_images, so its model_roles must also list \"vision\": the picture check is qualified "
                                         "like any other role before the endpoint is sent a picture. Add \"vision\" to model_roles, draft the next Fleet version and qualify it.")
        require_allowed_inference_url(self.url, policy, "inference endpoint URL", disabled=disabled, name=self.endpoint_id)
        if not self.model_roles or any(not role for role in self.model_roles):
            raise ConfigurationError("inference endpoint model_roles must be non-empty")
        if (
            isinstance(self.context_capacity, bool) or not isinstance(self.context_capacity, int)
            or not 1 <= self.context_capacity <= MAX_OMP_CONTEXT_TOKENS
            or isinstance(self.slots, bool) or not isinstance(self.slots, int) or self.slots < 1
            or isinstance(self.cost_rank, bool) or not isinstance(self.cost_rank, int) or self.cost_rank < 0
        ):
            raise ConfigurationError("inference endpoint capacity and cost must be positive")
        # Schema 1.0 pools and the legacy single-endpoint alias deliberately
        # retain unknown OMP catalog metadata for backwards-compatible reads.
        # ACP launch rejects that unknown state; only schema 1.1 is executable.
        known_omp_metadata = (
            self.supports_developer_role,
            self.supports_multiple_system_messages,
            self.max_output_tokens,
        )
        if any(value is not None for value in known_omp_metadata):
            if type(self.supports_developer_role) is not bool or type(self.supports_multiple_system_messages) is not bool:
                raise ConfigurationError("inference endpoint OMP compatibility flags must be booleans")
            if (
                isinstance(self.max_output_tokens, bool) or not isinstance(self.max_output_tokens, int)
                or not 1 <= self.max_output_tokens <= min(self.context_capacity, MAX_OMP_OUTPUT_TOKENS)
            ):
                raise ConfigurationError("inference endpoint max_output_tokens is outside the OMP bound")
        if self.capability_tier not in CAPABILITY_TIERS:
            raise ConfigurationError("inference endpoint capability_tier is unsupported; use basic, standard or advanced")
        if self.max_risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ConfigurationError("inference endpoint max_risk is unsupported")
        if self.schema_version not in {"1.0", "1.1", *ELIGIBLE_ENDPOINT_SCHEMAS}:
            raise ConfigurationError("inference endpoint schema_version is unsupported")
        if self.identity_sources_json is not None:
            if self.schema_version != "1.3":
                raise ConfigurationError("inference endpoint identity_sources need inference_endpoints schema 1.3")
            validate_identity_sources(json.loads(self.identity_sources_json))
        if self.config_files_json is not None:
            if self.schema_version != "1.3":
                raise ConfigurationError("inference endpoint config_files need inference_endpoints schema 1.3")
            validate_config_files(json.loads(self.config_files_json), self.endpoint_id)
        if self.environment_eligible:
            identity_fields = (self.provider, self.build, self.catalog_digest, self.config_digest,
                               self.harness_digest, self.resource_profile)
            if any(not isinstance(value, str) or not value.strip() for value in identity_fields):
                raise ConfigurationError("EnvironmentSpec endpoint identity is incomplete")
            if any(len(value) != 64 or any(char not in "0123456789abcdef" for char in value)
                   for value in (self.catalog_digest, self.config_digest, self.harness_digest)):
                raise ConfigurationError("EnvironmentSpec endpoint identity digest is invalid")


def _absolute_path(value: Any, label: str) -> str:
    if (not isinstance(value, str) or not value.strip() or value != value.strip() or "\0" in value or len(value) > 4096
            or not os.path.isabs(value) or os.path.normpath(value) != value):
        raise ConfigurationError(f"{label} must be a normalized absolute path")
    return value


def validate_identity_sources(value: Any) -> dict[str, Any]:
    """The exact shape of an endpoint's ``identity_sources`` (D-018); returns it unchanged.  Either part may be absent."""
    if not isinstance(value, dict) or not value or set(value) - {"harness", "configuration"}:
        raise ConfigurationError("identity_sources must be an object with a harness and/or configuration source")
    harness = value.get("harness")
    if harness is not None:
        if not isinstance(harness, dict) or harness.get("kind") not in {"container-image", "file"}:
            raise ConfigurationError("identity_sources.harness.kind must be container-image or file")
        if harness["kind"] == "container-image":
            if set(harness) != {"kind", "engine", "container"} or harness["engine"] not in IDENTITY_ENGINES or not isinstance(harness["container"], str) \
                    or not _CONTAINER_NAME.fullmatch(harness["container"]):
                raise ConfigurationError("identity_sources.harness container-image needs engine docker or podman and a plain container name")
        else:
            if set(harness) != {"kind", "path"}:
                raise ConfigurationError("identity_sources.harness file needs exactly kind and path")
            _absolute_path(harness["path"], "identity_sources.harness.path")
    configuration = value.get("configuration")
    if configuration is not None:
        if not isinstance(configuration, dict) or set(configuration) != {"kind", "paths"} or configuration["kind"] != "files":
            raise ConfigurationError("identity_sources.configuration must be {kind: files, paths: [...]}")
        paths = configuration["paths"]
        if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_IDENTITY_FILES or len(set(paths)) != len(paths):
            raise ConfigurationError(f"identity_sources.configuration.paths must list 1 to {MAX_IDENTITY_FILES} distinct paths")
        for item in paths:
            _absolute_path(item, "identity_sources.configuration path")
    return value


_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def validate_config_files(value: Any, endpoint_id: str) -> list[dict[str, str]]:
    """The exact shape of an endpoint's ``config_files`` (path and sha256 per configuration file); returns it unchanged.  Whether it matches the
    recorded digest is not checked here: a list that does not is ignored by ``InferenceEndpoint.config_files``, so it never stops the controller."""
    def well_formed(item: Any) -> bool:
        if not isinstance(item, dict) or set(item) != {"path", "sha256"} or not isinstance(item["sha256"], str) or not _SHA256.fullmatch(item["sha256"]):
            return False
        try:
            _absolute_path(item["path"], "path")
        except ConfigurationError:
            return False
        return True
    if (not isinstance(value, list) or not 1 <= len(value) <= MAX_IDENTITY_FILES or not all(well_formed(item) for item in value)
            or len({item["path"] for item in value}) != len(value)):
        raise ConfigurationError(f"inference endpoint {endpoint_id!r}: config_files must list 1 to {MAX_IDENTITY_FILES} configuration files, each once, "
                                 "as exactly a normalized absolute path and a sha256 of 64 lowercase hex digits (leave the field out to have none)")
    return value


DEFAULT_RUNTIME_DIR = ".runtime"
CONTAINER_WORKSPACE_ROOT = "/var/lib/forgecommand-projects"      # FC-41.4-W1a: the controller image's own volume for projects (HOME there is a throwaway /tmp)


def default_workspace_root() -> Path:
    """Where projects live without a ``workspace_root``: the image's projects volume when the image says so (FORGECOMMAND_CONTAINER is exactly "1"), else ``~/dev/projects``."""
    if os.environ.get("FORGECOMMAND_CONTAINER") == "1":
        return Path(CONTAINER_WORKSPACE_ROOT)
    return Path.home() / "dev" / "projects"
DEFAULT_WORKSPACE_POLICY_PROFILE = "personal_private"


def require_allowed_inference_url(url: Any, policy: InferenceNetworkPolicy | None, label: str, *, disabled: list[tuple[str, str]] | None = None,
                                  name: str | None = None) -> None:
    """Every inference URL (primary, utility, pool entry, either schema path) must be credential-free HTTP to loopback (FR-31) or, only
    when the controller configuration declares an ``inference_network_policy`` (D-021), to a declared private target under that policy.

    This is the static half of the rule.  The connect-time half (a DNS name's answers must all be declared, and the connection is made to the
    checked address) lives in ``inference_policy.connect_checked`` and runs on every outbound call.

    Every refusal raises, so a change that would ADD an insecure endpoint (model change, answer model, qualification run) is refused.  Only the load of
    controller.json passes ``disabled``: a cleartext-kind refusal is then recorded there as (``name`` or ``label``, reason) and the URL is kept, disabled.
    """
    if not isinstance(url, str) or not url.strip():
        raise ConfigurationError(f"{label} must be a non-empty string")
    try:
        parsed = urlparse(url.strip())
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigurationError(f"{label} is not a valid URL") from exc
    if not (parsed.scheme == "http" and is_loopback_host(host)):
        if policy is not None and parsed.scheme == "https" and port is None:
            raise ConfigurationError(f"{label} is an https:// URL without a port. Write the port the model server listens on, such as https://192.0.2.10:8443/v1, "
                                     "and the same port in inference_network_policy.tls.")
        reason = static_host_refusal(policy, host, parsed.scheme, port)
        if reason is not None:
            if disabled is not None and is_cleartext_refusal(policy, host, parsed.scheme, port):
                entry = (name or label, f"{label} {reason}")
                if entry not in disabled:
                    disabled.append(entry)
            else:
                raise ConfigurationError(f"{label} {reason}")
    reject_url_credentials(url, label)


# A path segment the shipped configuration and its example use to say "fill this in": a configuration still holding it is refused at load, not later by a health check.
PLACEHOLDER_SEGMENT = "CHANGE_ME"


_UNSET_AGENT_PATHS_OK: contextvars.ContextVar[bool] = contextvars.ContextVar("unset_agent_paths_ok", default=False)


@contextlib.contextmanager
def allowing_unset_agent_paths():
    """While active, a configuration whose agent tool paths are still the shipped placeholder (or absent) loads, so ``setup setting`` can write the real ones."""
    token = _UNSET_AGENT_PATHS_OK.set(True)
    try:
        yield
    finally:
        _UNSET_AGENT_PATHS_OK.reset(token)


def _required_text(body: dict[str, Any], key: str, why: str) -> str:
    """A key that has no safe built-in value: absent or non-string stops loading with a plain-language reason (FR-31)."""
    command = f"forgecommand setup setting {key} --set /absolute/path/on/this/host"
    if key not in body:
        if _UNSET_AGENT_PATHS_OK.get():
            return f"/absolute/path/{PLACEHOLDER_SEGMENT}/{key}"
        raise ConfigurationError(
            f"controller config is missing {key!r}. {why} There is no built-in default because a default would name a path on "
            f"one developer's machine; set it with: {command}"
        )
    value = body[key]
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ConfigurationError(f"controller config {key} must be a non-empty string path. Set it with: {command}")
    if PLACEHOLDER_SEGMENT in value.replace("\\", "/").split("/") and not _UNSET_AGENT_PATHS_OK.get():
        raise ConfigurationError(
            f"controller config {key} still holds the placeholder {value!r} that the shipped configuration carries. Nothing can be started with a path that is not real; "
            f"set it to the absolute path on this host with: {command}"
        )
    return value


def _integer(body: dict[str, Any], key: str, default: int) -> int:
    value = body.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigurationError(f"controller config {key} must be a whole number")
    return value


def _names_primary_url(body: dict[str, Any]) -> bool:
    return "inference_primary_url" in body or _LEGACY_KEYS["primary_url"] in body


def _qualification_parallel(body: dict[str, Any]) -> int:
    value = _integer(body, "qualification_parallel", 2)
    if not 1 <= value <= 8:
        raise ConfigurationError("controller config qualification_parallel must be a whole number from 1 to 8; to drop it and go back to the default, run: forgecommand setup setting repair")
    return value


def reject_url_credentials(url: Any, label: str) -> None:
    """Refuse ``user:password@host`` URLs: credentials in a URL are copied into backups, logs, and diagnostics (FR-13)."""
    try:
        parsed = urlparse(str(url))
        embedded = parsed.username is not None or parsed.password is not None or "@" in parsed.netloc
    except ValueError:
        embedded = True
    if embedded:
        raise ConfigurationError(
            f"{label} must not embed credentials (user:password@host). Credentials in a URL would be copied into backups, logs, and "
            "diagnostics; remove them from the URL and supply any key through the worker's own credential store."
        )


_SERVICE_UNIT = re.compile(r"^[A-Za-z0-9:._@][A-Za-z0-9:._@-]{0,127}$")


_REMOTE_MACHINE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
CONTAINER_NAME = _CONTAINER_NAME      # FC-49r4c R9: a local entry's container uses the pattern of worker/services.py ServiceEntry.container
_REMOTE_SERVICE = re.compile(r"^[a-z][a-z0-9-]{0,47}$")


@dataclass(frozen=True)
class LocalUnitSource:
    """FC-46d: restart telemetry is read from a systemd unit on this controller's own machine."""

    unit: str
    system: bool
    container: str | None = None    # FC-49r4c R9: the container the unit runs in the foreground; its own memory group judges the run


@dataclass(frozen=True)
class MachineServiceSource:
    """FC-46d: restart telemetry is read from the report of an enrolled machine, for the model service it declares under this name."""

    machine: str
    service: str


def _service_units(value: Any, endpoint_ids: set[str]) -> tuple[tuple[str, str, bool], ...]:
    """``qualification_service_units`` from controller.json (D-029): {endpoint id: {"unit": "name.service", "system": false}}; absent means none.

    FC-46d: an entry may instead name a service on an enrolled machine, {"machine": "example-machine", "service": "model-a"}.  Only the local form is returned here (the same
    three-part tuple as before); ``machine_service_sources`` returns the other."""
    return _parse_service_units(value, endpoint_ids)[0]


def machine_service_sources(value: Any, endpoint_ids: set[str]) -> tuple[tuple[str, str, str], ...]:
    """(endpoint id, machine id, service name) for each machine-form entry of ``qualification_service_units``."""
    return _parse_service_units(value, endpoint_ids)[1]


def local_service_containers(value: Any, endpoint_ids: set[str]) -> tuple[tuple[str, str], ...]:
    """FC-49r4c R9: (endpoint id, container name) for each local entry of ``qualification_service_units`` that names a container.  A parallel accessor, so ``_service_units`` keeps its three-part tuples."""
    return _parse_service_units(value, endpoint_ids)[2]


def _parse_service_units(value: Any, endpoint_ids: set[str]) -> tuple[tuple[tuple[str, str, bool], ...], tuple[tuple[str, str, str], ...], tuple[tuple[str, str], ...]]:
    if value is None:
        return (), (), ()
    if not isinstance(value, dict):
        raise ConfigurationError('controller config qualification_service_units must be an object such as {"my-endpoint": {"unit": "model-server.service"}}')
    found: list[tuple[str, str, bool]] = []
    remote: list[tuple[str, str, str]] = []
    boxes: list[tuple[str, str]] = []
    for endpoint_id, entry in sorted(value.items()):
        if endpoint_id not in endpoint_ids:
            raise ConfigurationError(f"controller config qualification_service_units names {endpoint_id!r}, which is not a configured inference endpoint")
        if isinstance(entry, dict) and "machine" in entry:
            if set(entry) != {"machine", "service"}:
                raise ConfigurationError(f'controller config qualification_service_units[{endpoint_id!r}] names a machine, so it must be exactly {{"machine": "example-machine", "service": "model-a"}} '
                                         'with no "unit", "system" or "container" beside them; use {"unit": "name.service"} alone for a service on this machine')
            machine, service = entry["machine"], entry["service"]
            if not isinstance(machine, str) or not _REMOTE_MACHINE.fullmatch(machine) or not isinstance(service, str) or not _REMOTE_SERVICE.fullmatch(service):
                raise ConfigurationError(f'controller config qualification_service_units[{endpoint_id!r}] needs an enrolled machine ID (lower-case letters, digits and dashes) and the service name that machine lists, '
                                         'for example {"machine": "example-machine", "service": "model-a"}')
            remote.append((endpoint_id, machine, service))
            continue
        if not isinstance(entry, dict) or set(entry) - {"unit", "system", "container"} or "unit" not in entry:
            raise ConfigurationError(f'controller config qualification_service_units[{endpoint_id!r}] must be {{"unit": "name.service"}} with an optional "system": true and an optional "container": "name", '
                                     'or {"machine": "example-machine", "service": "model-a"} for a service on an enrolled machine')
        unit, system = entry["unit"], entry.get("system", False)
        if not isinstance(unit, str) or not _SERVICE_UNIT.fullmatch(unit) or not isinstance(system, bool):
            raise ConfigurationError(f"controller config qualification_service_units[{endpoint_id!r}] needs a valid systemd unit name and a true/false system flag")
        if "container" in entry:
            container = entry["container"]
            if not isinstance(container, str) or not CONTAINER_NAME.fullmatch(container):
                raise ConfigurationError(f"controller config qualification_service_units[{endpoint_id!r}] needs a container name of letters, digits, dots, dashes and underscores (starting with a letter or digit), as the container engine lists it")
            boxes.append((endpoint_id, container))
        found.append((endpoint_id, unit, system))
    return tuple(found), tuple(remote), tuple(boxes)


def _workspace_root(root: Path, value: Any) -> Path | None:
    """``workspace_root`` from controller.json: absent means the default; otherwise an absolute folder that is not the controller root or a parent of it."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ConfigurationError("controller config workspace_root must be a folder path such as ~/dev/projects")
    candidate = Path(value.strip()).expanduser()
    if not candidate.is_absolute():
        raise ConfigurationError(f"controller config workspace_root ({value!r}) must be an absolute path or start with ~/ (for example ~/dev/projects)")
    resolved = candidate.resolve()
    if resolved == Path(resolved.anchor) or resolved == Path.home().resolve() or resolved == root or resolved in root.parents or resolved.is_relative_to(root):
        raise ConfigurationError(f"controller config workspace_root ({value!r}) must be a dedicated projects folder: not the filesystem root, your home folder, or the controller root or a parent or child of it")
    return resolved


def check_review_adapter(review_adapter: Any) -> None:
    """The load-time check of ``environment_review_adapter`` (also run by ``setup setting repair``); raises ``ConfigurationError``."""
    if (not isinstance(review_adapter, dict)
            or review_adapter.get("schema_version") not in {"1.0", "1.1", "2.0"}
            or not isinstance(review_adapter.get("enabled"), bool)):
        raise ConfigurationError(
            "environment_review_adapter is invalid: it must be an object with a supported schema_version and a true/false "
            "enabled. The disabled form is exactly {\"schema_version\": \"1.0\", \"enabled\": false}; omit the key to get "
            "that default. Run forgecommand setup setting repair (it shows what it changes first), then restart the controller.")
    if review_adapter["enabled"] and review_adapter["schema_version"] == "1.0":
        if set(review_adapter) != {"schema_version", "enabled", "endpoint_id", "timeout_seconds"} or not isinstance(review_adapter.get("endpoint_id"), str) or not review_adapter["endpoint_id"] or not isinstance(review_adapter.get("timeout_seconds"), int) or isinstance(review_adapter["timeout_seconds"], bool) or not 1 <= review_adapter["timeout_seconds"] <= 30:
            raise ConfigurationError("environment_review_adapter enabled form is invalid")
    elif review_adapter["enabled"]:
        required_review_fields = {
            "schema_version", "enabled", "transport", "capability_id", "endpoint_id",
            "executable", "model", "reasoning_effort", "timeout_seconds",
        }
        if (set(review_adapter) != required_review_fields
                or not validate_environment_reviewer_form(review_adapter)
                or any(not isinstance(review_adapter.get(field), str) or not review_adapter[field].strip()
                       for field in ("capability_id", "endpoint_id", "executable"))
                or ("/" in review_adapter["executable"] and not Path(review_adapter["executable"]).is_absolute())
                or not isinstance(review_adapter.get("timeout_seconds"), int)
                or isinstance(review_adapter["timeout_seconds"], bool)
                or not 30 <= review_adapter["timeout_seconds"] <= 300):
            raise ConfigurationError(f"environment_review_adapter {legacy_routing().cli_label} form is invalid")
    elif set(review_adapter) != {"schema_version", "enabled"}:
        raise ConfigurationError(
            "environment_review_adapter disabled form is invalid: when enabled is false the object may contain only "
            "schema_version and enabled, so reviewer settings must be removed. Use exactly "
            "{\"schema_version\": \"1.0\", \"enabled\": false} (or omit the key), then retry.")


def _protected_folders(root: Path, workspace_root: Path | None) -> list[tuple[str, str, bool]]:
    """The folders no configured directory may be, contain or lie inside: the controller root and the workspace root (each as written and resolved), and the home folder as itself or a parent."""
    workspace = (workspace_root if workspace_root is not None else default_workspace_root()).expanduser()
    protected = [("the controller root", str(item), True) for item in {root, root.resolve()}] + [("the workspace root", str(item), True) for item in {workspace, workspace.resolve()}]
    return protected + [("the home folder", str(item), False) for item in {Path.home(), Path.home().resolve()}]


def _directory_grant_roots(root: Path, workspace_root: Path | None, value: Any) -> tuple[str, ...]:
    """``directory_grant_roots`` from controller.json (FC-32.2): absent or empty means no directory can ever be shared.  Each root is checked (``directory_grants.load_roots``); a bad one stops the start with a message naming the key."""
    if value is None or value == []:
        return ()
    from .directory_grants import DirectoryGrantError, load_roots
    try:
        return load_roots(value, protected=_protected_folders(root, workspace_root))
    except DirectoryGrantError as exc:
        raise ConfigurationError(str(exc)) from None


def _writable_folders(root: Path, workspace_root: Path | None, value: Any) -> tuple[WritableFolder, ...]:
    """``writable_folders`` from controller.json (FC-37.13a): absent or empty means no folder can receive work.  Each entry is checked (``writable_folders.load``); a bad one stops the start with a message naming the key and the entry."""
    if value is None or value == []:
        return ()
    from .directory_grants import DirectoryGrantError
    from .writable_folders import load
    try:
        return load(value, protected=_protected_folders(root, workspace_root))
    except DirectoryGrantError as exc:
        raise ConfigurationError(str(exc)) from None


def _project_roots(root: Path, workspace_root: Path | None, value: Any) -> tuple[ProjectRoot, ...]:
    """``project_roots`` from controller.json (PX-1h-1): absent or empty means no folder can be added from.  Each entry is checked (``project_sources.load_roots``); a bad one stops the start naming the key and the entry."""
    if value is None or value == []:
        return ()
    from .directory_grants import DirectoryGrantError
    from .project_sources import load_roots
    try:
        return load_roots(value, protected=_protected_folders(root, workspace_root))
    except DirectoryGrantError as exc:
        raise ConfigurationError(str(exc)) from None


def _project_git_hosts(value: Any) -> tuple[GitHost, ...]:
    """``project_git_hosts`` from controller.json (PX-1h-1): absent or empty means no Git host is approved.  Each entry is checked (``project_sources.load_git_hosts``)."""
    if value is None or value == []:
        return ()
    from .directory_grants import DirectoryGrantError
    from .project_sources import load_git_hosts
    try:
        return load_git_hosts(value)
    except DirectoryGrantError as exc:
        raise ConfigurationError(str(exc)) from None


def _project_size_cap(value: Any) -> int:
    """``project_size_cap_mib`` from controller.json (PX-1h-1): absent means the default, 2048."""
    from .directory_grants import DirectoryGrantError
    from .project_sources import SIZE_DEFAULT, check_size_cap
    if value is None:
        return SIZE_DEFAULT
    try:
        return check_size_cap(value)
    except DirectoryGrantError as exc:
        raise ConfigurationError(str(exc)) from None


WORKSPACE_ESTIMATE_DEFAULT = 2 * 1024 ** 3
WORKSPACE_ESTIMATE_MAX = 1024 ** 4


def _workspace_estimate(value: Any) -> int:
    """``workspace_estimate_default_bytes`` from controller.json: absent means 2 GiB; otherwise a whole number of bytes from 1 to 1 TiB."""
    if value is None:
        return WORKSPACE_ESTIMATE_DEFAULT
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= WORKSPACE_ESTIMATE_MAX:
        raise ConfigurationError("controller config workspace_estimate_default_bytes must be a whole number of bytes from 1 to 1099511627776 (1 TiB); 2147483648 (2 GiB) unless changed")
    return value


def _api_allow_origins(value: Any) -> tuple[str, ...]:
    """``api_allow_origins`` from controller.json (NF3f): absent or empty means none.  Each entry is checked by the one origin check (``workstation_setup.validate_api_allow_origins``); a bad one stops the start naming the key."""
    if value is None or value == []:
        return ()
    from .workstation_setup import validate_api_allow_origins
    try:
        return tuple(validate_api_allow_origins(value))
    except ConfigurationError as exc:
        raise ConfigurationError(str(exc).removeprefix("setup: ")) from None


def _trusted_proxies(value: Any) -> tuple[str, ...]:
    """``trusted_proxies`` from controller.json: absent or empty means none (only a proxy on this machine is believed).  Each entry is checked by ``workstation_setup.validate_trusted_proxies``."""
    if value is None or value == []:
        return ()
    from .workstation_setup import validate_trusted_proxies
    try:
        return tuple(validate_trusted_proxies(value))
    except ConfigurationError as exc:
        raise ConfigurationError(str(exc).removeprefix("setup: ")) from None


@dataclass(frozen=True)
class WebTls:
    """FC-WEB-HTTPS ``web_tls`` in controller.json: how the authenticated listener serves the web app.  ``off`` (the default; also what an absent key means) is the listener as it was;
    ``own`` serves TLS 1.3 with a certificate the controller's own web authority issues for ``names`` (see ``web_authority``).  Nothing here is a secret."""

    mode: str = "off"
    names: tuple[str, ...] = ()


def _web_tls(value: Any) -> WebTls:
    """``web_tls`` from controller.json: absent means off.  Otherwise an object with ``mode`` (off or own) and, for own, the confirmed ``names``; anything else stops the start naming the key
    (never a guess toward plain HTTP on the network)."""
    if value is None:
        return WebTls()
    from .web_authority import MODES, WebAuthorityError, normalize_names
    if not isinstance(value, dict) or set(value) - {"mode", "names"}:
        raise ConfigurationError('web_tls must be an object such as {"mode": "own", "names": ["forgecommand.example.test"]} (keys: mode, names)')
    mode = value.get("mode", "off")
    if mode not in MODES:
        raise ConfigurationError(f"web_tls mode must be one of {', '.join(MODES)}")
    names = value.get("names", [])
    if mode == "off":
        if names not in ([], None):
            raise ConfigurationError("web_tls names are only used with mode own; remove them or set the mode to own")
        return WebTls()
    try:
        return WebTls("own", normalize_names(names))
    except WebAuthorityError as exc:
        raise ConfigurationError("web_tls: " + str(exc)) from None


def _contained_path(root: Path, body: dict[str, Any], key: str, default: str) -> Path:
    """A configured path that must stay strictly inside the controller root (FR-14, FR-31).

    Restore, backup, and every state writer join these onto the root, so a ``..`` segment, an absolute path
    elsewhere, or a symlink that leaves the root would let a copied configuration write outside the tree the
    operator chose.  Unknown or non-string values fail closed.
    """
    value = body.get(key, default)
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ConfigurationError(f"controller config {key} must be a non-empty path string")
    candidate = Path(os.path.normpath(root / value))
    try:
        inside = candidate.resolve().is_relative_to(root) and candidate.resolve() != root
    except (OSError, RuntimeError):
        inside = False
    if not inside:
        raise ConfigurationError(
            f"controller config {key} ({value!r}) must be a path inside the controller root {root}. "
            "A path that leaves the root could make a restore or backup write outside the directory you chose; use a relative path such as "
            f"{default!r}."
        )
    return candidate


@dataclass(frozen=True)
class Settings:
    root: Path
    database: Path
    registry: Path
    policies: Path
    retry_policy: Path
    results_dir: Path
    worktrees_dir: Path
    integration_dir: Path
    runtime_dir: Path
    rollout_mode: str
    herdr_session: str | None       # the configured name of the optional pane-based runtime's session (its legacy spelling is `herdr_session`); None when none is configured
    legacy_pane_runtime_enabled: bool   # the optional pane-based runtime is off unless this is true (Stage 17b.1, D-030)
    worker_limit: int
    qualification_parallel: int     # how many servers' qualification runs guided setup may run at once (1 to 8, default 2)
    inference_slots: int
    inference_primary_url: str
    inference_utility_url: str | None   # the optional utility model's address; None (the default) means none is configured
    inference_utility_enabled: bool
    inference_primary_endpoint_id: str
    inference_primary_harness: str
    inference_primary_model_identity: str
    inference_primary_served_model_id: str
    inference_primary_model_roles: tuple[str, ...]
    inference_primary_context_capacity: int
    inference_endpoints: tuple[InferenceEndpoint, ...]
    environment_review_adapter: dict[str, Any]
    omp_executable: str
    omp_configuration_root: Path
    omp_execution_transport: str
    omp_execution_protocol_version: int
    omp_execution_sandbox: str
    omp_execution_command_policy: str
    # "implicit": an older database is migrated when the controller starts (the workstation default).
    # "explicit": it is refused until `forgecommand upgrade apply` runs (containers and new installs).
    schema_upgrade: str = "implicit"
    # FR-09: "isolated" gives each ACP worker an empty network namespace whose only way out is the configured
    # inference endpoint (through a controller-owned bridge); "host" keeps the host network namespace.
    omp_execution_network: str = "isolated"
    # FR-36: a changed result whose task declares no required checks is refused at verification (an empty check list would
    # pass without verifying anything) unless the operator opts in here.
    allow_unchecked_results: bool = False
    # FC-27.2 (D-077): how long a security-assessment run may take before the controller ends the step as an error (TIMEOUT); the default is 6 hours.
    assessment_run_timeout_seconds: int = 21_600
    # FC-43c2a: how often, while work runs on a local endpoint, the controller reads that endpoint's server and holds the endpoint if it is no longer the qualified one; 0 turns the watch off.
    model_watch_seconds: int = 300
    # FC-PX-9 R2-M3: a requested "start ready parts" the controller has not performed within this many hours (it was stopped, paused or draining) is dropped, not performed late.
    environment_advance_request_hours: int = 24
    # AUTH-08: the controller's own https listener sends Strict-Transport-Security only when an administrator turns this on (never on plain http); read when the listener starts.
    listener_strict_transport_security: bool = False
    # AUTH-12: how many days a remembered sign-in lasts (0 to 30; 7 days unused ends it sooner); 0 means remembering is not offered.  Applies at the next use of each sign-in.
    remembered_sign_in_days: int = 30
    # D-021: absent keeps the loopback-only rule exactly; present declares the private targets inference traffic may reach.
    inference_network_policy: InferenceNetworkPolicy | None = None
    # SOL-MAX H-05 h05b1: endpoints (id, or the setting's name for a bare URL) whose plain-HTTP address lacks the full plain-HTTP authorization, with the plain reason.  They
    # still load and stay in ``inference_endpoints`` so Fleet references hold; the connect-time check sends nothing to them.  Empty when none.
    disabled_endpoints: tuple[tuple[str, str], ...] = ()
    # FC-47e3: endpoints marked ``"retired": true`` in controller.json.  They are NOT in ``inference_endpoints`` (so no picker, router or probe ever sees them); they stay
    # declared so an id that stored records name still resolves to what it was (see ``find_endpoint``).  Empty when none.
    retired_endpoints: tuple[InferenceEndpoint, ...] = ()
    # False when the configuration names no model at all (S-F3): the primary-model fields above are then neutral placeholders and there is no endpoint.
    inference_primary_configured: bool = True
    # D-023: the one folder where a request may create a new project (absent means ``~/dev/projects``), and the operating-policy
    # profile such a project is registered with.  Nothing outside this folder is ever created.
    workspace_root: Path | None = None
    workspace_policy_profile: str = DEFAULT_WORKSPACE_POLICY_PROFILE
    # D-029: which systemd unit serves each endpoint, as (endpoint id, unit, is a system unit).  The restart telemetry of a qualification is
    # read from it.  Absent means the controller does not know, and requalifying from the dashboard is then not offered (it fails closed).
    qualification_service_units: tuple[tuple[str, str, bool], ...] = ()
    # FC-46d: the machine-form entries of the same setting, as (endpoint id, machine id, service name): the telemetry is read from that machine's reports instead of a local unit.
    qualification_machine_services: tuple[tuple[str, str, str], ...] = ()
    # FC-49r4c R9: (endpoint id, container name) for the local entries that name the container their unit runs.
    qualification_service_containers: tuple[tuple[str, str], ...] = ()
    # FC-32.2: the folders a work project's owner may allow agents to read (read-only).  Empty by default: nothing can be shared until the operator lists a folder here.  Set only in this file; never from
    # the web page, a settings import or an agent.  Every entry was checked when the file was read (``directory_grants.load_roots``).
    directory_grant_roots: tuple[str, ...] = ()
    web_tls: WebTls = WebTls()                    # FC-WEB-HTTPS: how the authenticated listener serves the web app (off by default; own = TLS 1.3 with the controller's web authority); read by serve at start
    trusted_proxies: tuple[str, ...] = ()         # addresses or CIDR networks of gateways whose X-Forwarded-For is believed (beyond this machine); none by default; read by serve at start
    api_allow_origins: tuple[str, ...] = ()       # NF3f: browser origins (scheme://host[:port]) that may use the authenticated listener through a proxy; none by default; read by serve
    project_roots: tuple[ProjectRoot, ...] = ()              # PX-1h-1: folders a person may add a project from, and who may (controller.json project_roots; none by default)
    project_git_hosts: tuple[GitHost, ...] = ()              # PX-1h-1: the approved Git hosts for adding a project (controller.json project_git_hosts; none by default)
    workspace_estimate_default_bytes: int = 2147483648       # FC-PX-11 S2b (ECO-D-121(b)): the default estimate of a job's workspace, carried to the worker in the job grant (1 byte to 1 TiB; 2 GiB unless changed)
    project_size_cap_mib: int = 2048                         # PX-1h-1: the largest an added project may be, in MiB (1 to 102400)
    writable_folders: tuple[WritableFolder, ...] = ()       # FC-37.13a: folders where a person may later receive an approved result (controller.json writable_folders; none by default; set on the host only)
    legacy_pane_launch_files: PaneLaunchFiles | None = None  # R21-PANE-NEUTRAL: the pane runtime's launch files (legacy_pane_runtime.launch_files); None when none are listed

    def service_unit(self, endpoint_id: str) -> tuple[str, bool] | None:
        """(unit, is a system unit) for an endpoint from ``qualification_service_units``, or None when none is configured."""
        for configured, unit, system in self.qualification_service_units:
            if configured == endpoint_id:
                return unit, system
        return None

    def service_container(self, endpoint_id: str) -> str | None:
        """FC-49r4c R9: the container the endpoint's local unit runs, or None when its entry names none."""
        for configured, container in self.qualification_service_containers:
            if configured == endpoint_id:
                return container
        return None

    def telemetry_source(self, endpoint_id: str) -> LocalUnitSource | MachineServiceSource | None:
        """FC-46d: where an endpoint's restart telemetry is read: a unit on this machine, a service on an enrolled machine, or None when neither is configured (the run then fails closed)."""
        local = self.service_unit(endpoint_id)
        if local is not None:
            return LocalUnitSource(local[0], local[1], self.service_container(endpoint_id))
        for configured, machine, service in self.qualification_machine_services:
            if configured == endpoint_id:
                return MachineServiceSource(machine, service)
        return None

    def workspace_directory(self) -> Path:
        """The resolved folder new projects are created in (``workspace_root`` from controller.json, default ``~/dev/projects``, or the projects volume in the controller image)."""
        return (self.workspace_root if self.workspace_root is not None else default_workspace_root()).expanduser().resolve()

    def network_policy_options(self) -> dict[str, Any]:
        """Keyword arguments that hand the declared policy to an outbound client; empty (so the call is unchanged) without a policy."""
        return {} if self.inference_network_policy is None else {"policy": self.inference_network_policy}

    def endpoint(self, endpoint_id: str) -> InferenceEndpoint:
        for endpoint in self.inference_endpoints:
            if endpoint.endpoint_id == endpoint_id:
                return endpoint
        raise ConfigurationError(f"unknown configured inference endpoint: {endpoint_id}")

    def find_endpoint(self, endpoint_id: str) -> tuple[InferenceEndpoint, bool]:
        """``(endpoint, retired)`` for a stored id: an active endpoint first, then a retired one; raises like ``endpoint`` when neither declares it."""
        for endpoint in self.retired_endpoints:
            if endpoint.endpoint_id == endpoint_id:
                return endpoint, True
        return self.endpoint(endpoint_id), False

    def endpoint_urls(self) -> dict[str, str]:
        """The ``{endpoint_id: url}`` map of every configured inference endpoint: what the isolated worker's bridge hands the machine-grant check."""
        return {endpoint.endpoint_id: endpoint.url for endpoint in self.inference_endpoints}

    @classmethod
    def from_root(cls, root: str | Path) -> "Settings":
        root_path = Path(root).expanduser().resolve()
        config_path = root_path / "config" / "controller.json"

        def load() -> "Settings":
            try:
                body = json.loads(config_path.read_text(encoding="utf-8"))
            except FileNotFoundError as exc:
                raise ConfigurationError(
                    f"cannot load controller config {config_path}: {root_path} is not a ForgeCommand controller folder (it has no config/controller.json). "
                    "Next: run forgecommand setup wizard to set one up here, or pass --root with the folder of the controller you mean.") from exc
            except (OSError, json.JSONDecodeError) as exc:
                hint = " Next: run forgecommand setup restore controller (it shows the saved copy it would put back and writes nothing until you confirm)." if isinstance(exc, json.JSONDecodeError) else ""
                raise ConfigurationError(f"cannot load controller config {config_path}: {exc}.{hint}") from exc
            return cls.from_body(root_path, body)

        # The controller re-reads its configuration every maintenance cycle; an unchanged file (FR-39 stat-keyed cache)
        # yields an equal Settings without parsing and validating it again.  The one mutable field is copied per caller.
        if _UNSET_AGENT_PATHS_OK.get():
            return load()       # a lenient load is never cached: the strict loader must still refuse the placeholder
        shared = _SETTINGS_CACHE.get(config_path, load, scope=cls)
        return replace(shared, environment_review_adapter=copy.deepcopy(shared.environment_review_adapter))

    @classmethod
    def from_body(cls, root_path: Path, body: Any) -> "Settings":
        """Validate an already-parsed controller.json for ``root_path`` (restore plans check a backup's config before writing anything)."""
        if not isinstance(body, dict):
            raise ConfigurationError("controller config must be a JSON object. Next: run forgecommand setup restore controller (it shows the saved copy it would put back and writes nothing until you confirm).")
        root_path = Path(root_path).expanduser().resolve()
        if body.get("rollout_mode") not in {"SHADOW", "BRANCH_PUSH", "CHANGE_REQUEST", "LOW_RISK_AUTO", "POLICY_AUTONOMY"}:
            raise ConfigurationError("invalid rollout_mode")
        model_identity = body.get(
            "inference_primary_model_identity",
            body.get(_LEGACY_KEYS["model_identity"], _DEFAULTS["model_identity"]),
        )
        served_model_id = body.get(
            "inference_primary_served_model_id", str(model_identity).rsplit("/", 1)[-1],
        )
        model_roles = body.get(
            "inference_primary_model_roles",
            body.get(_LEGACY_KEYS["model_roles"], list(_DEFAULTS["model_roles"])),
        )
        context_capacity = body.get(
            "inference_primary_context_capacity",
            body.get(_LEGACY_KEYS["context_capacity"], _DEFAULTS["context_capacity"]),
        )
        endpoint_id = body.get("inference_primary_endpoint_id", _DEFAULTS["endpoint_id"])
        harness = body.get("inference_primary_harness", _DEFAULTS["harness"])
        primary_url = body.get(
            "inference_primary_url", body.get(_LEGACY_KEYS["primary_url"], _DEFAULTS["primary_url"])
        )
        # The utility model is an option: off unless the configuration turns it on, and with no assumed address.
        utility_url = body.get("inference_utility_url", body.get(_LEGACY_KEYS["utility_url"]))
        qualification_parallel = _qualification_parallel(body)
        utility_enabled = body.get("inference_utility_enabled", False)
        allow_unchecked_results = body.get("allow_unchecked_results", False)
        if not isinstance(allow_unchecked_results, bool):
            raise ConfigurationError("allow_unchecked_results must be true or false")
        assessment_timeout = _integer(body, "assessment_run_timeout_seconds", 21_600)
        if not 900 <= assessment_timeout <= 172_800:
            raise ConfigurationError("controller config assessment_run_timeout_seconds must be between 900 (15 minutes) and 172800 (2 days)")
        advance_hours = _integer(body, "environment_advance_request_hours", 24)
        if not 1 <= advance_hours <= 168:
            raise ConfigurationError("controller config environment_advance_request_hours must be between 1 and 168 (one week). Nothing was changed; a start request older than this is dropped and asked for again")
        strict_transport = body.get("listener_strict_transport_security", False)
        if not isinstance(strict_transport, bool):
            raise ConfigurationError("controller config listener_strict_transport_security must be true or false. Change it with: forgecommand setup setting listener_strict_transport_security --set true")
        remembered_days = _integer(body, "remembered_sign_in_days", 30)
        if not 0 <= remembered_days <= 30:
            raise ConfigurationError("controller config remembered_sign_in_days must be between 0 (not offered) and 30. Change it with: forgecommand setup setting remembered_sign_in_days --set DAYS")
        model_watch = _integer(body, "model_watch_seconds", 300)
        if model_watch != 0 and not 60 <= model_watch <= 3600:
            raise ConfigurationError("controller config model_watch_seconds must be 0 (the watch is off) or between 60 (1 minute) and 3600 (1 hour). Nothing was changed; the watch only reads the model server, it never stops work")
        omp_executable = _required_text(body, "omp_executable", "It is the OMP program workers are launched with.")
        omp_configuration_root = _required_text(body, "omp_configuration_root", "It is the directory holding the worker's OMP configuration.")
        network_policy = InferenceNetworkPolicy.from_body(body["inference_network_policy"]) if "inference_network_policy" in body else None
        disabled_endpoints: list[tuple[str, str]] = []
        for label, candidate_url in (("inference_primary_url", primary_url), ("inference_utility_url", utility_url)):
            # With a pool and no explicit primary address, the address is the pool entry's (checked below with the entry); the placeholder is never judged.
            if candidate_url is not None and not (label == "inference_primary_url" and "inference_endpoints" in body and not _names_primary_url(body)):
                require_allowed_inference_url(candidate_url, network_policy, label, disabled=disabled_endpoints)
        if "omp_execution" not in body:
            raise ConfigurationError(
                "controller configuration is missing the required omp_execution block; without it the legacy "
                "unsandboxed herdr-tui launch could be selected silently. Run `forgecommand setup wizard` "
                "to write the controller configuration with the sandboxed settings, then retry."
            )
        execution = body["omp_execution"]
        if not isinstance(execution, dict) or execution.get("schema_version") != "1.0":
            raise ConfigurationError("omp_execution must be a schema version 1.0 object")
        transport = execution.get("transport")
        protocol_version = execution.get("protocol_version")
        sandbox = execution.get("sandbox")
        command_policy = execution.get("command_policy")
        if transport not in {"herdr-tui", "acp"}:
            raise ConfigurationError("omp_execution.transport must be herdr-tui or acp")
        if protocol_version != 1:
            raise ConfigurationError("omp_execution.protocol_version must be 1")
        if sandbox != "bubblewrap":
            raise ConfigurationError("omp_execution.sandbox must be bubblewrap")
        if command_policy != "beta-2.0-v1":
            raise ConfigurationError("omp_execution.command_policy is unsupported")
        network = execution.get("network", "isolated")
        if network not in {"isolated", "host"}:
            raise ConfigurationError(
                'omp_execution.network must be "isolated" (the worker reaches only its inference endpoint; the safe default) '
                'or "host" (the worker shares the host network, so it can reach the controller\'s own API)'
            )
        if not isinstance(model_identity, str) or not model_identity.strip():
            raise ConfigurationError("inference_primary_model_identity must be a non-empty string")
        for name, value in (
            ("inference_primary_served_model_id", served_model_id),
            ("inference_primary_endpoint_id", endpoint_id),
            ("inference_primary_harness", harness),
            ("inference_primary_url", primary_url),
            ("omp_executable", omp_executable),
            ("omp_configuration_root", omp_configuration_root),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ConfigurationError(f"{name} must be a non-empty string")
        if (
            not isinstance(model_roles, list) or not model_roles
            or any(not isinstance(role, str) or not role.strip() for role in model_roles)
        ):
            raise ConfigurationError("inference_primary_model_roles must be a non-empty string array")
        try:
            context_capacity = int(context_capacity)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError("inference_primary_context_capacity must be an integer") from exc
        if context_capacity < 1:
            raise ConfigurationError("inference_primary_context_capacity must be positive")
        if utility_url is not None and (not isinstance(utility_url, str) or not utility_url.strip()):
            raise ConfigurationError("inference_utility_url must be a non-empty string when it is set")
        if not isinstance(utility_enabled, bool):
            raise ConfigurationError("inference_utility_enabled must be true or false")
        # (enabled without an address still loads: doctor reports it as a degraded row, so a half-edited file never stops the controller from starting)
        review_adapter = body.get("environment_review_adapter", {"schema_version": "1.0", "enabled": False})
        check_review_adapter(review_adapter)
        endpoints_body = body.get("inference_endpoints")
        # S-F3: a configuration that names no model at all (no pool and no primary-model key, new or legacy) has NO model configured.  Its primary-model fields hold the neutral
        # placeholders so it still loads, but it has no endpoint: nothing is probed, no capability is recorded, and doctor and Status say plainly that a model is to be added.
        primary_configured = endpoints_body is not None or any(key in body for key in (
            "inference_primary_url", "inference_primary_endpoint_id", "inference_primary_harness", "inference_primary_model_identity", "inference_primary_served_model_id",
            "inference_primary_model_roles", "inference_primary_context_capacity", *_LEGACY_KEYS.values()) if key not in {_LEGACY_KEYS["utility_url"]})
        retired_list: list[InferenceEndpoint] = []
        if endpoints_body is None and not primary_configured:
            endpoints = ()
        elif endpoints_body is None:
            # Schema-1 controllers are a valid one-endpoint pool.  Preserve
            # every legacy identity and routing value rather than guessing a
            # utility-model identity from an optional URL.
            endpoints = (InferenceEndpoint(
                endpoint_id=endpoint_id.strip(), url=primary_url.strip(), harness=harness.strip(),
                model_identity=model_identity.strip(), served_model_id=served_model_id.strip(),
                model_roles=tuple(role.strip() for role in model_roles),
                context_capacity=context_capacity, supports_developer_role=None,
                supports_multiple_system_messages=None, max_output_tokens=None,
                slots=max(1, min(_integer(body, "worker_limit", 1), _integer(body, "inference_slots", 2))),
                capability_tier=LEGACY_DEFAULT_TIER, cost_rank=10, max_risk="HIGH", optional=False,
                schema_version="1.0", provider=None, build=None, catalog_digest=None,
                config_digest=None, harness_digest=None, resource_profile=None,
            ),)
            # The schema-1 path is a one-endpoint pool and must meet the same endpoint rules (FR-31).
            endpoints[0].validate(network_policy, disabled_endpoints)
        else:
            if not isinstance(endpoints_body, dict) or endpoints_body.get("schema_version") not in {"1.0", "1.1", *ELIGIBLE_ENDPOINT_SCHEMAS}:
                raise ConfigurationError("inference_endpoints must be a schema version 1.0, 1.1, 1.2, or 1.3 object")
            endpoint_schema_version = endpoints_body["schema_version"]
            raw_endpoints = endpoints_body.get("endpoints")
            if not isinstance(raw_endpoints, list) or not raw_endpoints:
                raise ConfigurationError("inference_endpoints.endpoints must be a non-empty array")
            endpoints_list: list[InferenceEndpoint] = []
            for index, raw in enumerate(raw_endpoints):
                required = {
                    "endpoint_id", "url", "harness", "model_identity", "served_model_id",
                    "model_roles", "context_capacity", "slots", "capability_tier", "cost_rank",
                    "max_risk", "optional",
                }
                if endpoint_schema_version == "1.1":
                    required |= {
                        "supports_developer_role", "supports_multiple_system_messages",
                        "max_output_tokens",
                    }
                elif endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS:
                    required |= {
                        "supports_developer_role", "supports_multiple_system_messages", "max_output_tokens",
                        "provider", "build", "catalog_digest", "config_digest", "harness_digest",
                        "resource_profile",
                    }
                text_fields = (
                    "endpoint_id", "url", "harness", "model_identity", "served_model_id",
                    "capability_tier", "max_risk",
                ) + (("provider", "build", "catalog_digest", "config_digest", "harness_digest", "resource_profile")
                       if endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS else ())
                if not isinstance(raw, dict) or set(raw) - ({"identity_sources", "config_files"} if endpoint_schema_version == "1.3" else set()) - {"accepts_images", "max_pictures", "retired"} != required:
                    raise ConfigurationError(f"inference_endpoints.endpoints[{index}] fields are invalid")
                if type(raw.get("retired", False)) is not bool:
                    raise ConfigurationError(f"inference_endpoints.endpoints[{index}].retired must be true or false")
                if (
                    not isinstance(raw["model_roles"], list)
                    or any(not isinstance(role, str) for role in raw["model_roles"])
                    or not isinstance(raw["optional"], bool)
                    or (
                        endpoint_schema_version in {"1.1", *ELIGIBLE_ENDPOINT_SCHEMAS}
                        and (
                            any(
                                not isinstance(raw[field], str) or not raw[field].strip()
                                for field in text_fields
                            )
                            or
                            any(
                                isinstance(raw[field], bool) or not isinstance(raw[field], int)
                                for field in ("context_capacity", "slots", "cost_rank", "max_output_tokens")
                            )
                            or type(raw["supports_developer_role"]) is not bool
                            or type(raw["supports_multiple_system_messages"]) is not bool
                        )
                    )
                ):
                    raise ConfigurationError(f"inference_endpoints.endpoints[{index}] types are invalid")
                try:
                    endpoint = InferenceEndpoint(
                        endpoint_id=str(raw["endpoint_id"]).strip(), url=str(raw["url"]).strip(),
                        harness=str(raw["harness"]).strip(), model_identity=str(raw["model_identity"]).strip(),
                        served_model_id=str(raw["served_model_id"]).strip(),
                        model_roles=tuple(role.strip() for role in raw["model_roles"]),
                        context_capacity=int(raw["context_capacity"]), slots=int(raw["slots"]),
                        supports_developer_role=(raw["supports_developer_role"] if endpoint_schema_version in {"1.1", *ELIGIBLE_ENDPOINT_SCHEMAS} else None),
                        supports_multiple_system_messages=(raw["supports_multiple_system_messages"] if endpoint_schema_version in {"1.1", *ELIGIBLE_ENDPOINT_SCHEMAS} else None),
                        max_output_tokens=(raw["max_output_tokens"] if endpoint_schema_version in {"1.1", *ELIGIBLE_ENDPOINT_SCHEMAS} else None),
                        capability_tier=str(raw["capability_tier"]).strip(), cost_rank=int(raw["cost_rank"]),
                        max_risk=str(raw["max_risk"]).strip(), optional=raw["optional"],
                        accepts_images=raw.get("accepts_images", False), max_pictures=raw.get("max_pictures", 1),
                        schema_version=endpoint_schema_version,
                        provider=(str(raw["provider"]).strip() if endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS else None),
                        build=(str(raw["build"]).strip() if endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS else None),
                        catalog_digest=(str(raw["catalog_digest"]).strip() if endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS else None),
                        config_digest=(str(raw["config_digest"]).strip() if endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS else None),
                        harness_digest=(str(raw["harness_digest"]).strip() if endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS else None),
                        resource_profile=(str(raw["resource_profile"]).strip() if endpoint_schema_version in ELIGIBLE_ENDPOINT_SCHEMAS else None),
                        identity_sources_json=(None if raw.get("identity_sources") is None else json.dumps(validate_identity_sources(raw["identity_sources"]), sort_keys=True, separators=(",", ":"))),
                        config_files_json=(None if "config_files" not in raw else json.dumps(validate_config_files(raw["config_files"], str(raw["endpoint_id"]).strip()), sort_keys=True, separators=(",", ":"), ensure_ascii=False)),
                    )
                except (TypeError, ValueError) as exc:
                    raise ConfigurationError(f"inference_endpoints.endpoints[{index}] values are invalid") from exc
                if raw.get("retired", False):
                    retired_list.append(endpoint)      # never contacted, so its address need not satisfy today's network policy
                    continue
                endpoint.validate(network_policy, disabled_endpoints)
                endpoints_list.append(endpoint)
            if len({endpoint.endpoint_id for endpoint in (*endpoints_list, *retired_list)}) != len(endpoints_list) + len(retired_list):
                raise ConfigurationError("inference endpoint IDs must be unique (a retired endpoint keeps its id)")
            if not endpoints_list:
                raise ConfigurationError("inference_endpoints must keep at least one endpoint that is not retired")
            endpoints = tuple(endpoints_list)
            # Retain the old primary fields as a compatibility alias.  The
            # deployment-profile cross-check remains responsible for rejecting
            # an alias that no longer matches the installed profile.
            primary_entry = next((endpoint for endpoint in endpoints if endpoint.endpoint_id == endpoint_id), None)
            if primary_entry is None:
                raise ConfigurationError(
                    f'inference primary endpoint "{endpoint_id}" must exist in the endpoint pool' + (" and must not be retired" if any(item.endpoint_id == endpoint_id for item in retired_list) else "")
                    + ". The pool's endpoint ids are: " + ", ".join(sorted(endpoint.endpoint_id for endpoint in endpoints))
                    + ". Next: run forgecommand setup restore controller to put back the last saved copy whose primary is in the pool (it shows the saved copy it would put back"
                    " and writes nothing until you confirm).")
            # The pool is the one place ``setup endpoint add`` declares an endpoint's address and identity (it writes only the pool and the primary id), so a primary field
            # the configuration does not state itself is read from the entry the primary id names, never from the neutral placeholders.  An inference_primary_* key that IS
            # stated keeps winning, exactly as before: it is the operator's explicit word, and the deployment-profile cross-check (beta_bridges) still reports it when it
            # disagrees with the pool.  Silently preferring the pool would hide a stale alias from that check.
            def stated(*keys: str) -> bool:
                return any(key in body for key in keys)
            if not stated("inference_primary_url", _LEGACY_KEYS["primary_url"]):
                primary_url = primary_entry.url
            if not stated("inference_primary_harness"):
                harness = primary_entry.harness
            if not stated("inference_primary_model_identity", _LEGACY_KEYS["model_identity"]):
                model_identity = primary_entry.model_identity
            if not stated("inference_primary_served_model_id"):
                served_model_id = primary_entry.served_model_id
            if not stated("inference_primary_model_roles", _LEGACY_KEYS["model_roles"]):
                model_roles = list(primary_entry.model_roles)
            if not stated("inference_primary_context_capacity", _LEGACY_KEYS["context_capacity"]):
                context_capacity = primary_entry.context_capacity
        # The pane-based runtime is an optional legacy adapter, off by default (D-030): nothing about it is constructed, called or mentioned unless it is enabled.
        pane = body.get("legacy_pane_runtime")
        if pane is not None and (not isinstance(pane, dict) or set(pane) - {"enabled", "session", "launch_files"} or not isinstance(pane.get("enabled"), bool)
                                 or ("session" in pane and (not isinstance(pane["session"], str) or not pane["session"].strip()))):
            raise ConfigurationError('controller config legacy_pane_runtime must be {"enabled": true or false, "session": "<name>", "launch_files": {...}}; '
                                     'launch_files is optional; the runtime is off when the block is left out')
        pane_launch_files = None
        if pane is not None and "launch_files" in pane:
            # R21-PANE-NEUTRAL: the files the pane runtime starts its agent with.  Only the shape is checked here; a missing item never stops the
            # controller loading (the pane dispatch and the doctor name it).
            try:
                pane_launch_files = parse_pane_launch_files(pane["launch_files"])
            except ValueError as exc:
                raise ConfigurationError(f"controller config legacy_pane_runtime.{exc}") from exc
        herdr_session = body.get("herdr_session")
        if herdr_session is not None and (not isinstance(herdr_session, str) or not herdr_session.strip()):
            raise ConfigurationError("controller config herdr_session must be a non-empty string")
        pane_enabled = bool(pane and pane["enabled"])
        session_name = (pane or {}).get("session", herdr_session)
        if pane_enabled and not session_name:
            raise ConfigurationError('controller config legacy_pane_runtime is enabled but names no session; add "session": "<name>"')
        if transport == "herdr-tui" and not pane_enabled:
            raise ConfigurationError("The execution transport herdr-tui needs the optional pane-based runtime, which is off. Use transport acp, or turn the pane-based runtime on with "
                                     'legacy_pane_runtime {"enabled": true, "session": "<name>"} in the controller configuration.')
        schema_upgrade = body.get("schema_upgrade", "implicit")
        if schema_upgrade not in {"implicit", "explicit"}:
            raise ConfigurationError('schema_upgrade must be "implicit" or "explicit"')
        runtime = _contained_path(root_path, body, "runtime_dir", DEFAULT_RUNTIME_DIR)
        workspace_root = _workspace_root(root_path, body.get("workspace_root"))
        grant_roots = _directory_grant_roots(root_path, workspace_root, body.get("directory_grant_roots"))
        folders = _writable_folders(root_path, workspace_root, body.get("writable_folders"))
        roots_for_projects = _project_roots(root_path, workspace_root, body.get("project_roots"))
        git_hosts = _project_git_hosts(body.get("project_git_hosts"))
        size_cap = _project_size_cap(body.get("project_size_cap_mib"))
        workspace_estimate = _workspace_estimate(body.get("workspace_estimate_default_bytes"))
        api_origins = _api_allow_origins(body.get("api_allow_origins"))
        trusted_proxies = _trusted_proxies(body.get("trusted_proxies"))
        web_tls = _web_tls(body.get("web_tls"))
        workspace_profile = body.get("workspace_policy_profile", DEFAULT_WORKSPACE_POLICY_PROFILE)
        if not isinstance(workspace_profile, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", workspace_profile):
            raise ConfigurationError("workspace_policy_profile must be the name of an operating-policy profile (letters, digits, . _ -)")
        return cls(
            root=root_path,
            database=runtime / "state" / "controller.sqlite3",
            registry=_contained_path(root_path, body, "repository_registry", "config/repositories.json"),
            policies=_contained_path(root_path, body, "policy_profiles", "config/policies.json"),
            retry_policy=_contained_path(root_path, body, "retry_policy", "config/retry-policy.json"),
            results_dir=runtime / "results",
            worktrees_dir=runtime / "worktrees",
            integration_dir=runtime / "integration",
            runtime_dir=runtime,
            rollout_mode=body["rollout_mode"],
            herdr_session=None if session_name is None else str(session_name).strip(),
            legacy_pane_runtime_enabled=pane_enabled,
            legacy_pane_launch_files=pane_launch_files,
            worker_limit=_integer(body, "worker_limit", 1),
            qualification_parallel=qualification_parallel,
            inference_slots=_integer(body, "inference_slots", 2),
            inference_primary_url=primary_url.strip(),
            inference_utility_url=None if utility_url is None else utility_url.strip(),
            inference_utility_enabled=utility_enabled,
            inference_primary_endpoint_id=endpoint_id.strip(),
            inference_primary_harness=harness.strip(),
            inference_primary_model_identity=model_identity.strip(),
            inference_primary_served_model_id=served_model_id.strip(),
            inference_primary_model_roles=tuple(role.strip() for role in model_roles),
            inference_primary_context_capacity=context_capacity,
            inference_endpoints=endpoints,
            environment_review_adapter=review_adapter,
            omp_executable=omp_executable.strip(),
            omp_configuration_root=Path(omp_configuration_root).expanduser().resolve(),
            omp_execution_transport=transport,
            omp_execution_protocol_version=protocol_version,
            omp_execution_sandbox=sandbox,
            omp_execution_command_policy=command_policy,
            schema_upgrade=schema_upgrade,
            omp_execution_network=network,
            allow_unchecked_results=allow_unchecked_results,
            assessment_run_timeout_seconds=assessment_timeout,
            model_watch_seconds=model_watch,
            environment_advance_request_hours=advance_hours,
            listener_strict_transport_security=strict_transport,
            remembered_sign_in_days=remembered_days,
            inference_network_policy=None if network_policy is None else network_policy.bound_to(runtime / "state").with_grant_check(
                active_grant_check(runtime / "state" / "controller.sqlite3", {endpoint.endpoint_id: endpoint.url for endpoint in endpoints})),
            disabled_endpoints=tuple(disabled_endpoints),
            retired_endpoints=tuple(retired_list),
            inference_primary_configured=primary_configured,
            workspace_root=workspace_root,
            directory_grant_roots=grant_roots,
            writable_folders=folders,
            project_roots=roots_for_projects,
            project_git_hosts=git_hosts,
            project_size_cap_mib=size_cap,
            workspace_estimate_default_bytes=workspace_estimate,
            api_allow_origins=api_origins,
            trusted_proxies=trusted_proxies,
            web_tls=web_tls,
            workspace_policy_profile=workspace_profile,
            qualification_service_units=_service_units(body.get("qualification_service_units"), {endpoint.endpoint_id for endpoint in endpoints}),
            qualification_machine_services=machine_service_sources(body.get("qualification_service_units"), {endpoint.endpoint_id for endpoint in endpoints}),
            qualification_service_containers=local_service_containers(body.get("qualification_service_units"), {endpoint.endpoint_id for endpoint in endpoints}),
        )

    @property
    def qwen_main_url(self) -> str:
        return self.inference_primary_url

    @property
    def qwen_utility_url(self) -> str | None:
        return self.inference_utility_url


def load_object(path: Path) -> dict[str, Any]:
    def load() -> dict[str, Any]:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigurationError(f"cannot load {path}: {exc}") from exc
        if not isinstance(value, dict):
            raise ConfigurationError(f"{path} must contain a JSON object")
        return value

    # Policy, registry, and retry files are unchanged almost always; callers get their own copy of the parsed object.
    return copy.deepcopy(_OBJECT_CACHE.get(path, load))
