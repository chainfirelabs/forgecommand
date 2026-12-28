"""The worker's configuration: where the controller is, which model endpoints this machine serves, and how many steps it may run at once.

One small JSON file (``worker.json``, mode 0600) in the worker's own state directory.  It holds no secret: the machine's key and certificate are separate files in ``identity/``.
Nothing here is a default for any particular network: the controller's address comes from the enrollment command and the endpoints are the ones the person who set the machine up
declares.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import validate_identity_sources
from ..errors import ConfigurationError
from ..inference_policy import PRIVATE_RANGES, InferenceNetworkPolicy
from ..machine_ca import literal_address
from .services import ServicesError, validate_services_file_setting

MAX_CONCURRENCY = 64      # (the most jobs one worker runs at once; FC-PX-11 R-S4: a factor of the worker's receive bound, download_budget.WORKER_RECEIVE_BOUND_BYTES)

CONFIG_NAME = "worker.json"
SCHEMA_VERSION = "1.0"
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_HOST = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):([0-9]{1,5})$")
MAX_ENDPOINTS = 16


# Where a refusal sends someone who has not enrolled yet.  The one-time code never goes in an argument: `setup` asks for it
# without showing it, and `enroll --code -` reads it from standard input (an argument is visible to other accounts).
ENROLL_HINT = ("Enroll it with `forgecommand-worker setup`, which asks for the controller's worker address and the one-time code, "
               "or pipe the code in: `forgecommand-worker enroll --controller HOST:PORT --code -` reads it from standard input.")


@dataclass(frozen=True)
class WorkerEndpoint:
    """A model endpoint served on (or reachable from) this machine, with the facts the agent's configuration needs."""

    name: str
    url: str
    model_identity: str
    served_model_id: str
    context_capacity: int = 65536
    max_output_tokens: int = 8192
    supports_developer_role: bool = False
    supports_multiple_system_messages: bool = False
    identity_sources: dict[str, Any] | None = None     # FC-43g: where this machine reads the model server's harness and configuration identity from (names and digests leave the machine, never contents)

    @classmethod
    def from_object(cls, value: Any) -> "WorkerEndpoint":
        if not isinstance(value, dict):
            raise ConfigurationError("each endpoint in worker.json must be an object")
        allowed = {"name", "url", "model_identity", "served_model_id", "context_capacity", "max_output_tokens", "supports_developer_role", "supports_multiple_system_messages", "identity_sources"}
        extra = sorted(set(value) - allowed)
        missing = sorted({"name", "url", "model_identity", "served_model_id"} - set(value))
        if extra or missing:
            raise ConfigurationError("worker.json endpoints need name, url, model_identity and served_model_id" + (f" (unknown: {', '.join(extra)})" if extra else ""))
        if not isinstance(value["name"], str) or _NAME.fullmatch(value["name"]) is None:
            raise ConfigurationError("an endpoint name is letters, digits and . _ : @ - (at most 128 characters)")
        for key in ("url", "model_identity", "served_model_id"):
            if not isinstance(value[key], str) or not value[key].strip() or len(value[key]) > 500:
                raise ConfigurationError(f"endpoint {key} must be short text")
        for key in ("context_capacity", "max_output_tokens"):
            if key in value and (isinstance(value[key], bool) or not isinstance(value[key], int) or not 1 <= value[key] <= 100_000_000):
                raise ConfigurationError(f"endpoint {key} must be a positive whole number")
        for key in ("supports_developer_role", "supports_multiple_system_messages"):
            if key in value and not isinstance(value[key], bool):
                raise ConfigurationError(f"endpoint {key} must be true or false")
        if "identity_sources" in value:
            try:
                validate_identity_sources(value["identity_sources"])
            except ConfigurationError as exc:
                raise ConfigurationError(f"endpoint {value['name']}: {exc}") from exc
        return cls(**{key: value[key] for key in value})

    def public(self) -> dict[str, Any]:
        body = {"name": self.name, "url": self.url, "model_identity": self.model_identity, "served_model_id": self.served_model_id, "context_capacity": self.context_capacity,
                "max_output_tokens": self.max_output_tokens, "supports_developer_role": self.supports_developer_role,
                "supports_multiple_system_messages": self.supports_multiple_system_messages}
        if self.identity_sources:
            body["identity_sources"] = self.identity_sources
        return body


@dataclass(frozen=True)
class WorkerConfig:
    root: Path
    controller: str | None = None
    machine_id: str | None = None
    concurrency: int = 1
    agent_executable: str | None = None
    endpoints: tuple[WorkerEndpoint, ...] = field(default_factory=tuple)
    inference_network_policy: dict[str, Any] | None = None
    retention_days: int = 14
    server_name: str | None = None      # the name the controller's server certificate carries, when it differs from the address's host
    services_file: str | None = None    # this machine's own restartable-services list (under /etc/forgecommand-worker/machines/<name>/); absent means the default list
    front_address: str | None = None    # SOL-MAX H-05: the private address (a literal IP such as 192.168.1.20) this model host's TLS front listens on; absent means no front
    snapshot_memory_dir: str | None = None      # RC-F2: a tmpfs folder (0700, the worker's own) for shared-folder copies; checked at start (worker/placement.py); absent means disk only

    @property
    def path(self) -> Path:
        return self.root / CONFIG_NAME

    @property
    def identity_dir(self) -> Path:
        return self.root / "identity"

    @property
    def jobs_dir(self) -> Path:
        return self.root / "jobs"

    @property
    def ledger_path(self) -> Path:
        return self.root / "ledger.sqlite3"

    def host_and_port(self) -> tuple[str, int]:
        if not self.controller:
            raise ConfigurationError(f"This worker does not know its controller yet. {ENROLL_HINT}")
        match = _HOST.fullmatch(self.controller)
        if match is None or not 1 <= int(match.group(3)) <= 65535:
            raise ConfigurationError("The controller address must look like worker.example.test:9443.")
        return match.group(1).strip("[]"), int(match.group(3))

    def endpoint(self, name: str) -> WorkerEndpoint:
        for item in self.endpoints:
            if item.name == name:
                return item
        raise ConfigurationError(f"This worker has no model endpoint called {name!r}; the endpoints it serves are listed in {self.path}.")

    def public(self) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, "controller": self.controller, "machine_id": self.machine_id, "concurrency": self.concurrency, "agent_executable": self.agent_executable,
                "endpoints": [item.public() for item in self.endpoints], "inference_network_policy": self.inference_network_policy, "retention_days": self.retention_days,
                "server_name": self.server_name, **({"services_file": self.services_file} if self.services_file is not None else {}),
                **({"front_address": self.front_address} if self.front_address is not None else {}),
                **({"snapshot_memory_dir": self.snapshot_memory_dir} if self.snapshot_memory_dir is not None else {})}

    def policy(self) -> "InferenceNetworkPolicy | None":
        """The declared inference network policy, told this worker's own folder (where ``inference-trust/`` lives), or None when none is declared."""
        if not self.inference_network_policy:
            return None
        return InferenceNetworkPolicy.from_body(self.inference_network_policy).bound_to(self.root)

    def with_changes(self, **changes: Any) -> "WorkerConfig":
        from dataclasses import replace
        return replace(self, **changes)

    def save(self) -> None:
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(self.root, 0o700)
        descriptor, temporary = tempfile.mkstemp(prefix=".worker-", dir=self.root)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(self.public(), handle, indent=2, sort_keys=True)
                handle.write("\n")
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise


def validate_front_address(value: Any, what: str = "the front address") -> str:
    """The front's listening address: one literal private IP (for example 192.168.1.20), returned in canonical form.  The private ranges are 10.0.0.0/8, 172.16.0.0/12,
    192.168.0.0/16, fc00::/7 and 100.64.0.0/10 (the range some overlay VPNs use).  A name, a public address, "every address" (0.0.0.0, ::), a multicast, loopback or link-scoped
    address is refused: the front must not open the model server to anything but the host's own private network."""
    address = literal_address(value)
    if address is None:
        raise ConfigurationError(f"{what} must be one literal IP address such as 192.168.1.20 (not a name). Set a good one with `forgecommand-worker front --set ADDRESS`, or run no TLS front with `forgecommand-worker front --clear`.")
    parsed = ipaddress.ip_address(address)
    if parsed.is_unspecified or parsed.is_multicast or parsed.is_link_local or parsed.is_loopback or not any(
            parsed.version == network.version and parsed in network for network in PRIVATE_RANGES):
        raise ConfigurationError(f"{what} must be this host's private address: in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 or 100.64.0.0/10 (the range some overlay VPNs use). "
                                 f"It must not be 0.0.0.0, a public, loopback or link-scoped address; got {address}. Set a good one with `forgecommand-worker front --set ADDRESS`, or run no TLS front with `forgecommand-worker front --clear`.")
    return address


def load_config(root: str | Path) -> WorkerConfig:
    """Read ``worker.json`` under ``root`` (a missing file is an empty configuration; a malformed one is refused with the reason)."""
    base = Path(root).expanduser().resolve()
    path = base / CONFIG_NAME
    if not path.exists():
        return WorkerConfig(root=base)
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"{path} cannot be read as JSON. Fix or remove it, then run this again.") from exc
    return config_from_body(base, path, body)


def config_from_body(base: Path, path: Path, body: Any) -> WorkerConfig:
    """Check a parsed ``worker.json`` object (``path`` names it in refusals) and build the configuration; the check ``load_config`` makes after reading."""
    if not isinstance(body, dict) or body.get("schema_version") != SCHEMA_VERSION:
        raise ConfigurationError(f"{path} must be a JSON object with schema_version {SCHEMA_VERSION!r}.")
    known = {"schema_version", "controller", "machine_id", "concurrency", "agent_executable", "endpoints", "inference_network_policy", "retention_days", "server_name", "services_file", "front_address", "snapshot_memory_dir"}
    if set(body) - known:
        raise ConfigurationError(f"{path} has a setting this worker does not know: {sorted(set(body) - known)[0]}.")
    endpoints = body.get("endpoints", [])
    if not isinstance(endpoints, list) or len(endpoints) > MAX_ENDPOINTS:
        raise ConfigurationError(f"{path}: endpoints must be a list of at most {MAX_ENDPOINTS}.")
    parsed = tuple(WorkerEndpoint.from_object(item) for item in endpoints)
    if len({item.name for item in parsed}) != len(parsed):
        raise ConfigurationError(f"{path}: each endpoint needs its own name.")
    concurrency = body.get("concurrency", 1)
    retention = body.get("retention_days", 14)
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) or not 1 <= concurrency <= MAX_CONCURRENCY:
        raise ConfigurationError(f"{path}: concurrency must be between 1 and {MAX_CONCURRENCY}.")
    if isinstance(retention, bool) or not isinstance(retention, int) or not 1 <= retention <= 3650:
        raise ConfigurationError(f"{path}: retention_days must be between 1 and 3650.")
    for key in ("controller", "machine_id", "agent_executable", "server_name"):
        if body.get(key) is not None and (not isinstance(body[key], str) or not body[key] or len(body[key]) > 500):
            raise ConfigurationError(f"{path}: {key} must be short text.")
    if "services_file" in body:
        try:
            validate_services_file_setting(body["services_file"])
        except ServicesError as exc:
            raise ConfigurationError(f"{path}: {exc}") from exc
    front_address = body.get("front_address")
    if front_address is not None:
        front_address = validate_front_address(front_address, f"{path}: front_address")
    memory_dir = body.get("snapshot_memory_dir")
    if memory_dir is not None and (not isinstance(memory_dir, str) or not memory_dir.startswith("/") or len(memory_dir) > 500 or "\x00" in memory_dir):
        raise ConfigurationError(f"{path}: snapshot_memory_dir must be an absolute path to a tmpfs folder.")
    policy = body.get("inference_network_policy")
    if policy is not None and not isinstance(policy, dict):
        raise ConfigurationError(f"{path}: inference_network_policy must be an object.")
    return WorkerConfig(root=base, controller=body.get("controller"), machine_id=body.get("machine_id"), concurrency=concurrency, agent_executable=body.get("agent_executable"),
                        endpoints=parsed, inference_network_policy=policy, retention_days=retention, server_name=body.get("server_name"), services_file=body.get("services_file"),
                        front_address=front_address, snapshot_memory_dir=memory_dir)
