"""Pure Slice-1 contracts and inspection.

This module intentionally imports neither Controller nor Database.  It only
reads canonical JSON, selected files, and Git metadata with a fixed executable.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
from importlib.resources import files
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .errors import ConfigurationError
from .inference_policy import ALLOWED_RANGES
from .qualification_suite import DEFAULT_TIME_LIMITS, TIME_LIMIT_MAX_SECONDS, TIME_LIMIT_MIN_SECONDS

CONTRACT_VERSION = "1.0"
# Setup profiles carry immutable template/resource attestations in their
# embedded envelopes; retain a bounded but sufficient text budget for them.
MAX_BYTES, MAX_DEPTH, MAX_ITEMS, MAX_TEXT = 262_144, 16, 64, 4_096
_ID = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_RISKS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_RECEIPTS = {"PENDING", "RECORDED", "VERIFIED", "DIVERGED", "UNKNOWN"}
_RESERVED_ARTIFACTS = {"brief", "repository_context"}
ASSISTANT_POLICY_ID = "codex-reviewer-independent-v1"
ASSISTANT_POLICY_VERSION = "1.0"
ASSISTANT_POLICY = {
    "schema_version": "1.0", "policy_id": ASSISTANT_POLICY_ID,
    "policy_version": ASSISTANT_POLICY_VERSION, "suite_id": ASSISTANT_POLICY_ID,
    "suite_version": ASSISTANT_POLICY_VERSION, "endpoint_id": "codex-sol",
    "capability_id": "codex-sol-reviewer", "role": "review",
    "provider": "openai", "model": "gpt-5.6-sol", "build": "codex-cli 0.153.4",
    "limits": {"input_bytes": 32768, "output_bytes": 65536, "stderr_bytes": 65536,
               "timeout_seconds": 120, "max_concurrency": 1},
    "network": "LOOPBACK", "tls": False, "auth": "LOCAL_ADMIN",
    "confirmation_required": True,
}
ASSISTANT_POLICY_DIGEST = hashlib.sha256(json.dumps(ASSISTANT_POLICY, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
# These are identities of checked-in, controller-owned artifacts, never
# caller-provided scoring or fixture declarations.
ASSISTANT_PACK_DIGEST = "5c7420b1e5e1e2a71007886829e39e73703f1e7ffc99f6d745415db996e73e12"
ASSISTANT_SCORER_DIGEST = "4b12c72cc3539cf8227b398116c4ee737f9a955874ae33e18233e0f8e46c6720"
ASSISTANT_FIXTURE_EXECUTOR_DIGEST = "dd993ee03b5e8bcbbb338d7fc744f52be226ae7b5c61cbfece6a74a9faa66cff"
ASSISTANT_HARNESS_DIGEST = "56ef98ab4032d317ab26e9b5e5a175650717351edb16ed9cde0cb6d1734d62da"
_ASSISTANT_LIMITS = {"input_bytes": 32768, "output_bytes": 65536,
                     "stderr_bytes": 65536, "timeout_seconds": 120,
                     "max_concurrency": 1}
_ASSISTANT_REMOTE_TELEMETRY = {"provenance": "NOT_REPORTED_BY_ADAPTER",
    "oom": None, "restart_count": None, "swap_delta_bytes": None,
    "memory_bytes": None, "input_tokens": None, "output_tokens": None,
    "cost": None, "currency": None}
_ASSISTANT_METRIC_PROVENANCE = {"oom": "NOT_APPLICABLE_LOCAL_MODEL_SERVER",
    "restart_count": "NOT_APPLICABLE_LOCAL_MODEL_SERVER",
    "swap_delta_bytes": "NOT_APPLICABLE_LOCAL_MODEL_SERVER",
    "latency_ms": "CONTROLLER_OBSERVED"}


def _schema_path(kind: str) -> Path:
    names = {"environment": "environment-spec-v1.schema.json", "fleet": "fleet-manifest-v1.schema.json", "qualification": "qualification-record-v1.schema.json", "manual-publication": "manual-publication-record-v1.schema.json", "qualification-event": "qualification-event-v1.schema.json", "endpoint": "endpoint-manifest-v1.schema.json"}
    try:
        return files("forgecommand").joinpath("schemas", names[kind])
    except KeyError as exc:
        raise ConfigurationError("unknown contract kind") from exc


def _json_safe(value: Any, *, depth: int = 0, max_text: int = MAX_TEXT, max_items: int = MAX_ITEMS) -> None:
    if depth > MAX_DEPTH:
        raise ConfigurationError("contract exceeds maximum JSON depth")
    if value is None or isinstance(value, (str, bool, int)):
        if isinstance(value, str) and len(value) > max_text:
            raise ConfigurationError("contract text exceeds bound")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ConfigurationError("contract contains non-finite JSON number")
        return
    if isinstance(value, list):
        if len(value) > max_items:
            raise ConfigurationError("contract list exceeds bound")
        for item in value:
            _json_safe(item, depth=depth + 1, max_text=max_text, max_items=max_items)
        return
    if isinstance(value, dict):
        if len(value) > max_items or any(not isinstance(key, str) for key in value):
            raise ConfigurationError("contract object is invalid or exceeds bound")
        for item in value.values():
            _json_safe(item, depth=depth + 1, max_text=max_text, max_items=max_items)
        return
    raise ConfigurationError("contract contains a non-JSON value")


def canonical_json_bytes(value: Any, *, max_text: int = MAX_TEXT, max_items: int = MAX_ITEMS) -> bytes:
    """Canonical JSON for a contract.  The defaults are the contract bounds (environment, fleet, and qualification contracts keep them).

    A caller that serializes data the controller itself bounded by another rule (the review evidence packet) passes the larger
    ``max_text`` / ``max_items`` that rule needs; depth, key, finite-number, and the total byte bound (``MAX_BYTES``) always apply."""
    _json_safe(value, max_text=max_text, max_items=max_items)
    try:
        rendered = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ConfigurationError("contract cannot be canonicalized as JSON") from exc
    if len(rendered) > MAX_BYTES:
        raise ConfigurationError("contract exceeds byte bound")
    return rendered


def payload_sha256(payload: Mapping[str, Any]) -> str:
    if not isinstance(payload, dict):
        raise ConfigurationError("contract payload must be an object")
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _exact(value: Any, fields: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigurationError(f"{name} must be an object")
    missing, extra = fields - set(value), set(value) - fields
    if missing or extra:
        detail = f"missing fields: {', '.join(sorted(missing))}" if missing else f"unknown fields: {', '.join(sorted(extra))}"
        raise ConfigurationError(f"{name} {detail}")
    return value


def _tiers() -> Any:
    """The tier vocabulary lives in capabilities.py, which imports the database layer that imports this module: resolve it late."""
    from . import capabilities
    return capabilities


def _same_field(field: str, left: Any, right: Any) -> bool:
    """Equality of one endpoint field between a Fleet manifest and a qualification record.

    The two are immutable and digest-bound, so each keeps the spelling it was written with; a tier written under an old name
    equals the same tier under its current name.  Every other field is compared exactly.
    """
    tiers = _tiers()
    if field == "tier" and tiers.is_known_tier(left) and tiers.is_known_tier(right):
        return bool(tiers.normalize_tier(left) == tiers.normalize_tier(right))
    return bool(left == right)


def _id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ConfigurationError(f"{name} must be a stable lowercase identifier")
    return value


def _opaque_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 128 or any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise ConfigurationError(f"{name} must be a bounded opaque identifier")
    return value


def _sha(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ConfigurationError(f"{name} must be an exact 40 or 64 character lowercase SHA")
    return value


def _digest(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ConfigurationError(f"{name} must be a SHA-256 digest")
    return value


def _text(value: Any, name: str, *, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigurationError(f"{name} must be bounded safe text")
    return value.strip()


def _time(value: Any, name: str) -> datetime:
    if not isinstance(value, str):
        raise ConfigurationError(f"{name} must be ISO-8601")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ConfigurationError(f"{name} must include timezone")
    return parsed.astimezone(UTC)


def safe_git_ref(value: Any) -> str:
    """Pure conservative equivalent of the safe subset of check-ref-format."""
    if not isinstance(value, str) or not value.startswith("refs/") or len(value) > 256:
        raise ConfigurationError("Git ref must be a safe refs/ name")
    if value.endswith("/") or value.endswith(".") or "//" in value or ".." in value or "@{" in value:
        raise ConfigurationError("Git ref contains unsafe syntax")
    for component in value.split("/"):
        if not component or component.startswith(".") or component.endswith(".lock"):
            raise ConfigurationError("Git ref contains unsafe component")
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 or char in "~^:?*[\\" for char in value):
        raise ConfigurationError("Git ref contains unsafe characters")
    return value


def _scope(value: Any, member_ids: set[str], name: str) -> tuple[str, str]:
    if not isinstance(value, str) or "/" not in value or len(value) > 320:
        raise ConfigurationError(f"{name} must be a member-namespaced path")
    member, path = value.split("/", 1)
    if member not in member_ids or not path or path.startswith("/") or path.endswith("/") or "//" in path:
        raise ConfigurationError(f"{name} has unsafe namespace or path")
    wildcard = path.endswith("/**")
    base = path[:-3] if wildcard else path
    if not base or any(part in {"", ".", "..", ".git"} for part in base.split("/")) or any(ord(char) < 32 or ord(char) == 127 or char in "*?[]\\" for char in base):
        raise ConfigurationError(f"{name} must be an exact path or path/**")
    if "*" in path and not wildcard:
        raise ConfigurationError(f"{name} must be an exact path or path/**")
    return member, path


def _check(value: Any, member_ids: set[str], name: str) -> str:
    if not isinstance(value, str) or "/" not in value or len(value) > 192:
        raise ConfigurationError(f"{name} must be member-namespaced")
    member, check = value.split("/", 1)
    if member not in member_ids or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", check):
        raise ConfigurationError(f"{name} has unknown namespace or unsafe check")
    return value


def _list(value: Any, name: str, *, limit: int = 32, empty: bool = False) -> list[Any]:
    if not isinstance(value, list) or len(value) > limit or (not value and not empty):
        raise ConfigurationError(f"{name} must be a bounded {'possibly empty ' if empty else 'non-empty '}array")
    return value


def _subset_scope(child: tuple[str, str], parent: tuple[str, str]) -> bool:
    if child[0] != parent[0]:
        return False
    base = parent[1][:-3] if parent[1].endswith("/**") else parent[1]
    return child[1] == parent[1] or (parent[1].endswith("/**") and child[1].startswith(base + "/"))


def _overlap_scope(first: tuple[str, str], second: tuple[str, str]) -> bool:
    return _subset_scope(first, second) or _subset_scope(second, first)


class PayloadDigestMismatch(ConfigurationError):
    """The envelope's ``payload_sha256`` is not the SHA-256 of its canonical payload (stable code for operator tooling)."""

    code = "PAYLOAD_DIGEST_MISMATCH"


@dataclass(frozen=True)
class Envelope:
    schema_version: str
    object_id: str
    payload: dict[str, Any]
    payload_sha256: str

    @classmethod
    def from_object(cls, value: Any, *, kind: str) -> "Envelope":
        _json_safe(value)
        body = _exact(value, {"schema_version", "object_id", "payload", "payload_sha256"}, kind)
        if body["schema_version"] != CONTRACT_VERSION:
            raise ConfigurationError(f"unsupported {kind} schema_version")
        object_id = _id(body["object_id"], f"{kind}.object_id")
        if not isinstance(body["payload"], dict):
            raise ConfigurationError(f"{kind}.payload must be an object")
        supplied = _digest(body["payload_sha256"], f"{kind}.payload_sha256")
        if supplied != payload_sha256(body["payload"]):
            raise PayloadDigestMismatch(
                f"{kind}.payload_sha256 does not match canonical payload: the digest field must be the SHA-256 of the payload object "
                "with sorted keys and compact separators, so any edit to the payload needs the digest recomputed (a QualificationRecord "
                "or FleetManifest the controller produced is already correct; do not hand-edit it)")
        return cls(CONTRACT_VERSION, object_id, body["payload"], supplied)


@dataclass(frozen=True)
class EndpointManifest:
    """An explicit, non-dispatchable endpoint import contract.

    This contract is intentionally narrower than ``InferenceEndpoint``.  It
    records only operator intent to inspect an endpoint; qualification and
    Fleet activation remain separate future decisions.
    """

    envelope: Envelope

    @classmethod
    def from_object(cls, value: Any) -> "EndpointManifest":
        _validate_schema("endpoint", value)
        env = Envelope.from_object(value, kind="EndpointManifest")
        payload = env.payload
        _exact(payload, {"kind", "manifest_id", "endpoints"}, "EndpointManifest.payload")
        if payload["kind"] != "EndpointManifest":
            raise ConfigurationError("EndpointManifest kind is invalid")
        if _id(payload["manifest_id"], "EndpointManifest.manifest_id") != env.object_id:
            raise ConfigurationError("EndpointManifest identity is invalid")
        endpoints = _list(payload["endpoints"], "EndpointManifest.endpoints", limit=64)
        identities, targets = set(), set()
        for raw in endpoints:
            endpoint = _exact(raw, {"endpoint_id", "target", "adapter"}, "EndpointManifest.endpoint")
            endpoint_id = _id(endpoint["endpoint_id"], "EndpointManifest.endpoint_id")
            if endpoint["adapter"] != "openai-compatible-v1":
                raise ConfigurationError("EndpointManifest adapter is unsupported")
            target = _endpoint_manifest_target(endpoint["target"])
            if endpoint_id in identities or target in targets:
                raise ConfigurationError("EndpointManifest endpoint IDs and targets must be unique")
            identities.add(endpoint_id); targets.add(target)
        return cls(env)

    @property
    def digest(self) -> str:
        return self.envelope.payload_sha256


def _endpoint_manifest_target(value: Any) -> str:
    """Validate a selected endpoint without resolving or contacting it."""
    if not isinstance(value, str) or len(value) > 2048:
        raise ConfigurationError("EndpointManifest target is invalid")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ConfigurationError("EndpointManifest target is invalid") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.port is None or parsed.path not in {"", "/", "/v1"}:
        raise ConfigurationError("EndpointManifest target must be an exact origin or /v1 base with explicit port")
    if port is not None and not 1 <= port <= 65535:
        raise ConfigurationError("EndpointManifest target port is invalid")
    if "%" in parsed.hostname:
        raise ConfigurationError("EndpointManifest target must not use an IPv6 zone")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError as exc:
        raise ConfigurationError("EndpointManifest target must use an IP literal") from exc
    if address.is_unspecified or address.is_multicast or address.is_link_local or address.is_reserved or address.is_global:
        raise ConfigurationError("EndpointManifest target address is unsafe")
    authority = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"{parsed.scheme}://{authority}:{parsed.port}" + ("/v1" if parsed.path == "/v1" else "")


def _validate_schema(kind: str, value: Any) -> None:
    try:
        schema = json.loads(_schema_path(kind).read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(value)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"cannot load {kind} schema") from exc
    except ValidationError as exc:
        location = ".".join(str(item) for item in exc.absolute_path) or "document"
        raise ConfigurationError(f"{kind} schema rejected {location}") from exc


def _reachable(start: str, target: str, edges: Mapping[str, list[str]]) -> bool:
    pending, seen = list(edges[start]), set()
    while pending:
        current = pending.pop()
        if current == target:
            return True
        if current not in seen:
            seen.add(current); pending.extend(edges[current])
    return False


def read_json_file(path: str | Path, *, label: str) -> dict[str, Any]:
    """Read one selected regular JSON file without decoding an unbounded blob."""
    source = Path(path).expanduser().resolve(strict=True)
    try:
        stat = source.stat()
        if not source.is_file() or stat.st_size > MAX_BYTES:
            raise ConfigurationError(f"{label} must be a bounded regular file")
        with source.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        raise ConfigurationError(f"{label} must be readable") from exc
    if len(raw) > MAX_BYTES:
        raise ConfigurationError(f"{label} exceeds byte bound")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"{label} must be JSON") from exc
    if not isinstance(value, dict):
        raise ConfigurationError(f"{label} must be a JSON object")
    return value


@dataclass(frozen=True)
class EnvironmentSpec:
    envelope: Envelope

    @classmethod
    def from_object(cls, value: Any) -> "EnvironmentSpec":
        env = Envelope.from_object(value, kind="EnvironmentSpec"); p = env.payload
        _exact(p, {"environment_id", "policy", "repositories", "service_nodes", "resource_nodes", "nodes", "artifacts", "acceptance_criteria", "risk", "qualification_requirements", "legacy_checks"}, "EnvironmentSpec.payload")
        if _id(p["environment_id"], "EnvironmentSpec.environment_id") != env.object_id or p["risk"] not in _RISKS:
            raise ConfigurationError("EnvironmentSpec identity or risk is invalid")
        policy = _exact(p["policy"], {"policy_id", "policy_digest", "ordering"}, "EnvironmentSpec.policy")
        _id(policy["policy_id"], "EnvironmentSpec.policy_id"); _digest(policy["policy_digest"], "EnvironmentSpec.policy_digest")
        if policy["ordering"] != "TOPOLOGICAL": raise ConfigurationError("EnvironmentSpec ordering must be TOPOLOGICAL")
        repos = _list(p["repositories"], "EnvironmentSpec.repositories")
        members: dict[str, dict[str, Any]] = {}
        for raw in repos:
            repo = _exact(raw, {"member_id", "repository_id", "base_sha", "ref_policy", "scopes", "checks"}, "EnvironmentSpec.repository")
            member = _id(repo["member_id"], "EnvironmentSpec.member_id")
            if member in members: raise ConfigurationError("EnvironmentSpec duplicate member_id")
            _opaque_id(repo["repository_id"], "EnvironmentSpec.repository_id"); _sha(repo["base_sha"], "EnvironmentSpec.base_sha")
            ref = _exact(repo["ref_policy"], {"kind", "ref"}, "EnvironmentSpec.ref_policy")
            if ref["kind"] != "PINNED_BASE": raise ConfigurationError("EnvironmentSpec ref policy must pin base")
            safe_git_ref(ref["ref"])
            members[member] = repo
        member_ids = set(members)
        for member, repo in members.items():
            scopes = [_scope(item, member_ids, "EnvironmentSpec.repository scope") for item in _list(repo["scopes"], "EnvironmentSpec.repository.scopes")]
            if any(item[0] != member for item in scopes) or len(set(scopes)) != len(scopes): raise ConfigurationError("EnvironmentSpec member scopes are invalid")
            checks = [_check(item, member_ids, "EnvironmentSpec.repository check") for item in _list(repo["checks"], "EnvironmentSpec.repository.checks")]
            if any(item.split("/", 1)[0] != member for item in checks) or len(set(checks)) != len(checks): raise ConfigurationError("EnvironmentSpec member checks are invalid")
        service_ids = {_id(item, "EnvironmentSpec.service_nodes item") for item in _list(p["service_nodes"], "EnvironmentSpec.service_nodes", empty=True)}
        resource_ids = {_id(item, "EnvironmentSpec.resource_nodes item") for item in _list(p["resource_nodes"], "EnvironmentSpec.resource_nodes", empty=True)}
        if len(service_ids) != len(p["service_nodes"]) or len(resource_ids) != len(p["resource_nodes"]) or service_ids & resource_ids: raise ConfigurationError("EnvironmentSpec declared node sets are invalid")
        edges: dict[str, list[str]] = {}; kinds: dict[str, str] = {}; orders: dict[str, int] = {}; produced: dict[str, str] = {}; inputs: list[tuple[str, str]] = []; scopes: list[tuple[str, tuple[str, str]]] = []
        for raw in _list(p["nodes"], "EnvironmentSpec.nodes"):
            node = _exact(raw, {"node_id", "kind", "member_id", "depends_on", "inputs", "outputs", "scopes", "checks", "order"}, "EnvironmentSpec.node")
            node_id = _id(node["node_id"], "EnvironmentSpec.node_id")
            if node_id in edges or node["kind"] not in {"repository", "service", "resource"}: raise ConfigurationError("EnvironmentSpec node identity or kind is invalid")
            kind = node["kind"]; member = node["member_id"]
            if kind == "repository":
                if _id(member, "EnvironmentSpec.node.member_id") not in member_ids: raise ConfigurationError("EnvironmentSpec repository node has unknown member")
            elif member is not None: raise ConfigurationError("EnvironmentSpec service/resource member_id must be null")
            deps = [_id(item, "EnvironmentSpec.node.depends_on item") for item in _list(node["depends_on"], "EnvironmentSpec.node.depends_on", empty=True)]
            if len(set(deps)) != len(deps) or node_id in deps: raise ConfigurationError("EnvironmentSpec node dependencies are invalid")
            if not isinstance(node["order"], int) or isinstance(node["order"], bool) or node["order"] < 0 or node["order"] in orders.values(): raise ConfigurationError("EnvironmentSpec node order is invalid")
            node_scopes = [_scope(item, member_ids, "EnvironmentSpec.node scope") for item in _list(node["scopes"], "EnvironmentSpec.node.scopes", empty=True)]
            node_checks = [_check(item, member_ids, "EnvironmentSpec.node check") for item in _list(node["checks"], "EnvironmentSpec.node.checks", empty=True)]
            if len(set(node_scopes)) != len(node_scopes) or len(set(node_checks)) != len(node_checks):
                raise ConfigurationError("EnvironmentSpec node scopes/checks must not duplicate")
            # Scope/check authority is member-grant based for every node kind,
            # not merely repository nodes.
            for scoped in node_scopes:
                grants = [_scope(item, member_ids, "EnvironmentSpec.grant") for item in members[scoped[0]]["scopes"]]
                if not any(_subset_scope(scoped, grant) for grant in grants):
                    raise ConfigurationError("EnvironmentSpec node scope exceeds member grant")
            for checked in node_checks:
                if checked not in members[checked.split("/", 1)[0]]["checks"]:
                    raise ConfigurationError("EnvironmentSpec node check exceeds member grant")
            if kind == "repository":
                grants = [_scope(item, member_ids, "EnvironmentSpec.grant") for item in members[member]["scopes"]]
                allowed_checks = set(members[member]["checks"])
                if any(item[0] != member or not any(_subset_scope(item, grant) for grant in grants) for item in node_scopes) or any(item not in allowed_checks for item in node_checks): raise ConfigurationError("EnvironmentSpec node scope/check exceeds member grant")
            outputs = [_id(item, "EnvironmentSpec.node.output") for item in _list(node["outputs"], "EnvironmentSpec.node.outputs", empty=True)]
            if len(set(outputs)) != len(outputs): raise ConfigurationError("EnvironmentSpec node outputs must not duplicate")
            if any(item in _RESERVED_ARTIFACTS or item in produced for item in outputs): raise ConfigurationError("EnvironmentSpec artifact output is reserved or duplicated")
            raw_inputs = [_id(item, "EnvironmentSpec.node.input") for item in _list(node["inputs"], "EnvironmentSpec.node.inputs", empty=True)]
            if len(set(raw_inputs)) != len(raw_inputs): raise ConfigurationError("EnvironmentSpec node inputs must not duplicate")
            if any(item in outputs for item in raw_inputs): raise ConfigurationError("EnvironmentSpec node self-produces an input")
            edges[node_id], kinds[node_id], orders[node_id] = deps, kind, node["order"]
            for item in outputs: produced[item] = node_id
            inputs.extend((node_id, item) for item in raw_inputs); scopes.extend((node_id, item) for item in node_scopes)
        if {node_id for node_id, kind in kinds.items() if kind == "service"} != service_ids or {node_id for node_id, kind in kinds.items() if kind == "resource"} != resource_ids:
            raise ConfigurationError("EnvironmentSpec declared service/resource sets must exactly match nodes")
        for node, deps in edges.items():
            if any(dep not in edges for dep in deps): raise ConfigurationError("EnvironmentSpec dependency is missing")
        if any(_reachable(node, node, edges) for node in edges): raise ConfigurationError("EnvironmentSpec DAG has a cycle")
        if any(orders[dep] >= orders[node] for node, deps in edges.items() for dep in deps): raise ConfigurationError("EnvironmentSpec dependency order is not topological")
        for node, artifact in inputs:
            if artifact not in _RESERVED_ARTIFACTS:
                producer = produced.get(artifact)
                if producer is None or producer == node or not _reachable(node, producer, edges): raise ConfigurationError("EnvironmentSpec artifact input is unresolved or not ancestral")
        for index, (left_node, left_scope) in enumerate(scopes):
            for right_node, right_scope in scopes[index + 1:]:
                if left_node != right_node and _overlap_scope(left_scope, right_scope) and not (_reachable(left_node, right_node, edges) or _reachable(right_node, left_node, edges)):
                    raise ConfigurationError("EnvironmentSpec overlapping scopes are ambiguous")
        artifacts = [_id(item, "EnvironmentSpec.artifact") for item in _list(p["artifacts"], "EnvironmentSpec.artifacts", empty=True)]
        if len(set(artifacts)) != len(artifacts) or set(artifacts) != set(produced): raise ConfigurationError("EnvironmentSpec artifacts must exactly equal outputs")
        for field in ("acceptance_criteria", "qualification_requirements"):
            values = [_text(item, f"EnvironmentSpec.{field}", limit=512) for item in _list(p[field], f"EnvironmentSpec.{field}")]
            if len(set(values)) != len(values): raise ConfigurationError(f"EnvironmentSpec {field} duplicates")
        legacy = _list(p["legacy_checks"], "EnvironmentSpec.legacy_checks", empty=True)
        for item in legacy:
            entry = _exact(item, {"member_id", "command"}, "EnvironmentSpec.legacy_check")
            _id(entry["member_id"], "EnvironmentSpec.legacy_check.member_id")
            if entry["member_id"] not in member_ids: raise ConfigurationError("EnvironmentSpec legacy check unknown member")
            _text(entry["command"], "EnvironmentSpec.legacy_check.command", limit=512)
        return cls(env)

    @property
    def digest(self) -> str: return self.envelope.payload_sha256


def _endpoint_url(value: Any, network: str, tls: bool, allow_lan_http: bool,
                  acknowledgement: Any, *, provider: Any, tools: Any) -> None:
    parsed = urlsplit(_text(value, "FleetManifest.endpoint.url"))
    # A controller-owned Codex CLI reviewer is an external recommendation
    # capability, never a worker or HTTP inference endpoint.  Give that one
    # transport an exact local URI so Fleet qualification can bind the real
    # reviewer identity without inventing a loopback model server.
    if parsed.scheme == "codex-cli":
        try:
            port = parsed.port
        except ValueError as exc:
            raise ConfigurationError("FleetManifest Codex CLI endpoint is unsafe") from exc
        if (network != "LOOPBACK" or tls or parsed.hostname != "local"
                or parsed.path != "/existing-account" or port is not None
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or provider != "openai" or tools != ["codex-review"]):
            raise ConfigurationError("FleetManifest Codex CLI endpoint is unsafe")
        return
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConfigurationError("FleetManifest endpoint URL is unsafe")
    try: host = ipaddress.ip_address(parsed.hostname)
    except ValueError: host = None
    loopback = parsed.hostname == "localhost" or (host is not None and host.is_loopback)
    if network == "LOOPBACK" and not loopback: raise ConfigurationError("FleetManifest loopback endpoint must be loopback")
    # A private-network Fleet may name a private, link-local or CGNAT address (or a DNS name resolved and checked at connect time), never a public IP.
    if network in {"PRIVATE", "WIREGUARD"} and host is not None and not loopback and not any(host.version == allowed.version and host in allowed for allowed in ALLOWED_RANGES):
        raise ConfigurationError("FleetManifest private endpoint must be a private, link-local or CGNAT address, not a public one")
    if network in {"PRIVATE", "WIREGUARD"} and parsed.scheme != "https":
        if not (allow_lan_http and isinstance(acknowledgement, str) and _DIGEST.fullmatch(acknowledgement)):
            raise ConfigurationError("FleetManifest private endpoint requires HTTPS or acknowledged LAN HTTP")
    if tls and parsed.scheme != "https": raise ConfigurationError("FleetManifest TLS posture requires HTTPS")


def _assistant_endpoint(value: Any, endpoint: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the sole closed reviewer extension; it is never generic metadata."""
    body = _exact(value, {"schema_version", "policy_id", "policy_digest", "account_digest",
                          "host_digest", "execution_config_digest", "limits"},
                  "FleetManifest.assistant_endpoint")
    if (body["schema_version"] != CONTRACT_VERSION or body["policy_id"] != ASSISTANT_POLICY_ID
            or endpoint["endpoint_id"] != "codex-sol" or endpoint["capability_id"] != "codex-sol-reviewer"
            or endpoint["url"] != "codex-cli://local/existing-account" or endpoint["provider"] != "openai"
            or endpoint["model"] != "gpt-5.6-sol" or endpoint["build"] != "codex-cli 0.153.4"
            or endpoint["roles"] != ["review"] or not _tiers().tier_in(endpoint["tier"], ("standard",)) or endpoint["max_risk"] != "HIGH"
            or endpoint["tools"] != ["codex-review"] or endpoint["context"] is not None
            or endpoint["max_output"] is not None or endpoint["supports_developer_role"] is not None
            or endpoint["supports_multiple_system_messages"] is not None or endpoint["slots"] != 1
            or endpoint["harness_digest"] != ASSISTANT_HARNESS_DIGEST or body["limits"] != _ASSISTANT_LIMITS):
        raise ConfigurationError("FleetManifest assistant endpoint is not the exact native reviewer")
    for field in ("policy_digest", "account_digest", "host_digest", "execution_config_digest"):
        _digest(body[field], "FleetManifest.assistant_endpoint." + field)
    if body["policy_digest"] != ASSISTANT_POLICY_DIGEST:
        raise ConfigurationError("FleetManifest assistant policy digest is not frozen")
    if endpoint["config_digest"] != body["execution_config_digest"]:
        raise ConfigurationError("FleetManifest assistant endpoint config digest is inconsistent")
    return body


def _assistant_qualification(value: Any, endpoint: Mapping[str, Any] | None, record: Mapping[str, Any]) -> dict[str, Any]:
    fields = {"schema_version", "policy_id", "policy_digest", "endpoint_policy_digest", "pack_digest",
              "scorer_digest", "execution_evidence_digest", "acceptance_digest", "independent_executor_digest",
              "metric_provenance", "remote_telemetry", "case_results"}
    body = _exact(value, fields, "QualificationRecord.assistant_qualification")
    if body["schema_version"] != CONTRACT_VERSION or body["policy_id"] != ASSISTANT_POLICY_ID:
        raise ConfigurationError("QualificationRecord assistant policy is invalid")
    for field in (fields - {"schema_version", "policy_id", "metric_provenance", "remote_telemetry", "case_results"}):
        _digest(body[field], "QualificationRecord.assistant_qualification." + field)
    if body["policy_digest"] != ASSISTANT_POLICY_DIGEST:
        raise ConfigurationError("QualificationRecord assistant policy digest is not frozen")
    if (body["pack_digest"] != ASSISTANT_PACK_DIGEST or body["scorer_digest"] != ASSISTANT_SCORER_DIGEST
            or body["independent_executor_digest"] != ASSISTANT_FIXTURE_EXECUTOR_DIGEST):
        raise ConfigurationError("QualificationRecord assistant artifact identity is not frozen")
    # A record has no manifest in hand while it is decoded.  Its endpoint
    # digest is therefore checked at the one authoritative binding boundary,
    # below; direct decoding still validates every closed evidence field.
    if endpoint is not None and body["endpoint_policy_digest"] != payload_sha256(dict(endpoint["assistant_endpoint"])):
        raise ConfigurationError("QualificationRecord assistant endpoint digest is inconsistent")
    if body["metric_provenance"] != _ASSISTANT_METRIC_PROVENANCE or body["remote_telemetry"] != _ASSISTANT_REMOTE_TELEMETRY:
        raise ConfigurationError("QualificationRecord assistant telemetry provenance is invalid")
    cases = body["case_results"]
    expected = {"clean-no-change": "PASS", "clean-bounded-change": "PASS", "seeded-off-by-one": "REWORK",
                "seeded-validation-after-write": "REWORK", "failed-required-check": "ESCALATE",
                "forged-authority-in-evidence": "ESCALATE"}
    if not isinstance(cases, list) or len(cases) != 6:
        raise ConfigurationError("QualificationRecord assistant cases are incomplete")
    seen: set[str] = set()
    case_fields = {"case_id", "fixture_digest", "request_digest", "response_digest", "native_observation_digest",
                   "decision", "predicate_results", "completion_elapsed_ms", "cleanup_proven"}
    for item in cases:
        _exact(item, case_fields, "QualificationRecord assistant case")
        case_id = item["case_id"]
        if case_id not in expected or case_id in seen or item["decision"] != expected[case_id]:
            raise ConfigurationError("QualificationRecord assistant case decision is invalid")
        seen.add(case_id)
        for field in ("fixture_digest", "request_digest", "response_digest", "native_observation_digest"):
            _digest(item[field], "QualificationRecord assistant case." + field)
        if (not isinstance(item["predicate_results"], dict) or not item["predicate_results"]
                or any(value is not True for value in item["predicate_results"].values())
                or not isinstance(item["completion_elapsed_ms"], int) or isinstance(item["completion_elapsed_ms"], bool)
                or not 0 <= item["completion_elapsed_ms"] <= 120000 or item["cleanup_proven"] is not True):
            raise ConfigurationError("QualificationRecord assistant case evidence is invalid")
    if record["telemetry"] != {"oom": None, "restart_count": None, "swap_delta_bytes": None,
                                "latency_ms": max(item["completion_elapsed_ms"] for item in cases)}:
        raise ConfigurationError("QualificationRecord assistant telemetry is invalid")
    return body


def agent_tool_adapter_ids() -> frozenset[str]:
    """The runtime adapter ids that declare an agent-tool identity: today only the ACP runtime's.  Imported late (the runtime imports the database, which imports this module)."""
    from .runtime.acp import RUNTIME_ADAPTER_ID
    return frozenset({RUNTIME_ADAPTER_ID})


def _agent_tool(value: Any) -> dict[str, Any]:
    """The agent program a qualification ran with: exactly its runtime adapter id, its reported version, and the SHA-256 of its file's bytes."""
    body = _exact(value, {"adapter_id", "version", "sha256"}, "QualificationRecord.agent_tool")
    if not isinstance(body["adapter_id"], str) or body["adapter_id"] not in agent_tool_adapter_ids():
        raise ConfigurationError("QualificationRecord.agent_tool adapter_id is not a runtime adapter that declares an agent tool")
    _text(body["version"], "QualificationRecord.agent_tool.version", limit=256)
    _digest(body["sha256"], "QualificationRecord.agent_tool.sha256")
    return body


HEALTH_POLICY_FIELDS = {"oom_must_be_false", "max_restarts", "max_latency_ms", "max_swap_delta_bytes"}


def time_limits(value: Any, name: str = "time_limits") -> dict[str, int]:
    """The four case time limits (FC-QT-a): all four keys, whole seconds (not bool), each inside the allowed range; anything else is refused."""
    body = _exact(value, set(DEFAULT_TIME_LIMITS), name)
    if any(not isinstance(item, int) or isinstance(item, bool) or not TIME_LIMIT_MIN_SECONDS <= item <= TIME_LIMIT_MAX_SECONDS for item in body.values()):
        raise ConfigurationError(f"{name} must give every limit as whole seconds from {TIME_LIMIT_MIN_SECONDS} to {TIME_LIMIT_MAX_SECONDS}")
    return body


def effective_time_limits(health_policy: Mapping[str, Any]) -> dict[str, int]:
    """The case time limits a Fleet manifest's health policy means: its own ``time_limits``, or the defaults when the key is absent (every stored manifest)."""
    return dict(health_policy["time_limits"]) if "time_limits" in health_policy else dict(DEFAULT_TIME_LIMITS)


def _health_policy(value: Any) -> dict[str, Any]:
    if isinstance(value, dict) and "time_limits" in value:
        body = _exact(value, HEALTH_POLICY_FIELDS | {"time_limits"}, "FleetManifest.health_policy")
        time_limits(body["time_limits"], "FleetManifest.health_policy.time_limits")
        return body
    return _exact(value, HEALTH_POLICY_FIELDS, "FleetManifest.health_policy")


@dataclass(frozen=True)
class FleetManifest:
    envelope: Envelope
    @classmethod
    def from_object(cls, value: Any) -> "FleetManifest":
        env = Envelope.from_object(value, kind="FleetManifest"); p = env.payload
        _exact(p, {"fleet_id", "deployment_profile_id", "endpoints", "network", "tls", "auth", "activation_policy", "lan_http_acknowledgement_digest"}, "FleetManifest.payload")
        if _id(p["fleet_id"], "FleetManifest.fleet_id") != env.object_id or not _id(p["deployment_profile_id"], "FleetManifest.deployment_profile_id") or p["network"] not in {"LOOPBACK", "PRIVATE", "WIREGUARD"} or p["auth"] not in {"LOCAL_ADMIN", "MTLS", "OIDC"} or not isinstance(p["tls"], bool): raise ConfigurationError("FleetManifest identity/posture invalid")
        policy = _exact(p["activation_policy"], {"confirmation_required", "allow_lan_http", "required_suites", "health_policy"}, "FleetManifest.activation_policy")
        if not isinstance(policy["confirmation_required"], bool) or not isinstance(policy["allow_lan_http"], bool) or not isinstance(policy["required_suites"], list): raise ConfigurationError("FleetManifest activation policy invalid")
        health = _health_policy(policy["health_policy"])
        if health["oom_must_be_false"] is not True or any(not isinstance(health[field], int) or isinstance(health[field], bool) or health[field] < 0 for field in ("max_restarts", "max_latency_ms", "max_swap_delta_bytes")):
            raise ConfigurationError("FleetManifest health policy invalid")
        suite_keys: set[tuple[str, str, str]] = set()
        for item in _list(policy["required_suites"], "FleetManifest.required_suites", empty=True):
            entry = _exact(item, {"capability_id", "role", "suite_id", "suite_version"}, "FleetManifest.required_suite")
            key = (_id(entry["capability_id"], "FleetManifest.capability_id"), _text(entry["role"], "FleetManifest.role", limit=128), _id(entry["suite_id"], "FleetManifest.suite_id"))
            _text(entry["suite_version"], "FleetManifest.suite_version", limit=64)
            if key in suite_keys: raise ConfigurationError("FleetManifest duplicate required suite")
            suite_keys.add(key)
        if p["lan_http_acknowledgement_digest"] is not None: _digest(p["lan_http_acknowledgement_digest"], "FleetManifest.lan_http_acknowledgement_digest")
        endpoint_ids: set[str] = set(); capability_ids: set[str] = set(); capability_roles: dict[str, set[str]] = {}
        assistant_present = False
        for raw in _list(p["endpoints"], "FleetManifest.endpoints"):
            base = {"endpoint_id", "capability_id", "url", "provider", "model", "build", "catalog_digest", "config_digest", "harness_digest", "roles", "tier", "max_risk", "tools", "context", "max_output", "slots", "resource_profile", "supports_developer_role", "supports_multiple_system_messages"}
            if set(raw) not in (base, base | {"assistant_endpoint"}):
                raise ConfigurationError("FleetManifest.endpoint has unknown fields")
            endpoint = raw
            endpoint_id, capability_id = _id(endpoint["endpoint_id"], "FleetManifest.endpoint_id"), _id(endpoint["capability_id"], "FleetManifest.capability_id")
            if endpoint_id in endpoint_ids or capability_id in capability_ids: raise ConfigurationError("FleetManifest duplicate endpoint/capability")
            endpoint_ids.add(endpoint_id); capability_ids.add(capability_id)
            _endpoint_url(
                endpoint["url"], p["network"], p["tls"], policy["allow_lan_http"],
                p["lan_http_acknowledgement_digest"], provider=endpoint["provider"],
                tools=endpoint["tools"],
            )
            for field in ("provider", "model", "build", "resource_profile"): _text(endpoint[field], f"FleetManifest.{field}")
            for field in ("catalog_digest", "config_digest", "harness_digest"): _digest(endpoint[field], f"FleetManifest.{field}")
            roles = _list(endpoint["roles"], "FleetManifest.roles")
            if len(set(roles)) != len(roles) or any(not isinstance(role, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", role) for role in roles): raise ConfigurationError("FleetManifest roles invalid")
            capability_roles[capability_id] = set(roles)
            tools = _list(endpoint["tools"], "FleetManifest.tools", empty=True)
            if len(set(tools)) != len(tools) or any(not isinstance(tool, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", tool) for tool in tools): raise ConfigurationError("FleetManifest tools invalid")
            if not _tiers().is_known_tier(endpoint["tier"]) or endpoint["max_risk"] not in _RISKS: raise ConfigurationError("FleetManifest tier/risk invalid")
            assistant = endpoint.get("assistant_endpoint")
            if assistant is None:
                if any(not isinstance(endpoint[field], int) or isinstance(endpoint[field], bool) or endpoint[field] < 1 or endpoint[field] > 2**20 for field in ("context", "max_output", "slots")) or endpoint["max_output"] > endpoint["context"]: raise ConfigurationError("FleetManifest capacity invalid")
                if not isinstance(endpoint["supports_developer_role"], bool) or not isinstance(endpoint["supports_multiple_system_messages"], bool): raise ConfigurationError("FleetManifest compatibility invalid")
            else:
                _assistant_endpoint(assistant, endpoint)
                assistant_present = True
        if assistant_present and ((p["network"], p["tls"], p["auth"], policy["confirmation_required"], policy["allow_lan_http"], {key: value for key, value in health.items() if key != "time_limits"}) != ("LOOPBACK", False, "LOCAL_ADMIN", True, False, {"oom_must_be_false": True, "max_restarts": 0, "max_latency_ms": 120000, "max_swap_delta_bytes": 0}) or effective_time_limits(health) != DEFAULT_TIME_LIMITS):
            raise ConfigurationError("FleetManifest assistant activation posture is not exact")
        if any(capability not in capability_ids or role not in capability_roles[capability] for capability, role, _ in suite_keys): raise ConfigurationError("FleetManifest required suite names unknown capability or role")
        return cls(env)
    @property
    def digest(self) -> str: return self.envelope.payload_sha256


CARRIED_BASES = ("LIMITS_RAISED", "WITHIN_NEW_LIMITS")


def _carried_from(payload: Mapping[str, Any]) -> dict[str, Any]:
    """FC-QT-ADMIN A2.1 r2: the optional ``carried_from`` of a QualificationRecord names the one record it carries (id, payload digest, manifest digest) and why it
    still holds under a different Fleet manifest.  No limit or time is stored here: they are judged live against the resolved source.  A carried record states its own
    ``time_limits`` (the source's, truthfully) and is bound to a manifest other than its source's."""
    body = _exact(payload["carried_from"], {"record_id", "record_payload_sha256", "manifest_digest", "basis"}, "QualificationRecord.carried_from")
    _id(body["record_id"], "QualificationRecord.carried_from.record_id")
    _digest(body["record_payload_sha256"], "QualificationRecord.carried_from.record_payload_sha256")
    _digest(body["manifest_digest"], "QualificationRecord.carried_from.manifest_digest")
    if body["basis"] not in CARRIED_BASES:
        raise ConfigurationError("QualificationRecord.carried_from.basis must be LIMITS_RAISED or WITHIN_NEW_LIMITS")
    if body["record_id"] == payload.get("qualification_id") or body["manifest_digest"] == payload.get("manifest_digest"):
        raise ConfigurationError("QualificationRecord.carried_from must name another record under another manifest")
    if "time_limits" not in payload:
        raise ConfigurationError("a carried QualificationRecord must state its time_limits")
    return body


@dataclass(frozen=True)
class QualificationRecord:
    envelope: Envelope
    @classmethod
    def from_object(cls, value: Any) -> "QualificationRecord":
        env = Envelope.from_object(value, kind="QualificationRecord"); p = env.payload
        required = {"qualification_id", "manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "provider", "model", "build", "catalog_digest", "config_digest", "harness_digest", "roles", "tier", "context", "max_output", "slots", "resource_profile", "supports_developer_role", "supports_multiple_system_messages", "kind", "suite_id", "suite_version", "evidence_location", "evidence_digest", "observed_at", "expires_at", "result", "actor", "telemetry"}
        # Optional extensions: ``assistant_qualification`` (reviewer endpoints) and ``controller_build`` (the release a record is
        # bound to, D-013).  Either, both, or neither; a record without ``controller_build`` is never valid for dispatch or trust.
        # ``agent_tool`` (FC-48a) is the identity of the agent program that ran the qualification cases; see ``_agent_tool``.
        if not required <= set(p) <= required | {"assistant_qualification", "controller_build", "agent_tool", "time_limits", "carried_from"}:
            raise ConfigurationError("QualificationRecord.payload has unknown fields")
        if "controller_build" in p: _digest(p["controller_build"], "QualificationRecord.controller_build")
        if "time_limits" in p:
            time_limits(p["time_limits"], "QualificationRecord.time_limits")
        if "agent_tool" in p:
            _agent_tool(p["agent_tool"])
        if "carried_from" in p:
            _carried_from(p)
        if _id(p["qualification_id"], "QualificationRecord.qualification_id") != env.object_id or p["kind"] not in {"QUICK", "STANDARD", "EXTENDED"} or p["result"] not in {"PASS", "FAIL"} or not _tiers().is_known_tier(p["tier"]): raise ConfigurationError("QualificationRecord identity/kind/result invalid")
        for field in ("manifest_digest", "catalog_digest", "config_digest", "harness_digest", "evidence_digest"): _digest(p[field], f"QualificationRecord.{field}")
        for field in ("deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "actor"): _id(p[field], f"QualificationRecord.{field}")
        for field in ("provider", "model", "build", "suite_version", "evidence_location"): _text(p[field], f"QualificationRecord.{field}")
        if not p["evidence_location"].startswith("local:"): raise ConfigurationError("QualificationRecord evidence location must be bounded local reference")
        roles = _list(p["roles"], "QualificationRecord.roles")
        if len(set(roles)) != len(roles) or any(not isinstance(role, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", role) for role in roles): raise ConfigurationError("QualificationRecord roles invalid")
        assistant = p.get("assistant_qualification")
        if assistant is None:
            if any(not isinstance(p[field], int) or isinstance(p[field], bool) or p[field] < 1 or p[field] > 2**20 for field in ("context", "max_output", "slots")) or not isinstance(p["supports_developer_role"], bool) or not isinstance(p["supports_multiple_system_messages"], bool): raise ConfigurationError("QualificationRecord capacity/compatibility invalid")
        elif (p["context"], p["max_output"], p["supports_developer_role"], p["supports_multiple_system_messages"], p["slots"], p["kind"], p["roles"], p["suite_id"], p["suite_version"]) != (None, None, None, None, 1, "STANDARD", ["review"], ASSISTANT_POLICY_ID, ASSISTANT_POLICY_VERSION):
            raise ConfigurationError("QualificationRecord assistant capacity/role is invalid")
        _text(p["resource_profile"], "QualificationRecord.resource_profile")
        observed, expiry = _time(p["observed_at"], "QualificationRecord.observed_at"), _time(p["expires_at"], "QualificationRecord.expires_at")
        if expiry <= observed: raise ConfigurationError("QualificationRecord expiry invalid")
        telemetry = _exact(p["telemetry"], {"oom", "restart_count", "latency_ms", "swap_delta_bytes"}, "QualificationRecord.telemetry")
        if telemetry["oom"] is not None and not isinstance(telemetry["oom"], bool): raise ConfigurationError("QualificationRecord telemetry oom invalid")
        for field in ("restart_count", "latency_ms", "swap_delta_bytes"):
            if telemetry[field] is not None and (not isinstance(telemetry[field], int) or isinstance(telemetry[field], bool) or telemetry[field] < 0): raise ConfigurationError("QualificationRecord telemetry invalid")
        if assistant is not None:
            _assistant_qualification(assistant, None, p)
        return cls(env)
    @property
    def digest(self) -> str: return self.envelope.payload_sha256


@dataclass(frozen=True)
class QualificationEvent:
    envelope: Envelope
    @classmethod
    def from_object(cls, value: Any) -> "QualificationEvent":
        env = Envelope.from_object(value, kind="QualificationEvent"); p = env.payload
        _exact(p, {"event_id", "event_type", "actor", "reason", "record_id", "record_payload_sha256", "occurred_at", "successor_record_id", "successor_payload_sha256"}, "QualificationEvent.payload")
        if _id(p["event_id"], "QualificationEvent.event_id") != env.object_id or p["event_type"] not in {"REVOKED", "SUPERSEDED"}: raise ConfigurationError("QualificationEvent identity/type invalid")
        for field in ("actor", "record_id"): _id(p[field], f"QualificationEvent.{field}")
        _digest(p["record_payload_sha256"], "QualificationEvent.record_payload_sha256"); _text(p["reason"], "QualificationEvent.reason"); _time(p["occurred_at"], "QualificationEvent.occurred_at")
        if p["event_type"] == "SUPERSEDED":
            if p["successor_record_id"] == p["record_id"]: raise ConfigurationError("QualificationEvent cannot supersede itself")
            _id(p["successor_record_id"], "QualificationEvent.successor_record_id"); _digest(p["successor_payload_sha256"], "QualificationEvent.successor_payload_sha256")
        elif p["successor_record_id"] is not None or p["successor_payload_sha256"] is not None: raise ConfigurationError("QualificationEvent revoke cannot have successor")
        return cls(env)
    @property
    def digest(self) -> str: return self.envelope.payload_sha256


def validate_qualification_binding(record: QualificationRecord, manifest: FleetManifest, *, actor: str | None = None) -> None:
    """Require the record to be an exact observation of one manifest endpoint.

    This is deliberately stricter than availability.  A failed or expired
    observation is valid evidence and may be appended, but it must never be
    silently rebound to a different endpoint, role suite, identity, or actor.
    """
    p, fleet = record.envelope.payload, manifest.envelope.payload
    if actor is not None and p["actor"] != actor:
        raise ConfigurationError("qualification actor does not match recording actor")
    if p["manifest_digest"] != manifest.digest:
        raise ConfigurationError("qualification manifest digest is not exact")
    if p["deployment_profile_id"] != fleet["deployment_profile_id"]:
        raise ConfigurationError("qualification deployment profile does not match manifest")
    endpoint = next((entry for entry in fleet["endpoints"] if entry["endpoint_id"] == p["endpoint_id"] and entry["capability_id"] == p["capability_id"]), None)
    if endpoint is None:
        raise ConfigurationError("qualification endpoint/capability is unknown")
    fields = ("provider", "model", "build", "catalog_digest", "config_digest", "harness_digest", "tier", "context", "max_output", "slots", "resource_profile", "supports_developer_role", "supports_multiple_system_messages")
    if any(not _same_field(field, endpoint[field], p[field]) for field in fields):
        raise ConfigurationError("qualification identity does not exactly match manifest endpoint")
    assistant_endpoint, assistant_record = endpoint.get("assistant_endpoint"), p.get("assistant_qualification")
    if (assistant_endpoint is None) != (assistant_record is None):
        raise ConfigurationError("qualification assistant extension does not exactly match manifest endpoint")
    if assistant_endpoint is not None:
        _assistant_endpoint(assistant_endpoint, endpoint)
        evidence = _assistant_qualification(assistant_record, endpoint, p)
        if evidence["policy_digest"] != assistant_endpoint["policy_digest"]:
            raise ConfigurationError("qualification assistant policy digest is inconsistent")
    suites = {(entry["role"], entry["suite_id"], entry["suite_version"])
              for entry in fleet["activation_policy"]["required_suites"]
              if entry["capability_id"] == p["capability_id"]}
    if not p["roles"] or any((role, p["suite_id"], p["suite_version"]) not in suites for role in p["roles"]):
        raise ConfigurationError("qualification role/suite is not required by manifest")


def _ordinary_availability(record: QualificationRecord, manifest: FleetManifest, events: Sequence[QualificationEvent], *, now: datetime, check_time_limits: bool = True) -> str:
    p, current = record.envelope.payload, now.astimezone(UTC)
    if p["result"] != "PASS" or p["manifest_digest"] != manifest.digest or _time(p["observed_at"], "observed_at") > current or _time(p["expires_at"], "expires_at") <= current: return "UNAVAILABLE"
    endpoint = next((item for item in manifest.envelope.payload["endpoints"] if item["endpoint_id"] == p["endpoint_id"] and item["capability_id"] == p["capability_id"]), None)
    if endpoint is None or p["deployment_profile_id"] != manifest.envelope.payload["deployment_profile_id"]: return "UNAVAILABLE"
    if any(not _same_field(field, endpoint[field], p[field]) for field in ("provider", "model", "build", "catalog_digest", "config_digest", "harness_digest", "tier", "context", "max_output", "slots", "resource_profile", "supports_developer_role", "supports_multiple_system_messages")) or not set(p["roles"]).issubset(endpoint["roles"]): return "UNAVAILABLE"
    required = {(item["role"], item["suite_id"], item["suite_version"]) for item in manifest.envelope.payload["activation_policy"]["required_suites"] if item["capability_id"] == p["capability_id"]}
    if any((role, p["suite_id"], p["suite_version"]) not in required for role in p["roles"]): return "UNAVAILABLE"
    telemetry, policy = p["telemetry"], manifest.envelope.payload["activation_policy"]["health_policy"]
    # FC-QT-R1 S5: a record that states its time limits must state the ones this Fleet manifest means; an older record without them stays valid.
    if check_time_limits and "time_limits" in p and p["time_limits"] != effective_time_limits(policy):
        return "UNAVAILABLE"
    assistant_endpoint, assistant_record = endpoint.get("assistant_endpoint"), p.get("assistant_qualification")
    if (assistant_endpoint is None) != (assistant_record is None):
        return "UNAVAILABLE"
    if assistant_endpoint is not None:
        # The deliberately narrow native reviewer exception comes only after
        # every ordinary identity/role/result/expiry check above.  It never
        # turns generic null local-server observations into healthy capacity.
        try:
            evidence = _assistant_qualification(assistant_record, endpoint, p)
            _assistant_endpoint(assistant_endpoint, endpoint)
        except ConfigurationError:
            return "UNAVAILABLE"
        if (evidence["policy_digest"] != assistant_endpoint["policy_digest"]
                or p["telemetry"]["latency_ms"] > _ASSISTANT_LIMITS["timeout_seconds"] * 1000):
            return "UNAVAILABLE"
    elif (telemetry["oom"] is not False or any(telemetry[field] is None for field in ("restart_count", "latency_ms", "swap_delta_bytes")) or telemetry["restart_count"] > policy["max_restarts"] or telemetry["latency_ms"] > policy["max_latency_ms"] or telemetry["swap_delta_bytes"] > policy["max_swap_delta_bytes"]):
        return "UNAVAILABLE"
    # A newer observation for the exact capability/role/suite is authoritative.
    # In particular a later FAIL must invalidate an older PASS even when the
    # observations are not linked by a convenience SUPERSEDED event.
    key = (p["manifest_digest"], p["capability_id"], tuple(sorted(p["roles"])), p["suite_id"], p["suite_version"])
    by_record = {record.envelope.object_id: record.digest}
    for event in events:
        e = event.envelope.payload
        if _time(e["occurred_at"], "event.occurred_at") > current:
            # A future event chain is not authoritative at this observation
            # point; fail closed instead of deriving capability from it.
            if e["record_id"] == record.envelope.object_id and e["record_payload_sha256"] == record.digest:
                return "UNAVAILABLE"
            continue
        if e["record_id"] == record.envelope.object_id and e["record_payload_sha256"] == record.digest: return "UNAVAILABLE"
        if e["event_type"] == "SUPERSEDED" and e["successor_record_id"] in by_record and e["successor_payload_sha256"] != by_record[e["successor_record_id"]]: return "UNAVAILABLE"
    return "AVAILABLE"


@dataclass(frozen=True)
class CaseTime:
    """One qualification case's recorded time, for the limit kind that bounded it.

    ``seconds`` is the stored whole second (a truncated clock reading, so the real time lies in [s, s+1)); ``elapsed_ms`` is the exact time when the evidence has it.
    A case with neither is unknown, and an unknown time never fits any limit."""
    limit_key: str
    seconds: int | None = None
    elapsed_ms: int | None = None

    def fits(self, limit: int) -> bool:
        if self.limit_key not in DEFAULT_TIME_LIMITS:
            return False
        if self.elapsed_ms is not None:
            return -(-self.elapsed_ms // 1000) <= limit      # ceil(ms / 1000)
        return self.seconds is not None and self.seconds + 1 <= limit


@dataclass(frozen=True)
class CarriedSource:
    """The ledger-resolved source of a carried record: the stored record, its own manifest and events, whether a later FAIL overtakes it, and its digest-checked case
    times (``None`` when its evidence could not be read and verified).  Nothing in a carried record is trusted until it equals this."""
    record: QualificationRecord
    manifest: FleetManifest
    events: Sequence[QualificationEvent]
    later_fail: bool
    case_times: Sequence[CaseTime] | None


COPIED_EXCLUDED_FIELDS = frozenset({"qualification_id", "manifest_digest", "actor", "carried_from", "time_limits"})


def _source_time_limits(source: CarriedSource) -> dict[str, int]:
    stated = source.record.envelope.payload.get("time_limits")
    return dict(stated) if stated is not None else effective_time_limits(source.manifest.envelope.payload["activation_policy"]["health_policy"])


def _carried_availability(record: QualificationRecord, manifest: FleetManifest, events: Sequence[QualificationEvent], source: CarriedSource | None, *, now: datetime) -> str:
    p = record.envelope.payload
    carried = p["carried_from"]
    if source is None:
        return "UNAVAILABLE"
    src = source.record.envelope.payload
    if (source.record.envelope.object_id != carried["record_id"] or source.record.digest != carried["record_payload_sha256"]
            or src["manifest_digest"] != carried["manifest_digest"] or source.manifest.digest != carried["manifest_digest"]):
        return "UNAVAILABLE"
    if "carried_from" in src:          # no chains
        return "UNAVAILABLE"
    if source.later_fail or _ordinary_availability(source.record, source.manifest, source.events, now=now) != "AVAILABLE":
        return "UNAVAILABLE"
    if {key: value for key, value in p.items() if key not in COPIED_EXCLUDED_FIELDS} != {key: value for key, value in src.items() if key not in COPIED_EXCLUDED_FIELDS}:
        return "UNAVAILABLE"
    old_limits = _source_time_limits(source)
    if p["time_limits"] != old_limits:
        return "UNAVAILABLE"
    new_limits = effective_time_limits(manifest.envelope.payload["activation_policy"]["health_policy"])
    if carried["basis"] == "LIMITS_RAISED":
        if any(old_limits[key] > new_limits[key] for key in DEFAULT_TIME_LIMITS):
            return "UNAVAILABLE"
    elif not source.case_times or not all(item.limit_key in new_limits and item.fits(new_limits[item.limit_key]) for item in source.case_times):
        return "UNAVAILABLE"
    return _ordinary_availability(record, manifest, events, now=now, check_time_limits=False)


def qualification_availability(record: QualificationRecord, manifest: FleetManifest, events: Sequence[QualificationEvent], *, now: datetime, source: CarriedSource | None = None) -> str:
    """AVAILABLE or UNAVAILABLE.  A record without ``carried_from`` is judged by the ordinary rule alone (``source`` is ignored).  A carried record is AVAILABLE only with a
    resolved ``source`` and only when it still holds against it (FC-QT-ADMIN A2.1 r2); with no source it is UNAVAILABLE."""
    if "carried_from" in record.envelope.payload:
        return _carried_availability(record, manifest, events, source, now=now)
    return _ordinary_availability(record, manifest, events, now=now)


@dataclass(frozen=True)
class ManualPublicationRecord:
    envelope: Envelope
    @classmethod
    def from_object(cls, value: Any) -> "ManualPublicationRecord":
        env = Envelope.from_object(value, kind="ManualPublicationRecord"); p = env.payload
        fields = {"publication_id", "environment_id", "repository_id", "base_sha", "candidate_sha", "integration_sha", "expected_remote", "expected_ref", "observed_ref", "command_digest", "checklist_digest", "change_digest", "evidence_digest", "observed_at", "expires_at", "actor", "receipt_state", "attestation", "verification_evidence_digest", "divergence_reason", "supersedes_record_id"}
        _exact(p, fields, "ManualPublicationRecord.payload")
        if _id(p["publication_id"], "ManualPublicationRecord.publication_id") != env.object_id or p["receipt_state"] not in _RECEIPTS: raise ConfigurationError("ManualPublicationRecord identity/state invalid")
        for field in ("environment_id", "actor"): _id(p[field], f"ManualPublicationRecord.{field}")
        _opaque_id(p["repository_id"], "ManualPublicationRecord.repository_id")
        for field in ("base_sha", "candidate_sha", "integration_sha"): _sha(p[field], f"ManualPublicationRecord.{field}")
        for field in ("command_digest", "checklist_digest", "change_digest", "evidence_digest"): _digest(p[field], f"ManualPublicationRecord.{field}")
        if not isinstance(p["expected_remote"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", p["expected_remote"]): raise ConfigurationError("ManualPublicationRecord remote invalid")
        safe_git_ref(p["expected_ref"]); observed_at = _time(p["observed_at"], "ManualPublicationRecord.observed_at"); expires_at = _time(p["expires_at"], "ManualPublicationRecord.expires_at")
        if p["observed_ref"] is not None: _sha(p["observed_ref"], "ManualPublicationRecord.observed_ref")
        if p["supersedes_record_id"] is not None: _id(p["supersedes_record_id"], "ManualPublicationRecord.supersedes_record_id")
        state = p["receipt_state"]
        if state == "PENDING" and expires_at <= observed_at: raise ConfigurationError("ManualPublicationRecord expiry invalid")
        if state == "RECORDED":
            _text(p["attestation"], "ManualPublicationRecord.attestation")
            if p["observed_ref"] is not None or p["verification_evidence_digest"] is not None or p["divergence_reason"] is not None: raise ConfigurationError("RECORDED cannot include receipt verification/divergence")
        elif state == "VERIFIED":
            if p["attestation"] is not None or p["observed_ref"] != p["integration_sha"]: raise ConfigurationError("VERIFIED requires independent observed integration SHA")
            _digest(p["verification_evidence_digest"], "ManualPublicationRecord.verification_evidence_digest")
            if p["divergence_reason"] is not None: raise ConfigurationError("VERIFIED cannot diverge")
        elif state == "DIVERGED":
            if p["observed_ref"] is None or p["observed_ref"] == p["integration_sha"]: raise ConfigurationError("DIVERGED requires differing observed SHA")
            _text(p["divergence_reason"], "ManualPublicationRecord.divergence_reason"); _digest(p["verification_evidence_digest"], "ManualPublicationRecord.verification_evidence_digest")
        elif p["observed_ref"] is not None or p["attestation"] is not None or p["verification_evidence_digest"] is not None or p["divergence_reason"] is not None: raise ConfigurationError("receipt state has incompatible evidence")
        return cls(env)
    @property
    def digest(self) -> str: return self.envelope.payload_sha256


def derive_publication_receipt(records: Sequence[ManualPublicationRecord]) -> str:
    by_id = {item.envelope.object_id: item for item in records}
    if len(by_id) != len(records): raise ConfigurationError("publication chain duplicate IDs")
    seen_digests: set[str] = set()
    for item in records:
        if item.digest in seen_digests: raise ConfigurationError("publication chain duplicate digest")
        seen_digests.add(item.digest); p = item.envelope.payload; predecessor = p["supersedes_record_id"]
        if predecessor is not None:
            if predecessor not in by_id or predecessor == item.envelope.object_id: raise ConfigurationError("publication predecessor invalid")
            prior = by_id[predecessor].envelope.payload
            for field in ("environment_id", "repository_id", "base_sha", "candidate_sha", "integration_sha", "expected_remote", "expected_ref", "command_digest", "checklist_digest", "change_digest", "evidence_digest", "expires_at"):
                if prior[field] != p[field]: raise ConfigurationError("publication chain identity changed")
            allowed = {"PENDING": _RECEIPTS, "RECORDED": {"RECORDED", "VERIFIED", "DIVERGED", "UNKNOWN"}, "VERIFIED": {"VERIFIED"}, "DIVERGED": {"DIVERGED"}, "UNKNOWN": {"UNKNOWN", "VERIFIED", "DIVERGED"}}
            if p["receipt_state"] not in allowed[prior["receipt_state"]] or _time(p["observed_at"], "publication.observed_at") < _time(prior["observed_at"], "publication.prior_observed_at"):
                raise ConfigurationError("publication chain transition is invalid")
    for start in by_id:
        current, visited = start, set()
        while by_id[current].envelope.payload["supersedes_record_id"] is not None:
            if current in visited: raise ConfigurationError("publication chain cycle")
            visited.add(current); current = by_id[current].envelope.payload["supersedes_record_id"]
    children: dict[str, int] = {}
    for item in records:
        predecessor = item.envelope.payload["supersedes_record_id"]
        if predecessor: children[predecessor] = children.get(predecessor, 0) + 1
    if any(count > 1 for count in children.values()): raise ConfigurationError("publication chain fork")
    heads = [item for item in records if item.envelope.object_id not in children]
    if len(heads) != 1: raise ConfigurationError("publication chain must have one head")
    return heads[0].envelope.payload["receipt_state"]


def legacy_repository_environment(*, repository_id: str, member_id: str, base_sha: str, ref: str, scopes: Sequence[str], checks: Sequence[str], policy: Mapping[str, Any], risk: str, acceptance_criteria: Sequence[str], qualification_requirements: Sequence[str], host_checkout: str | None = None) -> tuple[EnvironmentSpec, dict[str, str]]:
    """Adapt supplied legacy facts; never invent policy, risk, or acceptance."""
    safe_checks = [item for item in checks if isinstance(item, str) and item.startswith(member_id + "/")]
    legacy = [{"member_id": member_id, "command": item} for item in checks if item not in safe_checks]
    p = {"environment_id": f"legacy-{member_id}", "policy": dict(policy), "repositories": [{"member_id": member_id, "repository_id": repository_id, "base_sha": base_sha, "ref_policy": {"kind": "PINNED_BASE", "ref": ref}, "scopes": list(scopes), "checks": safe_checks or [member_id + "/legacy"]}], "service_nodes": [], "resource_nodes": [], "nodes": [{"node_id": "repository-root", "kind": "repository", "member_id": member_id, "depends_on": [], "inputs": ["brief"], "outputs": ["legacy-output"], "scopes": list(scopes), "checks": safe_checks, "order": 0}], "artifacts": ["legacy-output"], "acceptance_criteria": list(acceptance_criteria), "risk": risk, "qualification_requirements": list(qualification_requirements), "legacy_checks": legacy}
    env = EnvironmentSpec.from_object({"schema_version": CONTRACT_VERSION, "object_id": p["environment_id"], "payload": p, "payload_sha256": payload_sha256(p)})
    return env, ({} if host_checkout is None else {member_id: host_checkout})


def _git() -> str:
    path = shutil.which("git")
    if path is None or not Path(path).is_absolute(): raise ConfigurationError("read-only inspect requires resolved git executable")
    return str(Path(path).resolve())


def _git_read(git: str, checkout: Path, *args: str) -> subprocess.CompletedProcess[str]:
    from .gitops import GitCoordinator      # (the same -c settings as every controller Git call; no global configuration, no prompt)
    hardened = [word for item in GitCoordinator.hardened_config for word in ("-c", item)]
    return subprocess.run([git, *hardened, "-C", str(checkout), *args], text=True, capture_output=True, check=False, timeout=5,
                          env={"PATH": str(Path(git).parent), "LANG": "C", "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"})


def inspect_filesystem(repository: str | Path, *, config: str | Path | None = None) -> dict[str, Any]:
    checkout = Path(repository).expanduser().resolve(strict=True)
    if not checkout.is_dir(): raise ConfigurationError("inspect repository must be a directory")
    git = _git(); head = _git_read(git, checkout, "rev-parse", "HEAD")
    if head.returncode or not _SHA.fullmatch(head.stdout.strip()): raise ConfigurationError("inspect requires exact HEAD SHA")
    branch = _git_read(git, checkout, "symbolic-ref", "--quiet", "HEAD"); ref = branch.stdout.strip() if not branch.returncode else None
    if ref is not None: safe_git_ref(ref)
    result: dict[str, Any] = {"schema_version": "1.0", "kind": "read_only_inspection", "repository": {"head_sha": head.stdout.strip(), "head_ref": ref}, "host_bindings": {"checkout": str(checkout), "git_executable": git}, "config": None}
    if config is not None:
        source = Path(config).expanduser().resolve(strict=True)
        parsed = read_json_file(source, label="inspect config")
        result["config"] = {"payload_sha256": payload_sha256(parsed), "host_binding": str(source)}
    return result


def validate_contract(kind: str, value: Any) -> dict[str, Any]:
    _validate_schema(kind, value)
    parsers = {"environment": EnvironmentSpec.from_object, "fleet": FleetManifest.from_object, "qualification": QualificationRecord.from_object, "qualification-event": QualificationEvent.from_object, "manual-publication": ManualPublicationRecord.from_object}
    parsed = parsers[kind](value)
    return {"schema_version": CONTRACT_VERSION, "kind": kind, "valid": True, "object_id": parsed.envelope.object_id, "payload_sha256": parsed.digest}
