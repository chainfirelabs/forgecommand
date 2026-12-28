"""Explicit endpoint imports and bounded, read-only catalog observations."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import multiprocessing
import queue
import socket
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from .database import CURRENT_SCHEMA_VERSION, Database, read_only_connection
from .environment_contracts import EndpointManifest, canonical_json_bytes
from .errors import ConfigurationError, ConductorError
from .inference_policy import InferenceNetworkPolicy, checked_opener


PROBE_SCHEMA_VERSION = "1.0"
MAX_PROBE_BYTES = 65_536
PROBE_TIMEOUT_SECONDS = 2.0
_FAILURES = {"HTTP_STATUS", "MALFORMED_CATALOG", "NETWORK_ERROR", "REDIRECT_BLOCKED", "RESPONSE_TOO_LARGE", "TIMEOUT"}
Fetch = Callable[[str, float, int], bytes]


def _recording_text(value: str, name: str, *, limit: int = 1024) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigurationError(f"{name} must be bounded safe text")
    return value.strip()


def _catalog_url(base_url: str) -> str:
    parsed = urlsplit(base_url)
    suffix = "/v1/models" if parsed.path != "/v1" else "/v1/models"
    return urlunsplit((parsed.scheme, parsed.netloc, suffix, "", ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _fetch_catalog(url: str, timeout_seconds: float, max_bytes: int, policy: InferenceNetworkPolicy | None = None) -> bytes:
    request = urllib.request.Request(url, method="GET", headers={"Accept": "application/json", "User-Agent": "herdr-catalog-probe/1"})
    # With a declared inference_network_policy the connection goes to a checked address (D-021); otherwise exactly the loopback-era opener.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()) if policy is None else checked_opener(policy)
    with opener.open(request, timeout=timeout_seconds) as response:
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise _ProbeFailure("RESPONSE_TOO_LARGE")
    return body


def _fetch_catalog_child(queue: Any, url: str, timeout_seconds: float, max_bytes: int, policy: InferenceNetworkPolicy | None = None) -> None:
    """Run the blocking stdlib request in a child that the parent can reap."""
    try:
        queue.put((True, _fetch_catalog(url, timeout_seconds, max_bytes) if policy is None else _fetch_catalog(url, timeout_seconds, max_bytes, policy)))
    except Exception as exc:
        queue.put((False, _failure_class(exc)))
    finally:
        queue.close()


def _fetch_catalog_with_deadline(url: str, timeout_seconds: float, max_bytes: int, policy: InferenceNetworkPolicy | None = None) -> bytes:
    """Enforce one wall-clock deadline and never leave a probe process behind."""
    context = multiprocessing.get_context()
    result_queue = context.Queue(maxsize=1)
    process = context.Process(target=_fetch_catalog_child, args=(result_queue, url, timeout_seconds, max_bytes, policy))
    deadline = time.monotonic() + timeout_seconds
    process.start()
    try:
        try:
            ok, value = result_queue.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty as exc:
            raise _ProbeFailure("TIMEOUT") from exc
        except Exception as exc:
            raise _ProbeFailure("NETWORK_ERROR") from exc
        if not ok:
            raise _ProbeFailure(str(value) if value in _FAILURES else "NETWORK_ERROR")
        if not isinstance(value, bytes):
            raise _ProbeFailure("NETWORK_ERROR")
        return value
    finally:
        result_queue.close()
        if process.is_alive():
            process.terminate()
        process.join(timeout=0.25)
        if process.is_alive():
            process.kill(); process.join(timeout=0.25)
        if process.is_alive():
            raise RuntimeError("endpoint probe child could not be reaped")


class _ProbeFailure(Exception):
    def __init__(self, failure_class: str):
        super().__init__(failure_class)
        self.failure_class = failure_class


def _failure_class(exc: Exception) -> str:
    if isinstance(exc, _ProbeFailure):
        return exc.failure_class
    if isinstance(exc, urllib.error.HTTPError):
        return "REDIRECT_BLOCKED" if 300 <= exc.code < 400 else "HTTP_STATUS"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "TIMEOUT"
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, (socket.timeout, TimeoutError)):
        return "TIMEOUT"
    return "NETWORK_ERROR"


def _model_ids(body: bytes) -> list[str]:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _ProbeFailure("MALFORMED_CATALOG") from exc
    if not isinstance(value, dict):
        raise _ProbeFailure("MALFORMED_CATALOG")
    try:
        # Enforce the contract's depth, item, text, and canonical byte bounds
        # before retaining even a normalized identity.
        canonical_json_bytes(value)
    except ConfigurationError as exc:
        raise _ProbeFailure("MALFORMED_CATALOG") from exc
    entries = value.get("data")
    if not isinstance(entries, list) or not entries:
        raise _ProbeFailure("MALFORMED_CATALOG")
    identities: list[str] = []
    for entry in entries:
        model_id = entry.get("id") if isinstance(entry, dict) else None
        if not isinstance(model_id, str) or not model_id or len(model_id) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in model_id):
            raise _ProbeFailure("MALFORMED_CATALOG")
        identities.append(model_id)
    return sorted(set(identities))


def _private_cidrs(values: tuple[str, ...]) -> tuple[ipaddress._BaseNetwork, ...]:
    networks: list[ipaddress._BaseNetwork] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ConfigurationError("private endpoint CIDR allowlist is invalid") from exc
        if network.is_global or network.is_multicast or network.is_unspecified or network.is_link_local:
            raise ConfigurationError("private endpoint CIDR allowlist is unsafe")
        networks.append(network)
    return tuple(networks)


def _selected_endpoint(manifest: EndpointManifest, endpoint_id: str, *, private_cidrs: tuple[str, ...]) -> dict[str, object]:
    endpoint = next((item for item in manifest.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint_id), None)
    if not isinstance(endpoint, dict):
        raise ConductorError("endpoint is not declared by manifest")
    parsed = urlsplit(str(endpoint["target"]))
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
    except ValueError as exc:
        # A name could resolve to a different address when it is probed than when it was approved, so the catalog accepts literal IPs only.
        raise ConductorError("endpoint target must be an IP address so the approved address is the address that is probed") from exc
    if not address.is_loopback and not any(address in network for network in _private_cidrs(private_cidrs)):
        raise ConductorError("endpoint target requires an administrator private CIDR allowlist")
    return endpoint


def validate_manifest_targets(manifest: EndpointManifest, *, private_cidrs: tuple[str, ...] = ()) -> None:
    for endpoint in manifest.envelope.payload["endpoints"]:
        _selected_endpoint(manifest, str(endpoint["endpoint_id"]), private_cidrs=private_cidrs)


def validate_import_request(manifest: EndpointManifest, *, actor: str, reason: str, private_cidrs: tuple[str, ...] = ()) -> tuple[str, str]:
    """Complete import preflight; deliberately independent of Database."""
    validate_manifest_targets(manifest, private_cidrs=private_cidrs)
    return _recording_text(actor, "actor", limit=128), _recording_text(reason, "reason")


def probe_manifest(manifest: EndpointManifest, endpoint_id: str, *, actor: str, reason: str, private_cidrs: tuple[str, ...] = (), fetch: Fetch = _fetch_catalog_with_deadline, now: Callable[[], datetime] | None = None) -> dict[str, object]:
    """Probe exactly one explicit endpoint, retaining only catalog identity."""
    actor, reason = _recording_text(actor, "actor", limit=128), _recording_text(reason, "reason")
    timestamp = (now or (lambda: datetime.now(UTC)))().astimezone(UTC).isoformat(timespec="seconds")
    endpoint = _selected_endpoint(manifest, endpoint_id, private_cidrs=private_cidrs)
    catalog: dict[str, object] | None = None
    resolved_harness: str | None = None
    failure_class: str | None = None
    started = time.monotonic()
    try:
        raw = fetch(_catalog_url(str(endpoint["target"])), PROBE_TIMEOUT_SECONDS, MAX_PROBE_BYTES)
        if len(raw) > MAX_PROBE_BYTES:
            raise _ProbeFailure("RESPONSE_TOO_LARGE")
        model_ids = _model_ids(raw)
        identity = {"model_ids": model_ids}
        catalog = {"model_ids": model_ids, "catalog_sha256": hashlib.sha256(canonical_json_bytes(identity)).hexdigest()}
        resolved_harness = "openai-compatible-v1"
        outcome = "OBSERVED"
    except Exception as exc:  # errors are intentionally collapsed before persistence
        failure_class = _failure_class(exc)
        if failure_class not in _FAILURES:
            failure_class = "NETWORK_ERROR"
        outcome = "UNAVAILABLE"
    elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
    return {
        "kind": "EndpointCatalogObservation", "probe_schema_version": PROBE_SCHEMA_VERSION,
        "manifest_id": manifest.envelope.object_id, "manifest_digest": manifest.digest,
        "endpoint_id": endpoint_id, "target_sha256": hashlib.sha256(str(endpoint["target"]).encode("utf-8")).hexdigest(), "observed_at": timestamp, "outcome": outcome,
        "failure_class": failure_class, "resolved_harness": resolved_harness, "catalog": catalog,
        # These are intentionally unknown at catalog-probe time. Qualification
        # must establish them before any capability can become dispatchable.
        "server_build": None, "context_capacity": None, "max_output_tokens": None,
        "slot_count": None, "latency_ms": elapsed_ms, "qualification_state": "UNQUALIFIED",
        "dispatch_eligible": False,
        "actor": actor, "reason": reason, "recorded_at": timestamp,
    }


def _validate_replayed_observation(value: object, row: object, *, manifest: EndpointManifest, endpoint_id: str, target_sha256: str, actor: str, reason: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {"kind", "probe_schema_version", "manifest_id", "manifest_digest", "endpoint_id", "target_sha256", "observed_at", "outcome", "failure_class", "resolved_harness", "catalog", "server_build", "context_capacity", "max_output_tokens", "slot_count", "latency_ms", "qualification_state", "dispatch_eligible", "actor", "reason", "recorded_at"}:
        raise ValueError
    exact = {
        "kind": "EndpointCatalogObservation", "probe_schema_version": PROBE_SCHEMA_VERSION,
        "manifest_id": manifest.envelope.object_id, "manifest_digest": manifest.digest,
        "endpoint_id": endpoint_id, "target_sha256": target_sha256,
        "qualification_state": "UNQUALIFIED", "dispatch_eligible": False,
        "actor": actor, "reason": reason,
    }
    if any(value.get(key) != expected for key, expected in exact.items()):
        raise ValueError
    if any(value.get(key) is not None for key in ("server_build", "context_capacity", "max_output_tokens", "slot_count")):
        raise ValueError
    if not isinstance(value["latency_ms"], int) or isinstance(value["latency_ms"], bool) or value["latency_ms"] < 0:
        raise ValueError
    for field in ("observed_at", "recorded_at"):
        if not isinstance(value[field], str):
            raise ValueError
        parsed = datetime.fromisoformat(value[field].replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
    if value["observed_at"] != row["observed_at"] or value["recorded_at"] != row["recorded_at"] or row["recorded_by"] != actor or row["reason"] != reason:
        raise ValueError
    outcome, failure = value["outcome"], value["failure_class"]
    if outcome == "OBSERVED":
        catalog = value["catalog"]
        if failure is not None or value["resolved_harness"] != "openai-compatible-v1" or not isinstance(catalog, dict) or set(catalog) != {"model_ids", "catalog_sha256"}:
            raise ValueError
        ids = catalog["model_ids"]
        if not isinstance(ids, list) or not ids or ids != sorted(set(ids)) or any(not isinstance(item, str) or not item or len(item) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in item) for item in ids):
            raise ValueError
        if catalog["catalog_sha256"] != hashlib.sha256(canonical_json_bytes({"model_ids": ids})).hexdigest():
            raise ValueError
    elif outcome == "UNAVAILABLE":
        if failure not in _FAILURES or value["resolved_harness"] is not None or value["catalog"] is not None:
            raise ValueError
    else:
        raise ValueError
    return value


@dataclass(frozen=True)
class EndpointCatalog:
    database: Database | None
    database_path: object | None = None

    @classmethod
    def read_only(cls, path: object) -> "EndpointCatalog":
        """Build a catalog reader without Database construction or mkdir/WAL setup."""
        return cls(None, path)

    def _database_path(self) -> object:
        if self.database is not None:
            return self.database.path
        if self.database_path is None:
            raise ConductorError("endpoint catalog database is unavailable")
        return self.database_path

    def _writer(self) -> Database:
        if self.database is None:
            raise ConductorError("endpoint catalog is read-only")
        return self.database

    def _read(self, sql: str, parameters: tuple[object, ...] = ()) -> list[object]:
        with read_only_connection(self._database_path(), expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return list(connection.execute(sql, parameters))

    def import_manifest(self, manifest: EndpointManifest, *, actor: str, reason: str, private_cidrs: tuple[str, ...] = ()) -> dict[str, object]:
        actor, reason = validate_import_request(manifest, actor=actor, reason=reason, private_cidrs=private_cidrs)
        now = datetime.now(UTC).isoformat(timespec="seconds")
        envelope = manifest.envelope
        with self._writer().transaction() as connection:
            existing = connection.execute("SELECT payload_sha256 FROM endpoint_manifest_imports WHERE manifest_id=?", (envelope.object_id,)).fetchone()
            if existing is not None:
                if existing["payload_sha256"] != manifest.digest:
                    raise ConductorError("endpoint manifest ID is already bound to different intent")
                try:
                    row = connection.execute("SELECT schema_version,payload_json,payload_sha256 FROM endpoint_manifest_imports WHERE manifest_id=?", (envelope.object_id,)).fetchone()
                    stored = EndpointManifest.from_object({"schema_version": row["schema_version"], "object_id": envelope.object_id, "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"]})
                    expected = {(str(item["endpoint_id"]), str(item["target"]), hashlib.sha256(str(item["target"]).encode("utf-8")).hexdigest(), str(item["adapter"])) for item in envelope.payload["endpoints"]}
                    actual = {(str(item["endpoint_id"]), str(item["target"]), str(item["target_sha256"]), str(item["adapter"])) for item in connection.execute("SELECT endpoint_id,target,target_sha256,adapter FROM endpoint_manifest_entries WHERE manifest_id=?", (envelope.object_id,))}
                    if stored.digest != manifest.digest or actual != expected:
                        raise ValueError
                except (TypeError, ValueError, ConfigurationError) as exc:
                    raise ConductorError("endpoint manifest replay is not exact durable intent") from exc
                return {"manifest_id": envelope.object_id, "endpoint_count": len(envelope.payload["endpoints"]), "status": "UNQUALIFIED", "idempotent": True}
            try:
                connection.execute(
                    "INSERT INTO endpoint_manifest_imports(manifest_id,schema_version,payload_json,payload_sha256,status,imported_at,imported_by,reason) VALUES(?,?,?,?,?,?,?,?)",
                    (envelope.object_id, envelope.schema_version, canonical_json_bytes(envelope.payload).decode("utf-8"), manifest.digest, "UNQUALIFIED", now, actor, reason),
                )
                for endpoint in envelope.payload["endpoints"]:
                    target = str(endpoint["target"])
                    connection.execute(
                        "INSERT INTO endpoint_manifest_entries(manifest_id,endpoint_id,target,target_sha256,adapter) VALUES(?,?,?,?,?)",
                        (envelope.object_id, endpoint["endpoint_id"], target, hashlib.sha256(target.encode("utf-8")).hexdigest(), endpoint["adapter"]),
                    )
            except Exception as exc:
                raise ConductorError("endpoint manifest payload is already imported under different identity") from exc
        return {"manifest_id": envelope.object_id, "endpoint_count": len(envelope.payload["endpoints"]), "status": "UNQUALIFIED", "idempotent": False}

    def get_manifest(self, manifest_id: str) -> EndpointManifest:
        row = self._read("SELECT manifest_id,schema_version,payload_json,payload_sha256 FROM endpoint_manifest_imports WHERE manifest_id=?", (manifest_id,))
        if not row:
            raise ConductorError("endpoint manifest is unknown")
        stored = row[0]
        try:
            body = {"schema_version": stored["schema_version"], "object_id": stored["manifest_id"], "payload": json.loads(stored["payload_json"]), "payload_sha256": stored["payload_sha256"]}
            return EndpointManifest.from_object(body)
        except (TypeError, ValueError, ConfigurationError) as exc:
            raise ConductorError("endpoint manifest ledger projection is malformed") from exc

    def probe(self, manifest_id: str, endpoint_id: str, *, actor: str, reason: str, private_cidrs: tuple[str, ...] = (), fetch: Fetch = _fetch_catalog_with_deadline, now: Callable[[], datetime] | None = None, observation_id: str | None = None) -> dict[str, object]:
        manifest = self.get_manifest(manifest_id)
        actor, reason = _recording_text(actor, "actor", limit=128), _recording_text(reason, "reason")
        entries = self._read("SELECT target,target_sha256,adapter FROM endpoint_manifest_entries WHERE manifest_id=? AND endpoint_id=?", (manifest_id, endpoint_id))
        declared = next((item for item in manifest.envelope.payload["endpoints"] if item["endpoint_id"] == endpoint_id), None)
        target_digest = None if not isinstance(declared, dict) else hashlib.sha256(str(declared["target"]).encode("utf-8")).hexdigest()
        if len(entries) != 1 or entries[0]["adapter"] != "openai-compatible-v1" or entries[0]["target_sha256"] != target_digest:
            raise ConductorError("endpoint manifest entry binding is malformed")
        record_id = observation_id or f"endpoint-observation-{uuid.uuid4().hex}"
        if len(record_id) > 128:
            raise ConfigurationError("observation ID is invalid")
        prior = self._read("SELECT manifest_id,manifest_digest,endpoint_id,target_sha256,schema_version,payload_json,payload_sha256,outcome,failure_class,observed_at,recorded_at,recorded_by,reason FROM endpoint_catalog_observations WHERE observation_id=?", (record_id,))
        if prior:
            row = prior[0]
            if any((row["manifest_id"] != manifest_id, row["manifest_digest"] != manifest.digest, row["endpoint_id"] != endpoint_id, row["target_sha256"] != target_digest)):
                raise ConductorError("observation ID is already bound to different endpoint evidence")
            try:
                saved = json.loads(row["payload_json"])
                if hashlib.sha256(canonical_json_bytes(saved)).hexdigest() != row["payload_sha256"] or row["schema_version"] != PROBE_SCHEMA_VERSION or row["outcome"] != saved.get("outcome") or row["failure_class"] != saved.get("failure_class"):
                    raise ValueError
                saved = _validate_replayed_observation(saved, row, manifest=manifest, endpoint_id=endpoint_id, target_sha256=target_digest, actor=actor, reason=reason)
            except (TypeError, ValueError, ConfigurationError) as exc:
                raise ConductorError("observation ID replay is not exact durable evidence") from exc
            return {"observation_id": record_id, **saved, "idempotent": True}
        observation = probe_manifest(manifest, endpoint_id, actor=actor, reason=reason, private_cidrs=private_cidrs, fetch=fetch, now=now)
        digest = hashlib.sha256(canonical_json_bytes(observation)).hexdigest()
        with self._writer().transaction() as connection:
            connection.execute(
                "INSERT INTO endpoint_catalog_observations(observation_id,manifest_id,manifest_digest,endpoint_id,target_sha256,schema_version,payload_json,payload_sha256,outcome,failure_class,observed_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (record_id, manifest.envelope.object_id, manifest.digest, endpoint_id, observation["target_sha256"], PROBE_SCHEMA_VERSION, canonical_json_bytes(observation).decode("utf-8"), digest, observation["outcome"], observation["failure_class"], observation["observed_at"], observation["recorded_at"], actor, reason),
            )
        return {"observation_id": record_id, **observation, "idempotent": False}

    def list_manifests(self) -> list[dict[str, object]]:
        rows = self._read("SELECT manifest_id,payload_sha256,status,imported_at FROM endpoint_manifest_imports ORDER BY sequence_id")
        return [dict(row) for row in rows]

    def show_manifest(self, manifest_id: str) -> dict[str, object]:
        manifest = self.get_manifest(manifest_id)
        observations = self._read("SELECT observation_id,payload_sha256,outcome,failure_class,observed_at FROM endpoint_catalog_observations WHERE manifest_id=? ORDER BY sequence_id", (manifest_id,))
        return {"manifest": {"schema_version": manifest.envelope.schema_version, "object_id": manifest.envelope.object_id, "payload": manifest.envelope.payload, "payload_sha256": manifest.digest}, "status": "UNQUALIFIED", "observations": [dict(row) for row in observations]}
