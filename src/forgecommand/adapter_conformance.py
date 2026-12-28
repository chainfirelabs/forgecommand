"""Deterministic, isolated adapter conformance planning and evidence.

This deliberately has no Controller, Settings, process, network, Fleet, or
qualification dependency.  Its only mutable surface is schema-27 evidence.
"""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import stat
import subprocess
import threading
import hashlib
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator, Mapping

from .adapter_builtins import DeterministicFakeAssistant, DeterministicFakeRuntime
from .adapter_contracts import (AdapterConformanceDescriptor, AdapterRegistry, AssistantAdapterProfile,
    FakeAdapterObservation, RuntimeAdapterProfile, builtin_registry, structural_registry)
from .database import CURRENT_SCHEMA_VERSION, Database
from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConfigurationError

_ID = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_D = __import__("re").compile(r"^[0-9a-f]{64}$")
_SCHEMA = "1.0"
_ASSISTANT_SUITE = "assistant-adapter-conformance-v1"
_RUNTIME_SUITE = "runtime-adapter-conformance-v1"
_TRANSPORT = "deterministic-fake-transport-v1"
# The same suite run against the implementation the registry resolves, with
# requests that come from a no-I/O fixture transport.  Only this transport's
# CONFORMANT outcome can satisfy an enablement (schema-34 trigger).
REGISTRY_TRANSPORT = "registry-fixture-transport-v1"
_OUTCOMES = frozenset({"COMPLETED", "NO_CHANGE", "MALFORMED", "MISSING", "CANCELED", "NOT_REPORTED"})


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ConfigurationError(f"adapter conformance {label} is invalid")
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _D.fullmatch(value):
        raise ConfigurationError(f"adapter conformance {label} is invalid")
    return value


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


_STRUCTURAL = structural_registry()


def _descriptor(profile_type: str, profile: Any, registry: AdapterRegistry | None = None) -> dict[str, Any]:
    registry = registry or builtin_registry()
    item = registry.assistant_implementation(profile) if profile_type == "ASSISTANT" else registry.runtime_implementation(profile)
    return _descriptor_object(item)


def _descriptor_object(item: AdapterConformanceDescriptor) -> dict[str, Any]:
    return {"implementation_id": item.implementation_id, "profile_type": item.profile_type,
            "adapter_kind": item.adapter_kind, "adapter_protocol": item.adapter_protocol,
            "operations": list(item.operations), "supports_offline": item.supports_offline}


def _cases(profile_type: str, descriptor: Mapping[str, Any]) -> list[dict[str, str]]:
    if profile_type == "ASSISTANT":
        return [
            {"case_id":"completion","fixture":"completion","expected":"COMPLETED"},
            {"case_id":"no-change","fixture":"no-change","expected":"NO_CHANGE"},
            {"case_id":"malformed","fixture":"malformed","expected":"MALFORMED"},
            {"case_id":"missing","fixture":"missing","expected":"MISSING"},
            {"case_id":"cancel","fixture":"cancel","expected":"CANCELED"},
            {"case_id":"null-telemetry","fixture":"null-telemetry","expected":"NOT_REPORTED"},
        ]
    cases = [{"case_id":f"{operation}-success", "operation":operation, "fixture":"completion", "expected":"COMPLETED"}
             for operation in descriptor["operations"]]
    cases += [
        {"case_id":"malformed","operation":"validate","fixture":"malformed","expected":"MALFORMED"},
        {"case_id":"missing","operation":"validate","fixture":"missing","expected":"MISSING"},
        {"case_id":"no-change","operation":"validate","fixture":"no-change","expected":"NO_CHANGE"},
        {"case_id":"cancel","operation":"cancel","fixture":"cancel","expected":"CANCELED"},
        {"case_id":"null-telemetry","operation":"usage","fixture":"completion","expected":"COMPLETED"},
    ]
    return cases


def make_plan(profile_object: Mapping[str, Any], *, profile_type: str, conformance_id: str,
              registry: AdapterRegistry | None = None, mode: str = "REFERENCE", module_sha256: str | None = None,
              _descriptor_override: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Create the canonical, deterministic AdapterConformancePlan 1.0 envelope.

    ``mode="REFERENCE"`` is the original deterministic-fake suite.
    ``mode="REGISTRY"`` binds the same suite to the compiled implementation the
    ``registry`` resolves for this profile, run through a no-I/O fixture
    transport; a descriptor-only built-in cannot be planned this way.
    """
    if profile_type not in {"ASSISTANT", "RUNTIME"}: raise ConfigurationError("adapter conformance profile type is invalid")
    if mode not in {"REFERENCE", "REGISTRY"}: raise ConfigurationError("adapter conformance mode is invalid")
    conformance_id = _id(conformance_id, "conformance_id")
    parser = AssistantAdapterProfile if profile_type == "ASSISTANT" else RuntimeAdapterProfile
    profile = parser.from_object(profile_object, registry)
    if _descriptor_override is not None:
        descriptor = json.loads(canonical_json_bytes(_descriptor_override).decode("utf-8"))
    else:
        descriptor = _descriptor(profile_type, profile, registry)
    if mode == "REGISTRY" and _descriptor_override is None:
        if registry is None:
            raise ConfigurationError("registry conformance needs the allowlisted registry")
        if descriptor["implementation_id"] not in registry._compiled:
            raise ConfigurationError(
                f"Implementation {descriptor['implementation_id']!r} is a catalog entry without a fixture transport, "
                "so it cannot be tested through the registry. Use the reference suite, or allowlist a compiled implementation.")
    payload = profile.to_object()["payload"]
    identity_digest = payload["harness_digest"] if profile_type == "ASSISTANT" else payload["executable_digest"]
    suite = {"suite_id": _ASSISTANT_SUITE if profile_type == "ASSISTANT" else _RUNTIME_SUITE,
             "suite_version":"1.0", "cases": _cases(profile_type, descriptor)}
    transport = ({"transport_id": _TRANSPORT, "profile_type": profile_type, "no_io": True} if mode == "REFERENCE" else
                 {"transport_id": REGISTRY_TRANSPORT, "profile_type": profile_type, "no_io": True,
                  "implementation_id": descriptor["implementation_id"], "module_sha256": module_sha256})
    descriptor_digest, suite_digest, transport_digest = payload_sha256(descriptor), payload_sha256(suite), payload_sha256(transport)
    body = {
        "kind":"AdapterConformancePlan", "conformance_id":conformance_id, "profile_type":profile_type,
        "profile":profile.to_object(), "profile_id":profile.envelope.object_id, "profile_digest":profile.digest,
        "build":payload["build"], "identity_digest":identity_digest,
        "configuration_digest":payload["configuration_digest"], "capabilities_digest":payload_sha256({"capabilities":payload["capabilities"]}),
        "limits_digest":payload_sha256({"limits":payload["limits"]}), "implementation":descriptor,
        "descriptor_digest":descriptor_digest, "suite":suite, "suite_digest":suite_digest,
        "transport":transport, "transport_digest":transport_digest, "required_schema_version":27,
    }
    body["idempotency_key"] = payload_sha256({"conformance_id":conformance_id,"profile_type":profile_type,"profile_digest":profile.digest,"descriptor_digest":descriptor_digest,"suite_digest":suite_digest,"transport_digest":transport_digest})
    return {"schema_version":_SCHEMA,"object_id":conformance_id,"payload":body,"payload_sha256":payload_sha256(body)}


def parse_plan(value: Any, *, expected_type: str | None = None, registry: AdapterRegistry | None = None,
               replay: bool = False) -> tuple[dict[str, Any], Any]:
    if not isinstance(value, Mapping) or set(value) != {"schema_version","object_id","payload","payload_sha256"}:
        raise ConfigurationError("AdapterConformancePlan envelope is invalid")
    if value["schema_version"] != _SCHEMA or not isinstance(value["payload"], Mapping):
        raise ConfigurationError("AdapterConformancePlan version is invalid")
    body = json.loads(canonical_json_bytes(value["payload"]).decode("utf-8"))
    if value["payload_sha256"] != payload_sha256(body) or value["object_id"] != body.get("conformance_id"):
        raise ConfigurationError("AdapterConformancePlan digest is invalid")
    required = {"kind","conformance_id","profile_type","profile","profile_id","profile_digest","build","identity_digest","configuration_digest","capabilities_digest","limits_digest","implementation","descriptor_digest","suite","suite_digest","transport","transport_digest","required_schema_version","idempotency_key"}
    if set(body) != required or body["kind"] != "AdapterConformancePlan" or body["required_schema_version"] != 27:
        raise ConfigurationError("AdapterConformancePlan fields are invalid")
    profile_type = body["profile_type"]
    if profile_type not in {"ASSISTANT","RUNTIME"} or (expected_type is not None and profile_type != expected_type):
        raise ConfigurationError("AdapterConformancePlan profile type is invalid")
    for name in ("conformance_id","profile_id","idempotency_key"): _id(body[name], name)
    for name in ("profile_digest","identity_digest","configuration_digest","capabilities_digest","limits_digest","descriptor_digest","suite_digest","transport_digest"): _digest(body[name], name)
    transport = body["transport"]
    if not isinstance(transport, Mapping) or transport.get("transport_id") not in {_TRANSPORT, REGISTRY_TRANSPORT}:
        raise ConfigurationError("AdapterConformancePlan transport is invalid")
    mode = "REGISTRY" if transport["transport_id"] == REGISTRY_TRANSPORT else "REFERENCE"
    effective = _STRUCTURAL if replay else registry
    rebuilt = make_plan(body["profile"], profile_type=profile_type, conformance_id=body["conformance_id"], registry=effective,
                        mode=mode, module_sha256=transport.get("module_sha256") if mode == "REGISTRY" else None,
                        _descriptor_override=body["implementation"] if replay else None)
    if canonical_json_bytes(rebuilt) != canonical_json_bytes(value): raise ConfigurationError("AdapterConformancePlan does not canonically rederive")
    parsed = AssistantAdapterProfile.from_object(body["profile"], effective) if profile_type == "ASSISTANT" else RuntimeAdapterProfile.from_object(body["profile"], effective)
    return rebuilt, parsed


def _append(connection: sqlite3.Connection, table: str, key: str, value: str, body: Mapping[str, Any], columns: Mapping[str, Any]) -> str:
    rendered = canonical_json_bytes(body).decode("utf-8"); digest = payload_sha256(body)
    old = connection.execute(f"SELECT payload_sha256,payload_json FROM {table} WHERE {key}=?", (value,)).fetchone()
    if old is not None:
        if old["payload_sha256"] != digest or old["payload_json"] != rendered: raise ConfigurationError("adapter conformance immutable replay conflict")
        return digest
    names = [key,"payload_sha256","payload_json",*columns]
    connection.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})", (value,digest,rendered,*columns.values()))
    return digest


def _append_profile(connection: sqlite3.Connection, profile_type: str, profile: Any, *, actor: str, reason: str) -> None:
    # Share the schema-26 ledger's exact profile validation and canonical
    # append semantics; conformance cannot turn an external profile into a
    # shortcut around its Fleet/qualification binding.
    from .adapter_ledger import AdapterEvidenceLedger
    table, key = ("assistant_adapter_profiles","adapter_id") if profile_type == "ASSISTANT" else ("runtime_adapter_profiles","runtime_adapter_id")
    payload = profile.to_object()["payload"]
    old = connection.execute(f"SELECT * FROM {table} WHERE {key}=?", (profile.envelope.object_id,)).fetchone()
    # An existing immutable profile is replayed under its original audit
    # envelope.  Conformance actor/reason belongs only to schema-27 rows.
    columns = ({"schema_version":old["schema_version"],"adapter_kind":old["adapter_kind"],"adapter_protocol":old["adapter_protocol"],"recorded_at":old["recorded_at"],"recorded_by":old["recorded_by"],"reason":old["reason"]}
               if old is not None else {"schema_version":"1.0","adapter_kind":payload["adapter_kind"],"adapter_protocol":payload["adapter_protocol"],"recorded_at":_now(),"recorded_by":actor,"reason":reason})
    if profile_type == "ASSISTANT":
        AdapterEvidenceLedger._validate_assistant_binding(connection, profile)
    AdapterEvidenceLedger._append(connection, table, key, profile.envelope.object_id, payload, columns)


def _event(connection: sqlite3.Connection, body: dict[str, Any], *, actor: str, reason: str) -> str:
    fields = {k:body[k] for k in ("conformance_id","plan_digest","event_type","predecessor_event_id","predecessor_event_digest","evidence_digest","failure_class")}
    fields.update(recorded_at=body["recorded_at"],recorded_by=actor,reason=reason)
    return _append(connection,"adapter_conformance_events","event_id",body["event_id"],body,fields)


_GUARD_LOCK = threading.Lock()
_GUARD_STATE = threading.local()
_GUARD_USERS = 0
_GUARD_SAVED: list[tuple[Any, str, Any, bool]] = []
_BLOCKED_OS = ("system", "popen", "posix_spawn", "posix_spawnp", "fork", "forkpty",
               "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
               "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe")
_BLOCKED_SOCKET_METHODS = ("connect", "connect_ex", "sendto", "sendmsg", "sendmsg_afalg")


def _guard_targets() -> list[tuple[Any, str]]:
    targets: list[tuple[Any, str]] = [(socket.socket, name) for name in _BLOCKED_SOCKET_METHODS if hasattr(socket.socket, name)]
    targets += [(socket, "create_connection"), (socket, "getaddrinfo"), (subprocess.Popen, "__init__")]
    targets += [(os, name) for name in _BLOCKED_OS if hasattr(os, name)]
    try:
        import _posixsubprocess
        targets.append((_posixsubprocess, "fork_exec"))
    except ImportError:  # pragma: no cover - non-POSIX
        pass
    return targets


def _guarded(original: Any) -> Any:
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if getattr(_GUARD_STATE, "depth", 0) > 0:
            raise OSError("conformance fixture transport allows no network or process I/O")
        return original(*args, **kwargs)
    wrapper.__name__ = getattr(original, "__name__", "guarded")
    wrapper.__wrapped__ = original
    return wrapper


@contextmanager
def _no_io() -> Iterator[None]:
    """Refuse network and process creation while a registry implementation runs the fixture suite.

    This is a deterministic-test guard, not a security boundary: the code that
    runs is already digest-pinned and allowlisted.  An implementation that
    reaches for a socket, a subprocess, ``posix_spawn``, ``exec*``, ``fork``,
    or ``sendto`` fails its case instead of touching any of them.

    The guard is reentrant and safe across threads: the process-wide patches are
    installed under a lock by the first user and removed by the last (a
    refcount), while the refusal itself applies only to threads that are inside
    the guard, so a concurrent controller thread keeps working and nested or
    overlapping conformance runs can neither strip each other's guard nor
    leave a patched function behind.  A child process was considered and
    rejected: the suites receive already-resolved in-memory implementations
    (including test doubles), which a child could not be handed without
    reloading them, which would change what is being tested.  The limit is
    stated plainly: a thread an adapter itself starts is not guarded.
    """
    global _GUARD_USERS
    with _GUARD_LOCK:
        if _GUARD_USERS == 0:
            _GUARD_SAVED.clear()
            for owner, name in _guard_targets():
                present = name in vars(owner)
                original = getattr(owner, name)
                _GUARD_SAVED.append((owner, name, original, present))
                setattr(owner, name, _guarded(original))
        _GUARD_USERS += 1
    _GUARD_STATE.depth = getattr(_GUARD_STATE, "depth", 0) + 1
    try:
        yield
    finally:
        _GUARD_STATE.depth -= 1
        with _GUARD_LOCK:
            _GUARD_USERS -= 1
            if _GUARD_USERS == 0:
                for owner, name, original, present in reversed(_GUARD_SAVED):
                    if present:
                        setattr(owner, name, original)
                    else:
                        delattr(owner, name)
                _GUARD_SAVED.clear()


def _normalize(observation: Any) -> tuple[str, str | None]:
    """Reduce an implementation's answer to (outcome, output digest); anything else is malformed."""
    outcome = getattr(observation, "outcome", None)
    output = getattr(observation, "output", None)
    if outcome not in _OUTCOMES or not (output is None or isinstance(output, Mapping)):
        return "MALFORMED_OBSERVATION", None
    try:
        return outcome, None if output is None else payload_sha256(output)
    except Exception:
        return "MALFORMED_OBSERVATION", None


def _evidence(plan: Mapping[str, Any], implementation: Any | None = None) -> dict[str, Any]:
    profile_type = plan["payload"]["profile_type"]; cases = plan["payload"]["suite"]["cases"]
    registry_mode = plan["payload"]["transport"]["transport_id"] == REGISTRY_TRANSPORT
    if registry_mode and implementation is None:
        raise ConfigurationError("registry conformance needs the resolved implementation")
    target: Any = implementation if registry_mode else (DeterministicFakeAssistant() if profile_type == "ASSISTANT" else DeterministicFakeRuntime())
    source = "FIXTURE_TRANSPORT" if registry_mode else "DETERMINISTIC_FAKE"
    results=[]
    with (_no_io() if registry_mode else nullcontext()):
        for case in cases:
            try:
                if profile_type == "ASSISTANT":
                    observation = (target.cancel({"fixture":"cancel"}) if case["case_id"] == "cancel"
                                   else target.telemetry({"fixture":"null-telemetry"}) if case["case_id"] == "null-telemetry"
                                   else target.complete({"fixture":case["fixture"]}))
                elif registry_mode:
                    observation = getattr(target, case["operation"])({"fixture":case["fixture"]})
                else:
                    observation = target.invoke(case["operation"], {"fixture":case["fixture"]})
                outcome, output = _normalize(observation)
            except Exception:
                if not registry_mode:
                    raise
                outcome, output = "IMPLEMENTATION_ERROR", None
            results.append({"case_id":case["case_id"],"expected":case["expected"],"observed":outcome,"pass":case["expected"] == outcome,"output_digest":output,"telemetry":{"source":source,"values":None,"reason":"NOT_REPORTED"}})
    return {"schema_version":"1.0","conformance_id":plan["payload"]["conformance_id"],"cases":results}


def _event_id(conformance_id: str, phase: str) -> str:
    """Bounded stable identity even when the operator ID is 128 bytes."""
    return "conformance-" + hashlib.sha256((conformance_id + "\x00" + phase).encode("utf-8")).hexdigest()


def _intent_columns(body: Mapping[str, Any], profile: Any, *, actor: str, reason: str) -> dict[str, Any]:
    return {"profile_type":body["profile_type"],"assistant_adapter_id":profile.envelope.object_id if body["profile_type"]=="ASSISTANT" else None,"assistant_adapter_digest":profile.digest if body["profile_type"]=="ASSISTANT" else None,"runtime_adapter_id":profile.envelope.object_id if body["profile_type"]=="RUNTIME" else None,"runtime_adapter_digest":profile.digest if body["profile_type"]=="RUNTIME" else None,"implementation_id":body["implementation"]["implementation_id"],"descriptor_digest":body["descriptor_digest"],"suite_id":body["suite"]["suite_id"],"suite_version":body["suite"]["suite_version"],"suite_digest":body["suite_digest"],"transport_id":body["transport"]["transport_id"],"transport_digest":body["transport_digest"],"limits_digest":body["limits_digest"],"idempotency_key":body["idempotency_key"],"recorded_at":_now(),"recorded_by":actor,"reason":reason}


def _require_exact_intent(connection: sqlite3.Connection, body: Mapping[str, Any], profile: Any) -> sqlite3.Row | None:
    """Ensure an ID/key cannot be replayed as a different approved plan."""
    current = connection.execute("SELECT * FROM adapter_conformance_intents WHERE conformance_id=?", (body["conformance_id"],)).fetchone()
    key = connection.execute("SELECT * FROM adapter_conformance_intents WHERE idempotency_key=?", (body["idempotency_key"],)).fetchone()
    if key is not None and (current is None or key["conformance_id"] != current["conformance_id"]):
        raise ConfigurationError("adapter conformance idempotency key is bound to another plan")
    if current is None: return None
    expected = _intent_columns(body, profile, actor=str(current["recorded_by"]), reason=str(current["reason"]))
    rendered = canonical_json_bytes(body).decode("utf-8")
    if (current["payload_sha256"] != payload_sha256(body) or current["payload_json"] != rendered
            or any(current[name] != value for name, value in expected.items() if name not in {"recorded_at","recorded_by","reason"})):
        raise ConfigurationError("adapter conformance existing intent conflicts with confirmed plan")
    return current


def run_plan(plan_value: Any, *, expected_type: str, confirm: str, database: str | Path, actor: str, reason: str,
             registry: AdapterRegistry | None = None) -> dict[str, Any]:
    """Confirm, migrate to the current schema, durably start, then run the planned suite.

    A reference plan runs only the deterministic fakes.  A registry plan runs
    the same cases against the compiled implementation ``registry`` resolves.
    """
    plan, profile = parse_plan(plan_value, expected_type=expected_type, registry=registry)
    implementation = None
    if plan["payload"]["transport"]["transport_id"] == REGISTRY_TRANSPORT:
        assert registry is not None  # parse_plan refuses a registry plan without one
        implementation = registry.compiled_for_id(plan["payload"]["implementation"]["implementation_id"])
    if confirm != plan["payload_sha256"]: raise ConfigurationError("adapter conformance confirmation does not equal plan digest")
    actor = _id(actor,"actor")
    if not isinstance(reason,str) or not reason or len(reason.encode()) > 4096: raise ConfigurationError("adapter conformance reason is invalid")
    path=Path(database)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode): raise ConfigurationError("adapter conformance database must be a regular file")
        # The fd stays open through every SQLite reopen; Database uses this
        # proc descriptor, so a pathname replacement cannot redirect a run.
        db=Database(path, verified_fd=fd); db.migrate()
        if CURRENT_SCHEMA_VERSION < 27: raise ConfigurationError("adapter conformance controller schema is unsupported")
        body=plan["payload"]; cid=body["conformance_id"]
        with db.transaction() as connection:
            Database._verify_adapter_conformance_shape(connection)
            existing = _require_exact_intent(connection, body, profile)
            terminal=connection.execute("SELECT event_type,payload_json FROM adapter_conformance_events WHERE conformance_id=? AND event_type<>'STARTED'",(cid,)).fetchone()
            if terminal is not None:
                return {"status":terminal["event_type"],"conformance_id":cid,"replayed":True,"event":json.loads(terminal["payload_json"])}
            _append_profile(connection,body["profile_type"],profile,actor=actor,reason=reason)
            intent_columns=_intent_columns(body, profile, actor=actor, reason=reason)
            if existing is None:
                _append(connection,"adapter_conformance_intents","conformance_id",cid,body,intent_columns)
            started=connection.execute("SELECT event_id,payload_sha256 FROM adapter_conformance_events WHERE conformance_id=?",(cid,)).fetchone()
            if started is None:
                started_body={"event_id":_event_id(cid,"started"),"conformance_id":cid,"plan_digest":plan["payload_sha256"],"event_type":"STARTED","predecessor_event_id":None,"predecessor_event_digest":None,"evidence_digest":None,"failure_class":None,"evidence":None,"recorded_at":_now()}
                _event(connection,started_body,actor=actor,reason=reason)
            else:
                # A restart after durable STARTED is ambiguous: never invoke again.
                evidence={"schema_version":"1.0","conformance_id":cid,"recovery":"STARTED_ONLY","cases":[]}
                unknown={"event_id":_event_id(cid,"terminal"),"conformance_id":cid,"plan_digest":plan["payload_sha256"],"event_type":"UNKNOWN","predecessor_event_id":started["event_id"],"predecessor_event_digest":started["payload_sha256"],"evidence_digest":payload_sha256(evidence),"failure_class":"INTERRUPTED_UNPROVEN","evidence":evidence,"recorded_at":_now()}
                _event(connection,unknown,actor=actor,reason=reason)
                return {"status":"UNKNOWN","conformance_id":cid,"recovered":True}
        evidence=_evidence(plan, implementation); evidence_digest=payload_sha256(evidence); outcome="CONFORMANT" if all(item["pass"] for item in evidence["cases"]) else "NONCONFORMANT"
        with db.transaction() as connection:
            started=connection.execute("SELECT event_id,payload_sha256 FROM adapter_conformance_events WHERE conformance_id=? AND event_type='STARTED'",(cid,)).fetchone()
            terminal={"event_id":_event_id(cid,"terminal"),"conformance_id":cid,"plan_digest":plan["payload_sha256"],"event_type":outcome,"predecessor_event_id":started["event_id"],"predecessor_event_digest":started["payload_sha256"],"evidence_digest":evidence_digest,"failure_class":None if outcome=="CONFORMANT" else "CASE_MISMATCH","evidence":evidence,"recorded_at":_now()}
            _event(connection,terminal,actor=actor,reason=reason)
        return {"status":outcome,"conformance_id":cid,"replayed":False,"evidence":evidence,"evidence_digest":evidence_digest}
    finally:
        os.close(fd)
