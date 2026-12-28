"""Adapter lifecycle: register, probe, conformance, enable, disable, remove, select.

This module owns no provider or model knowledge.  It joins four existing
authorities and adds one append-only ledger:

* the allowlist (``adapter_allowlist``) decides which implementations may be
  loaded and pins their module bytes;
* the adapter evidence ledger holds registered profiles;
* schema-27 conformance evidence proves a profile against the implementation
  the registry resolves, through a no-I/O fixture transport;
* Fleet activation and qualification records (validated by the ledger's
  existing binding check) prove the profile's endpoint and role are active.

``adapter_enablement_events`` (schema 34) records ENABLED / DISABLED / REMOVED.
Benchmark ids are evidence only; no benchmark result can enable anything.
Nothing here edits or patches the Controller: routing code asks ``select``.
"""
from __future__ import annotations

import copy
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .adapter_allowlist import LoadedAdapters, LoadedImplementation
from .adapter_conformance import REGISTRY_TRANSPORT, make_plan, run_plan
from .adapter_contracts import AssistantAdapterProfile, RuntimeAdapterProfile
from .adapter_ledger import AdapterEvidenceLedger, BindingNoLongerCarries
from .database import Database, utc_now
from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConductorError, ConfigurationError
from .fleet_lifecycle import FleetLifecycle
from .runtime.omp import capability_label

AppendHook = Callable[[sqlite3.Connection, dict[str, Any]], None]      # (called inside the transaction that appends an enablement event, with that event)
_TERMINAL_CONFORMANCE = ("CONFORMANT", "NONCONFORMANT", "CANCELED", "UNKNOWN")
_REBIND_SUFFIX = re.compile(r"^(.*)-r([0-9]+)$")
_MAX_ADAPTER_ID = 128
_ENABLEMENT_FIELDS = ("event_id", "event_type", "adapter_id", "adapter_digest", "implementation_id", "module_sha256",
                      "conformance_event_id", "conformance_evidence_digest", "fleet_id", "manifest_digest",
                      "activation_event_id", "activation_event_digest", "qualification_id", "qualification_digest",
                      "benchmark_run_id", "actor", "reason", "recorded_at")


_RESTART_MOVED = ("The confirmation digest does not match the current restart plan. Read the restart plan again and confirm the exact digest it prints; Fleet, qualification "
                  "or conformance state, or the benchmark run id the restart would record, may have changed. Nothing was changed.")
_RESTART_MOVED_LATE = "The confirmation digest does not match the current restart plan; Fleet, qualification or conformance state, or the benchmark run id the restart would record, may have changed."


class AdapterRestartRefused(ConfigurationError):
    """A restart whose Turn off half was committed and whose Turn on half was refused: the adapter is now off.  ``cause`` is that refusal; ``disabled_event_id`` names the committed event."""

    def __init__(self, adapter_id: str, cause: Exception, disabled_event_id: str) -> None:
        why = str(cause) if isinstance(cause, ConductorError) else f"the controller could not record turning it on ({type(cause).__name__}: {cause})."
        super().__init__(f"Adapter {adapter_id!r} is now turned OFF. The restart turned it off, then turning it on again was refused: {why} "
                         f"Fix that, then turn it on: run 'forgecommand adapter enable {adapter_id} --plan' and confirm the digest it prints.")
        self.cause = cause
        self.disabled_event_id = disabled_event_id


@dataclass(frozen=True)
class AdapterSelection:
    """One selectable adapter: enabled, conformant, bound to the active Fleet and a current qualification."""

    adapter_id: str
    adapter_digest: str
    implementation_id: str
    role: str
    profile: AssistantAdapterProfile
    implementation: Any


def _profile_type(value: str) -> str:
    if value not in {"assistant", "runtime"}:
        raise ConfigurationError("adapter type must be 'assistant' or 'runtime'")
    return value


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > 4096 or any(ord(c) < 32 for c in value):
        raise ConfigurationError(f"{label} must be bounded non-empty text")
    return value


class AdapterLifecycle:
    def __init__(self, database: Database, loaded: LoadedAdapters, *, database_path: str | Path | None = None):
        self.db = database
        self.loaded = loaded
        self.registry = loaded.registry
        self._database_path = Path(database_path) if database_path is not None else Path(database.path)
        self.ledger = AdapterEvidenceLedger(database, loaded.registry)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _table(profile_type: str) -> tuple[str, str]:
        return ("assistant_adapter_profiles", "adapter_id") if profile_type == "assistant" else ("runtime_adapter_profiles", "runtime_adapter_id")

    def _stored_profile(self, connection: sqlite3.Connection, adapter_id: str, profile_type: str) -> Any:
        table, key = self._table(profile_type)
        row = connection.execute(f"SELECT payload_json,payload_sha256 FROM {table} WHERE {key}=?", (adapter_id,)).fetchone()
        if row is None:
            raise ConfigurationError(f"Adapter profile {adapter_id!r} is not registered. Register it first with 'forgecommand adapter register'.")
        parser = AssistantAdapterProfile if profile_type == "assistant" else RuntimeAdapterProfile
        try:
            return parser.from_object({"schema_version": "1.0", "object_id": adapter_id, "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"]}, self.registry)
        except ConfigurationError as exc:
            raise ConfigurationError(f"Adapter profile {adapter_id!r} no longer passes validation against the allowlisted implementations: {exc}") from exc

    def _loaded_for(self, profile: Any, profile_type: str) -> tuple[LoadedImplementation, Any]:
        descriptor = self.registry.assistant_implementation(profile) if profile_type == "assistant" else self.registry.runtime_implementation(profile)
        return self.loaded.get(descriptor.implementation_id), descriptor

    @staticmethod
    def _latest_state(connection: sqlite3.Connection, adapter_id: str) -> tuple[str, sqlite3.Row | None]:
        row = connection.execute("SELECT * FROM adapter_enablement_events WHERE adapter_id=? ORDER BY sequence_id DESC LIMIT 1", (adapter_id,)).fetchone()
        return ("NONE" if row is None else str(row["event_type"])), row

    @staticmethod
    def _latest_conformance(connection: sqlite3.Connection, adapter_id: str, digest: str) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT e.event_id, e.event_type, e.evidence_digest, i.conformance_id, i.payload_json AS plan_json FROM adapter_conformance_events e "
            "JOIN adapter_conformance_intents i ON i.conformance_id=e.conformance_id "
            "WHERE i.assistant_adapter_id=? AND i.assistant_adapter_digest=? AND i.transport_id=? AND e.event_type IN (?,?,?,?) "
            "ORDER BY e.sequence_id DESC LIMIT 1",
            (adapter_id, digest, REGISTRY_TRANSPORT, *_TERMINAL_CONFORMANCE),
        ).fetchone()

    # ----------------------------------------------------------------- register
    def register(self, profile_object: Mapping[str, Any], *, profile_type: str, actor: str, reason: str) -> dict[str, Any]:
        profile_type = _profile_type(profile_type)
        parser = AssistantAdapterProfile if profile_type == "assistant" else RuntimeAdapterProfile
        profile = parser.from_object(profile_object, self.registry)
        kind = profile.envelope.payload["adapter_kind"]
        try:
            record, descriptor = self._loaded_for(profile, profile_type)
        except ConfigurationError as exc:
            raise ConfigurationError(
                f"No allowlisted implementation provides adapter kind {kind!r}, so this profile was not registered. "
                f"Review the implementation's module file, then allow it with: forgecommand adapter allow --id IMPLEMENTATION_ID --module MODULE --attribute ATTRIBUTE --type {profile_type} --kind {kind} --plan "
                f"(ForgeCommand computes the module's SHA-256 for you and runs nothing from the module). Detail: {exc}") from exc
        if profile_type == "assistant":
            self.ledger.append_assistant_profile(profile, actor=actor, reason=_text(reason, "reason"))
        else:
            self.ledger.append_runtime_profile(profile, actor=actor, reason=_text(reason, "reason"))
        return {"schema_version": "1.0", "adapter_id": profile.envelope.object_id, "profile_type": profile_type.upper(),
                "digest": profile.digest, "implementation_id": descriptor.implementation_id,
                "module_sha256": record.module_sha256, "registered": True}

    # -------------------------------------------------------------------- probe
    def probe(self, adapter_id: str, *, profile_type: str = "assistant") -> dict[str, Any]:
        """Read-only readiness report; it never writes and never invokes the implementation."""
        profile_type = _profile_type(profile_type)
        with self.db.transaction(immediate=False) as connection:
            profile = self._stored_profile(connection, adapter_id, profile_type)
            record, descriptor = self._loaded_for(profile, profile_type)
            state, _ = self._latest_state(connection, adapter_id) if profile_type == "assistant" else ("NONE", None)
            binding: dict[str, Any]
            if profile_type == "assistant":
                try:
                    if profile.envelope.payload["qualification_binding"] is None:
                        raise ConfigurationError("the profile has no Fleet endpoint and qualification binding")
                    carry = AdapterEvidenceLedger._validate_assistant_binding(connection, profile)
                    if carry is None:  # unreachable: a binding was just required above
                        raise ConfigurationError("the profile has no Fleet endpoint and qualification binding")
                    detail = ("the profile's Fleet activation epoch and qualification are current" if not carry.carried else
                              f"bound to activation {carry.bound_sequence}; activation {carry.current_sequence} carries it (same Fleet manifest and qualification)")
                    binding = {"ok": True, "detail": detail,
                               "bound_activation": {"event_id": carry.bound_event_id, "sequence": carry.bound_sequence},
                               "current_activation": {"event_id": carry.current_event_id, "sequence": carry.current_sequence},
                               "carried": carry.carried}
                except ConfigurationError as exc:
                    binding = {"ok": False, "detail": str(exc)}
                conformance = self._latest_conformance(connection, adapter_id, profile.digest)
            else:
                binding, conformance = {"ok": None, "detail": "worker runtimes are not enabled through this ledger"}, None
        return {"schema_version": "1.0", "adapter_id": adapter_id, "profile_type": profile_type.upper(), "digest": profile.digest,
                "implementation_id": descriptor.implementation_id, "allowlisted": True, "shipped": record.shipped,
                "module_sha256": record.module_sha256, "compiled": record.implementation is not None and not _is_descriptor(record.implementation),
                "state": state, "fleet_binding": binding,
                "registry_conformance": None if conformance is None else {"outcome": conformance["event_type"], "conformance_id": conformance["conformance_id"]}}

    # -------------------------------------------------------------- conformance
    def conformance_plan(self, adapter_id: str, *, conformance_id: str, profile_type: str = "assistant", mode: str = "registry") -> dict[str, Any]:
        profile_type = _profile_type(profile_type)
        if mode not in {"registry", "reference"}:
            raise ConfigurationError("conformance mode must be 'registry' or 'reference'")
        with self.db.transaction(immediate=False) as connection:
            profile = self._stored_profile(connection, adapter_id, profile_type)
        record, _descriptor = self._loaded_for(profile, profile_type)
        return make_plan(profile.to_object(), profile_type=profile_type.upper(), conformance_id=conformance_id, registry=self.registry,
                         mode=mode.upper(), module_sha256=record.module_sha256 if mode == "registry" else None)

    def conformance_run(self, plan: Mapping[str, Any], *, confirm: str, profile_type: str, actor: str, reason: str) -> dict[str, Any]:
        return run_plan(plan, expected_type=_profile_type(profile_type).upper(), confirm=confirm, database=self._database_path,
                        actor=actor, reason=_text(reason, "reason"), registry=self.registry)

    # ------------------------------------------------------------------- enable
    def _enable_facts(self, connection: sqlite3.Connection, adapter_id: str, benchmark_run_id: str | None, *,
                      restarting: bool = False) -> tuple[dict[str, Any], AssistantAdapterProfile]:
        """What turning ``adapter_id`` on would record.  ``restarting`` answers for the moment after a restart has turned it off, so only the "already enabled" check is left out."""
        state, _ = self._latest_state(connection, adapter_id)
        if state == "ENABLED" and not restarting:
            raise ConfigurationError(f"Adapter {adapter_id!r} is already enabled.")
        if state == "REMOVED":
            raise ConfigurationError(f"Adapter {adapter_id!r} was removed (tombstoned) and cannot be enabled again. Register a profile under a new ID.")
        profile = self._stored_profile(connection, adapter_id, "assistant")
        record, descriptor = self._loaded_for(profile, "assistant")
        if _is_descriptor(record.implementation):
            raise ConfigurationError(
                f"Implementation {descriptor.implementation_id!r} is a built-in catalog entry with no fixture transport, so it cannot be enabled "
                "through the adapter lifecycle. Its existing built-in routing is unchanged.")
        payload = profile.envelope.payload
        binding = payload["qualification_binding"]
        if binding is None:
            raise ConfigurationError(f"Adapter {adapter_id!r} has no Fleet endpoint and qualification binding, so it cannot be enabled. Re-register a profile bound to an active Fleet capability.")
        try:
            carry = AdapterEvidenceLedger._validate_assistant_binding(connection, profile)
        except ConfigurationError as exc:
            raise ConfigurationError(f"Adapter {adapter_id!r} cannot be enabled because its Fleet endpoint or role qualification is not currently valid: {exc}") from exc
        if carry is None:  # unreachable: the binding was required above
            raise ConfigurationError(f"Adapter {adapter_id!r} has no Fleet endpoint and qualification binding, so it cannot be enabled.")
        conformance = self._latest_conformance(connection, adapter_id, profile.digest)
        if conformance is None:
            raise ConfigurationError(f"Adapter {adapter_id!r} has no registry conformance run for its exact profile digest. Run 'forgecommand adapter conformance {adapter_id} --conformance-id {adapter_id}-check --plan' "
                                     "first, then the command it prints. If that conformance id has been used, give a new one.")
        if conformance["event_type"] != "CONFORMANT":
            raise ConfigurationError(f"The latest registry conformance result for adapter {adapter_id!r} is {conformance['event_type']}, not CONFORMANT, so it cannot be enabled.")
        plan_transport = json.loads(conformance["plan_json"])["transport"]
        if plan_transport.get("module_sha256") != record.module_sha256 or plan_transport.get("implementation_id") != descriptor.implementation_id:
            raise ConfigurationError(f"Adapter {adapter_id!r} was proven conformant against different module bytes than the allowlist now pins. Re-run conformance.")
        if benchmark_run_id is not None:
            if connection.execute("SELECT 1 FROM benchmark_runs WHERE run_id=?", (benchmark_run_id,)).fetchone() is None:
                raise ConfigurationError(f"Benchmark run {benchmark_run_id!r} is unknown. Benchmark ids are evidence only; omit it or record the run first.")
        body = {
            "kind": "AdapterEnablementPlan", "adapter_id": adapter_id, "adapter_digest": profile.digest,
            "implementation_id": descriptor.implementation_id, "module_sha256": record.module_sha256,
            "conformance_event_id": conformance["event_id"], "conformance_evidence_digest": conformance["evidence_digest"],
            "fleet_id": binding["fleet_id"], "manifest_digest": binding["manifest_digest"],
            "activation_event_id": binding["activation_event_id"], "activation_event_digest": binding["activation_event_digest"],
            "current_activation_event_id": carry.current_event_id, "current_activation_event_digest": carry.current_event_digest,
            "qualification_id": binding["qualification_id"], "qualification_digest": binding["qualification_digest"],
            "benchmark_run_id": benchmark_run_id,
        }
        return body, profile

    def enable_plan(self, adapter_id: str, *, benchmark_run_id: str | None = None) -> dict[str, Any]:
        with self.db.transaction(immediate=False) as connection:
            body, _profile = self._enable_facts(connection, adapter_id, benchmark_run_id)
        return {"schema_version": "1.0", "object_id": adapter_id, "payload": body, "payload_sha256": payload_sha256(body)}

    def enable(self, adapter_id: str, *, confirm: str, actor: str, reason: str, benchmark_run_id: str | None = None, event_id: str | None = None,
               on_append: AppendHook | None = None) -> dict[str, Any]:
        _text(reason, "reason")
        with self.db.transaction() as connection:
            body, _profile = self._enable_facts(connection, adapter_id, benchmark_run_id)
            digest = payload_sha256(body)
            if confirm != digest:
                raise ConfigurationError("The confirmation digest does not match the current enablement plan. Re-run with --plan and confirm the exact digest it prints; Fleet, qualification, or conformance state may have changed.")
            event = self._append_enabled(connection, body, actor=actor, reason=reason, event_id=event_id, on_append=on_append)
        return {"schema_version": "1.0", "adapter_id": adapter_id, "event_type": "ENABLED", "event_id": event["event_id"], "plan_digest": digest,
                "benchmark_run_id": event["benchmark_run_id"]}

    def _append_enabled(self, connection: sqlite3.Connection, body: Mapping[str, Any], *, actor: str, reason: str, event_id: str | None,
                        on_append: AppendHook | None, **refusal: str) -> dict[str, Any]:
        event = {**{name: body[name] for name in ("adapter_id", "adapter_digest", "implementation_id", "module_sha256", "conformance_event_id",
                                                  "conformance_evidence_digest", "fleet_id", "manifest_digest", "activation_event_id",
                                                  "activation_event_digest", "qualification_id", "qualification_digest", "benchmark_run_id")},
                 "event_id": event_id or "adapter-enabled-" + uuid.uuid4().hex, "event_type": "ENABLED", "actor": actor, "reason": reason, "recorded_at": utc_now()}
        self._append_event(connection, event, **refusal)
        if on_append is not None:
            on_append(connection, event)      # (PX-1f: the audit row naming the person is written here, so an ENABLED event never exists without it)
        return event

    # ------------------------------------------------------------------ restart
    def _require_on(self, connection: sqlite3.Connection, adapter_id: str) -> None:
        state, _ = self._latest_state(connection, adapter_id)
        if state == "ENABLED":
            return
        if state == "NONE":
            self._stored_profile(connection, adapter_id, "assistant")      # (an unregistered id is answered as unregistered)
        words = "registered but never turned on" if state == "NONE" else {"DISABLED": "turned off", "REMOVED": "removed"}.get(state, state.lower())
        raise ConfigurationError(f"Adapter {adapter_id!r} is {words}; it must be turned on to be restarted.")

    def _recorded_benchmark(self, connection: sqlite3.Connection, adapter_id: str) -> str | None:
        """The benchmark run id on a turned-on adapter's ENABLED record.  Read it before a restart appends DISABLED, which holds none."""
        _state, last = self._latest_state(connection, adapter_id)
        return None if last is None else last["benchmark_run_id"]

    def recorded_benchmark_run(self, adapter_id: str) -> str | None:
        """The benchmark run id on the adapter's current ENABLED record, or ``None`` when the adapter is not turned on or that record holds none.  Read only."""
        with self.db.transaction(immediate=False) as connection:
            state, last = self._latest_state(connection, adapter_id)
            return last["benchmark_run_id"] if state == "ENABLED" and last is not None else None

    def _restart_body(self, connection: sqlite3.Connection, adapter_id: str, given: str | None, recorded: str | None, *, restarting: bool) -> dict[str, Any]:
        """A ``given`` benchmark run id wins over the ``recorded`` one.  Both fields are in the payload, so the digest covers the id and where it came from."""
        source = "given" if given is not None else "carried" if recorded is not None else "none"
        body, _profile = self._enable_facts(connection, adapter_id, recorded if given is None else given, restarting=restarting)
        return {**body, "kind": "AdapterRestartPlan", "benchmark_run_id_source": source}      # (its own kind: an enable digest never confirms a restart, nor the reverse)

    def restart_plan(self, adapter_id: str, *, benchmark_run_id: str | None = None) -> dict[str, Any]:
        """What turning a turned-on adapter off and on again would record.  Refused, with nothing changed, when turning it on would be refused now.

        Without a ``benchmark_run_id`` the restart carries the one on the current ENABLED record; ``benchmark_run_id_source`` is ``given``, ``carried`` or ``none``.
        """
        with self.db.transaction(immediate=False) as connection:
            self._require_on(connection, adapter_id)
            body = self._restart_body(connection, adapter_id, benchmark_run_id, self._recorded_benchmark(connection, adapter_id), restarting=True)
        return {"schema_version": "1.0", "object_id": adapter_id, "payload": body, "payload_sha256": payload_sha256(body)}

    def restart(self, adapter_id: str, *, confirm: str, actor: str, reason: str, benchmark_run_id: str | None = None,
                on_append: AppendHook | None = None) -> dict[str, Any]:
        """Turn off, then turn on, in ONE write transaction, so no other writer acts between the two.

        A restart that is not allowed, or whose ``confirm`` is not the current restart plan, changes nothing.  Once the DISABLED event is appended, the Turn on half runs under a
        savepoint with the checks of ``enable``; if it is refused (a check, the database or ``on_append``), only that half is rolled back, the DISABLED event is committed and
        ``AdapterRestartRefused`` says the adapter is now off.  ``on_append`` is called once for each event.
        """
        _text(reason, "reason")
        refused: Exception | None = None
        with self.db.transaction() as connection:
            self._require_on(connection, adapter_id)
            recorded = self._recorded_benchmark(connection, adapter_id)      # (once, while the ENABLED record is the newest; both builds below use it)
            if confirm != payload_sha256(self._restart_body(connection, adapter_id, benchmark_run_id, recorded, restarting=True)):
                raise ConfigurationError(_RESTART_MOVED)
            off = self._append_terminal(connection, adapter_id, "DISABLED", actor=actor, reason=reason, allowed=("ENABLED",), event_id=None, on_append=on_append)
            connection.execute("SAVEPOINT adapter_restart_turn_on")
            try:
                body = self._restart_body(connection, adapter_id, benchmark_run_id, recorded, restarting=False)
                digest = payload_sha256(body)
                if confirm != digest:
                    raise ConfigurationError(_RESTART_MOVED_LATE)
                on = self._append_enabled(connection, body, actor=actor, reason=reason, event_id=None, on_append=on_append, unchanged="")
            except Exception as exc:      # noqa: BLE001 - whatever refused the second half, the answer is the same: the adapter stays off
                if not connection.in_transaction:
                    raise      # (the whole transaction is gone, the DISABLED event with it)
                connection.execute("ROLLBACK TO SAVEPOINT adapter_restart_turn_on")
                refused = exc
            connection.execute("RELEASE SAVEPOINT adapter_restart_turn_on")
        if refused is not None:
            raise AdapterRestartRefused(adapter_id, refused, off["event_id"]) from refused
        return {"schema_version": "1.0", "adapter_id": adapter_id, "event_type": "ENABLED", "event_id": on["event_id"], "disabled_event_id": off["event_id"], "plan_digest": digest,
                "benchmark_run_id": on["benchmark_run_id"]}

    # ------------------------------------------------- disable / remove / events
    def _terminal_event(self, adapter_id: str, event_type: str, *, actor: str, reason: str, allowed: tuple[str, ...], event_id: str | None,
                        on_append: AppendHook | None = None) -> dict[str, Any]:
        _text(reason, "reason")
        with self.db.transaction() as connection:
            event = self._append_terminal(connection, adapter_id, event_type, actor=actor, reason=reason, allowed=allowed, event_id=event_id, on_append=on_append)
        return {"schema_version": "1.0", "adapter_id": adapter_id, "event_type": event_type, "event_id": event["event_id"]}

    def _append_terminal(self, connection: sqlite3.Connection, adapter_id: str, event_type: str, *, actor: str, reason: str, allowed: tuple[str, ...],
                         event_id: str | None, on_append: AppendHook | None) -> dict[str, Any]:
        state, last = self._latest_state(connection, adapter_id)
        if state not in allowed:
            needed = " or ".join(item.lower() for item in allowed if item != "NONE") or "registered"
            raise ConfigurationError(f"Adapter {adapter_id!r} is {state.lower() if state != 'NONE' else 'registered but never enabled'}; it must be {needed} to be {event_type.lower()}.")
        if last is not None:
            digest, implementation_id, module_sha = last["adapter_digest"], last["implementation_id"], last["module_sha256"]
        else:
            profile = self._stored_profile(connection, adapter_id, "assistant")
            record, descriptor = self._loaded_for(profile, "assistant")
            digest, implementation_id, module_sha = profile.digest, descriptor.implementation_id, record.module_sha256
        event = {"event_id": event_id or f"adapter-{event_type.lower()}-" + uuid.uuid4().hex, "event_type": event_type, "adapter_id": adapter_id,
                 "adapter_digest": digest, "implementation_id": implementation_id, "module_sha256": module_sha,
                 "conformance_event_id": None, "conformance_evidence_digest": None, "fleet_id": None, "manifest_digest": None,
                 "activation_event_id": None, "activation_event_digest": None, "qualification_id": None, "qualification_digest": None,
                 "benchmark_run_id": None, "actor": actor, "reason": reason, "recorded_at": utc_now()}
        self._append_event(connection, event)
        if on_append is not None:
            on_append(connection, event)      # (PX-1f: same transaction; a failed audit write rolls the event back)
        return event

    def disable(self, adapter_id: str, *, actor: str, reason: str, event_id: str | None = None, on_append: AppendHook | None = None) -> dict[str, Any]:
        return self._terminal_event(adapter_id, "DISABLED", actor=actor, reason=reason, allowed=("ENABLED",), event_id=event_id, on_append=on_append)

    def remove(self, adapter_id: str, *, actor: str, reason: str, event_id: str | None = None) -> dict[str, Any]:
        """Tombstone only: the profile, conformance evidence, and every enablement event stay."""
        return self._terminal_event(adapter_id, "REMOVED", actor=actor, reason=reason, allowed=("NONE", "DISABLED"), event_id=event_id)

    @staticmethod
    def _append_event(connection: sqlite3.Connection, event: dict[str, Any], *, unchanged: str = " Nothing was changed.") -> None:
        if set(event) != set(_ENABLEMENT_FIELDS):
            raise ConfigurationError("adapter enablement event fields are invalid")
        rendered = canonical_json_bytes(event).decode("utf-8")
        names = ["payload_sha256", "payload_json", *_ENABLEMENT_FIELDS]
        try:
            connection.execute(f"INSERT INTO adapter_enablement_events({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                               (payload_sha256(event), rendered, *(event[name] for name in _ENABLEMENT_FIELDS)))
        except sqlite3.IntegrityError as exc:
            raise ConfigurationError(f"The database refused the {event['event_type']} event for adapter {event['adapter_id']!r}: {exc}.{unchanged}") from exc

    # ------------------------------------------------------------------- status
    def status(self, adapter_id: str | None = None) -> dict[str, Any]:
        with self.db.transaction(immediate=False) as connection:
            ids = [adapter_id] if adapter_id is not None else [str(row["adapter_id"]) for row in connection.execute("SELECT adapter_id FROM assistant_adapter_profiles ORDER BY adapter_id")]
            items = []
            for current in ids:
                row = connection.execute("SELECT payload_sha256,payload_json FROM assistant_adapter_profiles WHERE adapter_id=?", (current,)).fetchone()
                if row is None:
                    raise ConfigurationError(f"Adapter profile {current!r} is not registered.")
                state, last = self._latest_state(connection, current)
                payload = json.loads(row["payload_json"])
                conformance = self._latest_conformance(connection, current, row["payload_sha256"])
                events = [dict(item) for item in connection.execute("SELECT event_id,event_type,recorded_at,actor,reason FROM adapter_enablement_events WHERE adapter_id=? ORDER BY sequence_id", (current,))]
                items.append({"adapter_id": current, "digest": row["payload_sha256"], "adapter_kind": payload["adapter_kind"], "roles": payload["roles"],
                              "state": "REGISTERED" if state == "NONE" else state, "implementation_id": None if last is None else last["implementation_id"],
                              "registry_conformance": None if conformance is None else conformance["event_type"],
                              "benchmark_run_id": last["benchmark_run_id"] if state == "ENABLED" and last is not None else None, "events": events})
        return {"schema_version": "1.0", "allowlisted": sorted(self.loaded.loaded), "adapters": items}

    # ------------------------------------------------------------------- rebind
    @staticmethod
    def _rebound_id(adapter_id: str) -> str:
        """``<id>-r2``, or the next number when the id already ends in ``-rN``."""
        match = _REBIND_SUFFIX.fullmatch(adapter_id)
        base, number = (match.group(1), int(match.group(2)) + 1) if match else (adapter_id, 2)
        candidate = f"{base}-r{number}"
        if len(candidate) > _MAX_ADAPTER_ID:
            raise ConfigurationError(
                f"The new adapter ID for {adapter_id!r} would be {len(candidate)} characters, over the {_MAX_ADAPTER_ID}-character limit, "
                "so it cannot be rebound automatically. Register a profile with a shorter ID by hand ('forgecommand adapter register').")
        return candidate

    def _active_head(self, connection: sqlite3.Connection) -> tuple[Any, dict[str, Any]]:
        head = connection.execute("SELECT * FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
        if head is None or head["event_type"] != "ACTIVATED":
            raise ConfigurationError(
                "No Fleet is active, so there is no current activation to bind this adapter to. "
                "Activate the Fleet first ('forgecommand fleet ...'), then run the rebind again.")
        try:
            return head, FleetLifecycle._activation_row_valid(head)
        except ConfigurationError as exc:
            raise ConfigurationError(f"The newest Fleet activation record failed validation ({exc}), so nothing can be bound to it. Run 'forgecommand doctor' and resolve it first.") from exc

    def _rebind_facts(self, connection: sqlite3.Connection, adapter_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """Derive the whole rebind plan body and the replacement profile object from current durable state (read-only)."""
        state, _last = self._latest_state(connection, adapter_id)
        old = self._stored_profile(connection, adapter_id, "assistant")
        if state == "REMOVED":
            raise ConfigurationError(f"Adapter {adapter_id!r} was removed (tombstoned), so it cannot be rebound. Register a new profile by hand if you still need it.")
        old_payload = old.to_object()["payload"]
        old_binding = old_payload["qualification_binding"]
        if old_binding is None:
            raise ConfigurationError(f"Adapter {adapter_id!r} has no Fleet binding to renew. Register a profile bound to an active Fleet capability by hand ('forgecommand adapter register').")
        head, head_body = self._active_head(connection)
        capability_id = old_binding["capability_id"]
        candidates = []
        for ref in head_body["qualification_snapshot"]:
            row = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=? AND payload_sha256=?",
                                     (ref["qualification_id"], ref["payload_sha256"])).fetchone()
            if row is None:
                continue
            record = json.loads(row["payload_json"])
            if record.get("capability_id") == capability_id and record.get("manifest_digest") == head_body["manifest_digest"]:
                candidates.append((int(row["sequence_id"]), str(row["qualification_id"]), str(row["payload_sha256"]), record))
        if not candidates:
            raise ConfigurationError(
                f"The active Fleet activation does not include a qualification for capability {capability_label(capability_id)!r}, so adapter {adapter_id!r} has nothing to bind to. "
                "Qualify that capability and activate the Fleet again, or register a profile for a capability the Fleet does include.")
        new_id = self._rebound_id(adapter_id)
        chosen: tuple[dict[str, Any], AssistantAdapterProfile] | None = None
        failure = ""
        for _sequence, qualification_id, qualification_digest, record in sorted(candidates, reverse=True):
            binding = {"fleet_id": head["fleet_id"], "manifest_digest": head_body["manifest_digest"], "capability_id": capability_id,
                       "activation_event_id": head["event_id"], "activation_event_digest": head["payload_sha256"],
                       "activation_epoch": int(head["sequence_id"]), "qualification_id": qualification_id,
                       "qualification_digest": qualification_digest, "expires_at": record["expires_at"]}
            if "qualification_config_digest" in old_binding:
                binding["qualification_config_digest"] = record["config_digest"]
            payload = copy.deepcopy(old_payload)
            payload.update(adapter_id=new_id, qualification_binding=binding)
            obj = {"schema_version": "1.0", "object_id": new_id, "payload": payload, "payload_sha256": payload_sha256(payload)}
            try:
                profile = AssistantAdapterProfile.from_object(obj, self.registry)
                AdapterEvidenceLedger._validate_assistant_binding(connection, profile)
            except ConfigurationError as exc:
                failure = str(exc)
                continue
            chosen = (obj, profile)
            break
        if chosen is None:
            raise ConfigurationError(
                f"Adapter {adapter_id!r} cannot be bound to the active Fleet: the current qualification for capability {capability_label(capability_id)!r} "
                f"does not match this adapter's identity or is not available ({failure}). Re-qualify the capability and activate the Fleet, or register a corrected profile by hand.")
        new_obj, new_profile = chosen
        new_binding = new_obj["payload"]["qualification_binding"]
        if dict(old_binding) == new_binding:
            try:
                AdapterEvidenceLedger._validate_assistant_binding(connection, old)
            except ConfigurationError as exc:
                raise ConfigurationError(
                    f"Adapter {adapter_id!r} already names the current Fleet activation, so rebinding cannot help; the profile is unusable for another reason: {exc}. "
                    f"Check 'forgecommand adapter probe {adapter_id}' and the qualification state.") from exc
            raise ConfigurationError(f"Adapter {adapter_id!r} is already bound to the current Fleet activation. There is nothing to do.")
        try:
            AdapterEvidenceLedger._validate_assistant_binding(connection, old)
        except ConfigurationError:
            pass
        else:
            raise ConfigurationError(f"Adapter {adapter_id}'s binding carries to the current Fleet activation (same Fleet manifest and qualification). There is nothing to rebind.")
        existing = connection.execute("SELECT payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id=?", (new_id,)).fetchone()
        registered = existing is not None
        if registered and existing["payload_sha256"] != new_profile.digest:
            raise ConfigurationError(
                f"An adapter named {new_id!r} is already registered with a different profile (probably bound to an earlier activation), so {adapter_id!r} cannot be rebound to that name. "
                f"If {new_id!r} is the one you use, run 'forgecommand adapter rebind {new_id} --plan' instead.")
        record_module, descriptor = self._loaded_for(new_profile, "assistant")
        conformance_id = "rebind-" + new_profile.digest[:32]
        conformance_plan = make_plan(new_profile.to_object(), profile_type="ASSISTANT", conformance_id=conformance_id, registry=self.registry,
                                     mode="REGISTRY", module_sha256=record_module.module_sha256)
        new_state, _ = self._latest_state(connection, new_id)
        if new_state == "REMOVED":
            raise ConfigurationError(f"Adapter {new_id!r} was removed (tombstoned) and cannot be enabled again. Register a profile under a new ID by hand.")
        conformance = self._latest_conformance(connection, new_id, new_profile.digest) if registered else None
        steps = [
            {"step": "register", "adapter_id": new_id, "status": "done" if registered else "pending"},
            {"step": "conformance", "adapter_id": new_id, "status": "done" if conformance is not None and conformance["event_type"] == "CONFORMANT" else "pending"},
            # The rebind keeps the old adapter's state: the new ID is enabled only when the old one was (or already is).
            {"step": "enable", "adapter_id": new_id,
             "status": "done" if new_state == "ENABLED" else "pending" if state == "ENABLED" else "not needed"},
            {"step": "disable_old", "adapter_id": adapter_id, "status": "pending" if state == "ENABLED" else "done"},
        ]
        if all(item["status"] in {"done", "not needed"} for item in steps):
            raise ConfigurationError(f"Adapter {adapter_id!r} has already been rebound as {new_id!r}, which is registered and conformant (and enabled if the old one was). There is nothing to do.")
        keys = ("activation_event_id", "activation_event_digest", "activation_epoch", "qualification_id", "qualification_digest", "expires_at")
        body = {
            "kind": "AdapterRebindPlan", "adapter_id": adapter_id, "adapter_digest": old.digest, "adapter_state": "REGISTERED" if state == "NONE" else state,
            "new_adapter_id": new_id, "new_adapter_digest": new_profile.digest,
            "implementation_id": descriptor.implementation_id, "module_sha256": record_module.module_sha256,
            "binding_change": {"old": {key: old_binding[key] for key in keys}, "new": {key: new_binding[key] for key in keys}},
            "conformance": {"mode": "registry", "conformance_id": conformance_id, "plan_digest": conformance_plan["payload_sha256"]},
            "steps": steps,
        }
        return body, new_obj

    def rebind_plan(self, adapter_id: str) -> dict[str, Any]:
        """Digest-bound plan to re-bind one adapter to the ACTIVE Fleet activation under a new profile ID.  Read-only."""
        with self.db.transaction(immediate=False) as connection:
            body, _obj = self._rebind_facts(connection, adapter_id)
        return {"schema_version": "1.0", "object_id": adapter_id, "payload": body, "payload_sha256": payload_sha256(body)}

    def rebind(self, adapter_id: str, *, confirm: str, actor: str, reason: str,
               submit: Callable[[str, str, dict[str, Any]], Any] | None = None) -> dict[str, Any]:
        """Register the re-bound profile, prove it, enable it, and disable the stale one; stops at the first failure.

        ``submit(intent_type, target, params)`` carries enable/disable (the CLI passes its intent path); by default they
        call this lifecycle directly.  Every step is idempotent, so a repeated run skips what is already done.
        """
        _text(reason, "reason")
        with self.db.transaction(immediate=False) as connection:
            body, new_obj = self._rebind_facts(connection, adapter_id)
        if confirm != payload_sha256(body):
            raise ConfigurationError("The confirmation digest does not match the current rebind plan. Re-run with --plan and confirm the exact digest it prints; Fleet, qualification, or adapter state may have changed.")
        new_id = body["new_adapter_id"]
        done: list[str] = []

        def route(intent: str, target: str, params: dict[str, Any]) -> Any:
            if submit is not None:
                return submit(intent, target, params)
            if intent == "adapter.enable":
                return self.enable(target, confirm=params["confirm"], actor=actor, reason=reason)
            return self.disable(target, actor=actor, reason=reason)

        step = "register"
        try:
            if body["steps"][0]["status"] == "pending":
                self.register(new_obj, profile_type="assistant", actor=actor, reason=reason)
            done.append(f"registered {new_id}")
            step = "conformance"
            if body["steps"][1]["status"] == "pending":
                with self.db.transaction(immediate=False) as connection:
                    prior = self._latest_conformance(connection, new_id, new_obj["payload_sha256"])
                if prior is not None:
                    raise ConfigurationError(
                        f"The latest registry conformance result for {new_id!r} is {prior['event_type']}, not CONFORMANT. "
                        f"Inspect it, then run 'forgecommand adapter conformance {new_id} --conformance-id {new_id}-recheck --plan' and confirm it")
                plan = self.conformance_plan(new_id, conformance_id=body["conformance"]["conformance_id"], mode="registry")
                if plan["payload_sha256"] != body["conformance"]["plan_digest"]:
                    raise ConfigurationError(f"The conformance plan for {new_id!r} changed after the rebind plan was confirmed")
                result = self.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor=actor, reason=reason)
                if result["status"] != "CONFORMANT":
                    raise ConfigurationError(f"Registry conformance for {new_id!r} finished as {result['status']}, not CONFORMANT")
            done.append(f"proved {new_id} conformant")
            step = "enable"
            if body["steps"][2]["status"] == "pending":
                enable_plan = self.enable_plan(new_id)
                route("adapter.enable", new_id, {"confirm": enable_plan["payload_sha256"], "reason": reason, "actor": actor})
            if body["steps"][2]["status"] != "not needed":
                done.append(f"enabled {new_id}")
            step = "disable_old"
            if body["steps"][3]["status"] == "pending":
                route("adapter.disable", adapter_id, {"reason": reason, "actor": actor})
                done.append(f"disabled {adapter_id}")
        except ConductorError as exc:
            finished = "; ".join(done) if done else "nothing yet"
            raise ConfigurationError(
                f"Rebind of {adapter_id!r} stopped at the {step} step: {exc}. Completed: {finished}. "
                f"Fix that, then run 'forgecommand adapter rebind {adapter_id} --plan' and confirm the new digest; finished steps are skipped.") from exc
        return {"schema_version": "1.0", "adapter_id": adapter_id, "new_adapter_id": new_id, "completed": done, "plan_digest": confirm}

    # ---------------------------------------------------------------- selection
    def select(self, role: str, *, without: str | None = None) -> AdapterSelection | None:
        """Pick the enabled adapter for ``role`` whose Fleet, qualification, conformance, and module pin are all current.

        Every candidate is re-proven on each call; any failure makes that
        candidate unselectable (fail closed) without affecting the others.
        ``without`` leaves one adapter out, to answer what would be selected once it is turned off.
        """
        if role not in {"planner", "reviewer"}:
            raise ConfigurationError("adapter role must be 'planner' or 'reviewer'")
        chosen: list[AdapterSelection] = []
        with self.db.transaction(immediate=False) as connection:
            for adapter_id, last in self._turned_on(connection):
                if adapter_id == without:
                    continue
                selection, _why = self._prove(connection, adapter_id, last, role)
                if selection is not None:
                    chosen.append(selection)
        return min(chosen, key=lambda item: item.adapter_id) if chosen else None

    def passed_over(self) -> dict[str, str]:
        """The enabled adapters that ``select`` passes over whatever the role, each with the check that failed first: ``profile``, ``implementation``, ``module``, ``rebind``
        (the binding no longer carries and a rebind renews it), ``binding`` (any other binding failure), ``not_passed`` or ``newer_result`` (conformance).  Reads only.
        """
        found: dict[str, str] = {}
        with self.db.transaction(immediate=False) as connection:
            for adapter_id, last in self._turned_on(connection):
                _selection, why = self._prove(connection, adapter_id, last, None)
                if why is not None:
                    found[adapter_id] = why
        return found

    def _turned_on(self, connection: sqlite3.Connection) -> list[tuple[str, sqlite3.Row]]:
        """Each adapter whose newest enablement event is ENABLED, in id order, with that event."""
        found = []
        for row in connection.execute("SELECT DISTINCT adapter_id FROM adapter_enablement_events ORDER BY adapter_id").fetchall():
            state, last = self._latest_state(connection, str(row["adapter_id"]))
            if state == "ENABLED" and last is not None:
                found.append((str(row["adapter_id"]), last))
        return found

    def _prove(self, connection: sqlite3.Connection, adapter_id: str, last: sqlite3.Row, role: str | None) -> tuple[AdapterSelection | None, str | None]:
        """Re-prove one enabled adapter: ``(selection, None)``, or ``(None, why)`` with ``why`` as listed on ``passed_over``.  ``select`` and ``passed_over`` both run this.

        With a ``role`` the profile does not have, the answer is ``(None, None)``.  With ``role`` None every other check is run.
        """
        why = "profile"
        try:
            profile = self._stored_profile(connection, adapter_id, "assistant")
            if profile.digest != last["adapter_digest"]:
                return None, why
            if role is not None and role not in profile.envelope.payload["roles"]:
                return None, None
            why = "implementation"
            record, descriptor = self._loaded_for(profile, "assistant")
            if _is_descriptor(record.implementation) or record.module_sha256 != last["module_sha256"] or descriptor.implementation_id != last["implementation_id"]:
                return None, "module"
            why = "binding"
            try:
                AdapterEvidenceLedger._validate_assistant_binding(connection, profile)
            except BindingNoLongerCarries:
                return None, "rebind"
            conformance = self._latest_conformance(connection, adapter_id, profile.digest)
            if conformance is None or conformance["event_type"] != "CONFORMANT":
                return None, "not_passed"
            if conformance["event_id"] != last["conformance_event_id"]:
                return None, "newer_result"
        except ConfigurationError:
            return None, why
        return AdapterSelection(adapter_id, profile.digest, descriptor.implementation_id, role or "", profile, record.implementation), None


def _is_descriptor(value: Any) -> bool:
    from .adapter_contracts import AdapterConformanceDescriptor
    return isinstance(value, AdapterConformanceDescriptor)
