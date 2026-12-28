"""Controller-private immutable persistence for Slice-1 v1 contracts."""
from __future__ import annotations

import json
import os
import hashlib
import re
import shlex
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, TypeVar

from . import carried_source
from .capabilities import normalize_requirement_tier, tier_in
from .database import CURRENT_SCHEMA_VERSION, Database, read_only_connection, utc_now
from .environment_contracts import (
    EnvironmentSpec, FleetManifest, ManualPublicationRecord, QualificationEvent,
    QualificationRecord, canonical_json_bytes, derive_publication_receipt,
    legacy_repository_environment,
    validate_qualification_binding,
)
from .errors import ConfigurationError, FleetIdTaken
from .fleet_ids import fleet_directory, suggest_fleet_id, taken_message
from .check_catalog import canonical as catalog_canonical, resolve_node_checks
from .packets import validate_task_packet
from .publication import local_publication_target, remote_url_digest
from .structured_agents import StructuredAgentMalformed, validate_qualified_review_response

T = TypeVar("T")

# ECO-D-292: the closing state of an environment whose parts are all over, with at least one canceled and one accepted.
FINISHED_SOME_CANCELED = "FINISHED_SOME_CANCELED"
PART_OVER_STATES = frozenset({"ACCEPTED", "VERIFIED_NO_CHANGE", "CANCELED", "REPAIR_EXHAUSTED"})      # (environment_requests.FINISHED_NODE_STATES is this set)
PART_ACCEPTED_STATES = frozenset({"ACCEPTED", "VERIFIED_NO_CHANGE"})
ADD_CHECK_WORDS = ("Add a check for each repository it uses with `forgecommand policy set check`, giving the repository id and the check "
                   "name joined by a slash, then `--` and the program to run, or on the Admin page choose Policies > Checks > Add a check.")
NO_CHECK_CATALOG_WORDS = ("The environment was not confirmed because the controller has no check catalog, and an environment confirmed without one can never be queued. "
                          f"Nothing was recorded. {ADD_CHECK_WORDS} Then draft and confirm the environment again.")


def _cancel_scope(event: Any) -> str | None:
    """The ``cancel_scope`` marker of a CANCELED environment event, or None (an old record, or a payload that cannot be read)."""
    try:
        payload = json.loads(str(event["payload_json"]))
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    value = payload.get("cancel_scope") if isinstance(payload, dict) else None
    return value if isinstance(value, str) else None


CANCEL_REASON_LIMIT = 200


class EnvironmentPlanRecorded(ConfigurationError):
    """R23-ENV-POLISH item 3: this exact plan (the same preview) is already recorded.  ``matches`` is true when the stored record agrees
    with the plan and was confirmed another time (another actor or reason, or under other controller settings); false when the stored
    record no longer agrees with it.  The text stays the ledger's own; each surface says it in plain words with the ids carried here.
    ``other_draft`` (R49 item 2c) is true when another preview of the same plan (the same environment id and specification, for example with
    another description) is recorded: the ledger keeps one confirmation per plan."""

    def __init__(self, *, saga_id: str, execution_id: str | None, matches: bool, other_draft: bool = False) -> None:
        super().__init__("immutable environment saga collision")
        self.saga_id, self.execution_id, self.matches, self.other_draft = saga_id, execution_id, matches, other_draft


def _part_cancel_reason(event: Any) -> dict[str, Any]:
    """ECO-D-294 (b): why a part was canceled, from its part-cancel event.  ``DEPENDENCY_CANCELED`` names the canceled part it waited on;
    ``PART_CANCELED`` is a cancel of the part's own task.  The recorded reason is bounded and redacted like other shown reasons."""
    from .evidence import bounded_redacted
    try:
        payload = json.loads(str(event["payload_json"]))
    except (KeyError, IndexError, TypeError, ValueError):
        payload = {}
    cause = payload.get("canceled_because_of") if isinstance(payload, dict) else None
    try:
        recorded = event["reason"]
    except (KeyError, IndexError):
        recorded = None      # (a row read without its reason column)
    reason = None if not isinstance(recorded, str) else " ".join(str(bounded_redacted(recorded, maximum_string=CANCEL_REASON_LIMIT * 2)).split())[:CANCEL_REASON_LIMIT]
    return {"code": "DEPENDENCY_CANCELED" if isinstance(cause, str) else "PART_CANCELED",
            "canceled_because_of": cause[:128] if isinstance(cause, str) else None, "reason": reason or None}


class ContractLedger:
    """Append/replay the contract ledger; it has no scheduling or activation API."""

    def __init__(self, database: Database, *, audit: Callable[..., None], controller_version: str, policy_version: str):
        self.db, self._audit = database, audit
        self.controller_version, self.policy_version = controller_version, policy_version

    @staticmethod
    def _body(item: Any) -> str:
        return canonical_json_bytes(item.envelope.payload).decode("utf-8")

    @staticmethod
    def _envelope(item: Any) -> dict[str, Any]:
        return {"schema_version": item.envelope.schema_version, "object_id": item.envelope.object_id,
                "payload": item.envelope.payload, "payload_sha256": item.digest}

    @staticmethod
    def _same_environment_binding(row: Any, *, environment_id: str, member_id: str, host_path: str) -> bool:
        """The sole legal equivalence predicate for saga host bindings.

        Binding provenance is immutable audit metadata, but not binding
        identity.  A previously lawful binding can therefore participate in a
        newly prepared saga without making that saga's retry depend on who
        originally recorded the binding.
        """
        return row is not None and tuple(row[key] for key in (
            "environment_id", "member_id", "host_path", "predecessor_binding_id",
        )) == (environment_id, member_id, host_path, None)

    @classmethod
    def _validated(cls, item: Any, parser: Callable[[Any], T]) -> T:
        # Never trust a caller-provided dataclass instance: recreate the strict
        # schema+semantic object before opening a write transaction.
        try:
            return parser(cls._envelope(item))
        except (AttributeError, ConfigurationError, ValueError, TypeError) as exc:
            raise ConfigurationError("immutable contract is invalid") from exc

    def _audit_append(self, connection: Any, *, kind: str, object_id: str, digest: str, source: str, actor: str, reason: str) -> None:
        self._audit(connection, actor=actor, event_type="CONTRACT_LEDGER_APPENDED", reason=reason,
                    controller_version=self.controller_version, policy_version=self.policy_version,
                    details={"kind": kind, "id": object_id, "digest": digest, "source": source})

    def _append_on_connection(self, connection: Any, *, table: str, id_column: str, item: Any, projections: dict[str, Any], source: str, legacy_repository_id: str | None, actor: str, reason: str) -> tuple[Any, bool]:
        """Append one immutable envelope in an existing controller transaction.

        The return flag distinguishes a durable new row from an exact retry, so
        callers which compose several ledger writes can avoid inventing audit
        events for a retry.
        """
        object_id, digest = item.envelope.object_id, item.digest
        if table == "fleet_manifests":
            # D-016: one Fleet id holds several immutable versions; the exact digest under this id is the retry.
            existing = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (object_id, digest)).fetchone()
        else:
            existing = connection.execute(f"SELECT * FROM {table} WHERE {id_column}=?", (object_id,)).fetchone()
        same_digest = connection.execute(f"SELECT {id_column} FROM {table} WHERE payload_sha256=?", (digest,)).fetchone()
        if existing:
            stored = self._read_row(existing, object_id, type(item).from_object, id_column=id_column)
            if stored.digest != digest or self._body(stored) != self._body(item):
                raise ConfigurationError("immutable contract ID collision")
            if table == "environment_specs" and (existing["source"] != source or existing["legacy_repository_id"] != legacy_repository_id):
                raise ConfigurationError("immutable environment metadata collision")
            for key, value in projections.items():
                if existing[key] != value:
                    raise ConfigurationError("immutable contract projection collision")
            return stored, False
        if same_digest:
            raise ConfigurationError("immutable contract digest already has another ID")
        if table == "fleet_manifests":
            versions, active = fleet_directory(connection)
            if active == object_id:  # a Fleet id is taken only while that Fleet is active
                suggested = suggest_fleet_id(object_id, versions, active)
                raise FleetIdTaken(taken_message(object_id, suggested), fleet_id=object_id, suggested_id=suggested)
        columns = [id_column, "payload_sha256", "schema_version", "payload_json", *projections, "recorded_at", "recorded_by", "reason"]
        values = [object_id, digest, item.envelope.schema_version, self._body(item), *projections.values(), utc_now(), actor, reason]
        if table == "environment_specs":
            columns[4:4] = ["source", "legacy_repository_id"]
            values[4:4] = [source, legacy_repository_id]
        marks = ",".join("?" for _ in columns)
        connection.execute(f"INSERT INTO {table}({','.join(columns)}) VALUES({marks})", values)
        self._audit_append(connection, kind=table, object_id=object_id, digest=digest, source=source, actor=actor, reason=reason)
        return item, True

    def _append(self, *, table: str, id_column: str, item: Any, projections: dict[str, Any], source: str, legacy_repository_id: str | None, actor: str, reason: str) -> Any:
        with self.db.transaction() as connection:
            stored, _ = self._append_on_connection(
                connection, table=table, id_column=id_column, item=item,
                projections=projections, source=source,
                legacy_repository_id=legacy_repository_id, actor=actor,
                reason=reason,
            )
        return stored

    @staticmethod
    def _validate_stored_metadata(row: Any) -> None:
        """Reject damaged append metadata before recognizing an exact retry."""
        for field in ("recorded_at", "recorded_by", "reason"):
            value = row[field]
            if not isinstance(value, str) or not value:
                raise ConfigurationError("immutable contract ledger source metadata is malformed")
        try:
            recorded = datetime.fromisoformat(str(row["recorded_at"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ConfigurationError("immutable contract ledger source timestamp is malformed") from exc
        if recorded.tzinfo is None:
            raise ConfigurationError("immutable contract ledger source timestamp is malformed")

    def _exact_stored_retry(self, row: Any, *, item: T, parser: Callable[[Any], T], id_column: str, projections: tuple[str, ...], collision: str, projection_aliases: dict[str, str] | None = None) -> T:
        """Validate all durable evidence before treating an append as a retry."""
        stored = self._read_row(row, item.envelope.object_id, parser, id_column=id_column)
        if (
            row["payload_json"] != self._body(stored)
            or stored.digest != item.digest
            or self._body(stored) != self._body(item)
        ):
            raise ConfigurationError(collision)
        self._validate_stored_metadata(row)
        aliases = projection_aliases or {}
        for column in projections:
            payload_key = aliases.get(column, column)
            if row[column] != stored.envelope.payload[payload_key]:
                raise ConfigurationError("immutable contract projection collision")
        return stored

    def append_environment(self, item: EnvironmentSpec, *, source: str = "NATIVE", legacy_repository_id: str | None = None, actor: str, reason: str) -> EnvironmentSpec:
        if source not in {"NATIVE", "LEGACY_ADAPTER"}: raise ConfigurationError("environment source is invalid")
        item = self._validated(item, EnvironmentSpec.from_object)
        if (source == "LEGACY_ADAPTER") != (legacy_repository_id is not None):
            raise ConfigurationError("environment source and legacy repository identity are inconsistent")
        return self._append(table="environment_specs", id_column="environment_id", item=item, projections={}, source=source, legacy_repository_id=legacy_repository_id, actor=actor, reason=reason)

    def append_fleet(self, item: FleetManifest, *, actor: str, reason: str) -> FleetManifest:
        item = self._validated(item, FleetManifest.from_object)
        return self._append(table="fleet_manifests", id_column="fleet_id", item=item, projections={}, source="NATIVE", legacy_repository_id=None, actor=actor, reason=reason)

    def append_qualification(self, item: QualificationRecord, *, actor: str, reason: str, declared_actor: str | None = None) -> QualificationRecord:
        item = self._validated(item, QualificationRecord.from_object)
        p = item.envelope.payload
        if p["actor"] not in {actor, declared_actor}:
            raise ConfigurationError("qualification actor does not match recording actor")
        observed = datetime.fromisoformat(str(p["observed_at"]).replace("Z", "+00:00"))
        if observed.tzinfo is None or observed.astimezone(UTC) > datetime.now(UTC):
            raise ConfigurationError("qualification observed_at cannot be in the future")
        projections = {key: p[key] for key in ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "suite_version", "result", "observed_at", "expires_at")}
        with self.db.transaction() as connection:
            self._validate_qualification_on_connection(connection, item)
            stored, _ = self._append_on_connection(
                connection, table="qualification_records", id_column="qualification_id", item=item,
                projections=projections, source="NATIVE", legacy_repository_id=None, actor=actor, reason=reason,
            )
            return stored

    def _validate_qualification_on_connection(self, connection: Any, item: QualificationRecord) -> FleetManifest:
        p = item.envelope.payload
        # D-016: a qualification binds one exact manifest version, so resolve it by digest, never by Fleet id.
        fleet_row = connection.execute("SELECT * FROM fleet_manifests WHERE payload_sha256=?", (p["manifest_digest"],)).fetchone()
        if fleet_row is None:
            raise ConfigurationError("qualification manifest digest is unknown")
        manifest = self._read_row(fleet_row, str(fleet_row["fleet_id"]), FleetManifest.from_object, id_column="fleet_id")
        validate_qualification_binding(item, manifest)
        return manifest

    def append_event(self, item: QualificationEvent, *, actor: str, reason: str, declared_actor: str | None = None) -> QualificationEvent:
        item = self._validated(item, QualificationEvent.from_object)
        p = item.envelope.payload
        if p["actor"] not in {actor, declared_actor}:
            raise ConfigurationError("qualification event actor does not match recording actor")
        if datetime.fromisoformat(str(p["occurred_at"]).replace("Z", "+00:00")).astimezone(UTC) > datetime.now(UTC):
            raise ConfigurationError("qualification event occurred_at cannot be in the future")
        with self.db.transaction() as connection:
            old = connection.execute("SELECT * FROM qualification_events WHERE event_id=?", (item.envelope.object_id,)).fetchone()
            if old:
                stored = self._exact_stored_retry(
                    old, item=item, parser=QualificationEvent.from_object,
                    id_column="event_id",
                    projections=("event_type", "record_id", "record_payload_sha256", "successor_record_id", "successor_payload_sha256", "occurred_at"),
                    collision="immutable qualification event ID collision",
                )
                return stored
            if connection.execute("SELECT 1 FROM qualification_events WHERE payload_sha256=?", (item.digest,)).fetchone(): raise ConfigurationError("immutable qualification event digest collision")
            def exact(record_id: str, digest: str) -> bool:
                return connection.execute("SELECT 1 FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (record_id,digest)).fetchone() is not None
            if not exact(p["record_id"], p["record_payload_sha256"]): raise ConfigurationError("qualification event record identity is unknown")
            prior_row = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=?", (p["record_id"],)).fetchone()
            assert prior_row is not None
            prior = self._read_row(prior_row, p["record_id"], QualificationRecord.from_object, id_column="qualification_id")
            if datetime.fromisoformat(str(p["occurred_at"]).replace("Z", "+00:00")).astimezone(UTC) < datetime.fromisoformat(str(prior.envelope.payload["observed_at"]).replace("Z", "+00:00")).astimezone(UTC):
                raise ConfigurationError("qualification event precedes its observation")
            if p["successor_record_id"] is not None:
                if not exact(p["successor_record_id"], p["successor_payload_sha256"]): raise ConfigurationError("qualification event successor identity is unknown")
                successor_row = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=?", (p["successor_record_id"],)).fetchone()
                assert successor_row is not None
                successor = self._read_row(successor_row, p["successor_record_id"], QualificationRecord.from_object, id_column="qualification_id")
                if datetime.fromisoformat(str(successor.envelope.payload["observed_at"]).replace("Z", "+00:00")).astimezone(UTC) > datetime.now(UTC):
                    raise ConfigurationError("qualification successor observed_at cannot be in the future")
                if datetime.fromisoformat(str(successor.envelope.payload["observed_at"]).replace("Z", "+00:00")).astimezone(UTC) < datetime.fromisoformat(str(prior.envelope.payload["observed_at"]).replace("Z", "+00:00")).astimezone(UTC):
                    raise ConfigurationError("qualification successor precedes predecessor")
                if connection.execute("SELECT 1 FROM qualification_events WHERE record_id=? AND event_type='SUPERSEDED'", (p["record_id"],)).fetchone():
                    raise ConfigurationError("qualification event successor fork")
                if self._qualification_cycle_on_connection(connection, p["record_id"], p["successor_record_id"]):
                    raise ConfigurationError("qualification event successor cycle")
            elif connection.execute("SELECT 1 FROM qualification_events WHERE record_id=? AND event_type='SUPERSEDED'", (p["record_id"],)).fetchone():
                raise ConfigurationError("qualification revocation must target current head")
            connection.execute("INSERT INTO qualification_events(event_id,payload_sha256,schema_version,payload_json,event_type,record_id,record_payload_sha256,successor_record_id,successor_payload_sha256,occurred_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (item.envelope.object_id,item.digest,item.envelope.schema_version,self._body(item),p["event_type"],p["record_id"],p["record_payload_sha256"],p["successor_record_id"],p["successor_payload_sha256"],p["occurred_at"],utc_now(),actor,reason))
            self._audit_append(connection,kind="qualification_events",object_id=item.envelope.object_id,digest=item.digest,source="NATIVE",actor=actor,reason=reason)
        return item

    @staticmethod
    def _qualification_cycle_on_connection(connection: Any, record_id: str, successor_id: str) -> bool:
        current, seen = successor_id, set()
        while current:
            if current == record_id or current in seen:
                return True
            seen.add(current)
            row = connection.execute("SELECT successor_record_id FROM qualification_events WHERE record_id=? AND event_type='SUPERSEDED'", (current,)).fetchone()
            current = "" if row is None else str(row[0])
        return False

    def supersede_qualification(self, successor: QualificationRecord, event: QualificationEvent, *, actor: str, reason: str, declared_actor: str | None = None) -> QualificationRecord:
        """Append a successor observation and its exact supersession atomically."""
        successor = self._validated(successor, QualificationRecord.from_object)
        event = self._validated(event, QualificationEvent.from_object)
        p, e = successor.envelope.payload, event.envelope.payload
        if p["actor"] not in {actor, declared_actor} or e["actor"] not in {actor, declared_actor}:
            raise ConfigurationError("qualification supersession actor does not match recording actor")
        now = datetime.now(UTC)
        if (datetime.fromisoformat(str(p["observed_at"]).replace("Z", "+00:00")).astimezone(UTC) > now or
                datetime.fromisoformat(str(e["occurred_at"]).replace("Z", "+00:00")).astimezone(UTC) > now):
            raise ConfigurationError("qualification supersession time cannot be in the future")
        if e["event_type"] != "SUPERSEDED" or e["successor_record_id"] != successor.envelope.object_id or e["successor_payload_sha256"] != successor.digest:
            raise ConfigurationError("qualification supersession does not exactly bind successor")
        projections = {key: p[key] for key in ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "suite_version", "result", "observed_at", "expires_at")}
        with self.db.transaction() as connection:
            self._validate_qualification_on_connection(connection, successor)
            prior_row = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (e["record_id"], e["record_payload_sha256"])).fetchone()
            if prior_row is None:
                raise ConfigurationError("qualification supersession predecessor identity is unknown")
            prior = self._read_row(prior_row, e["record_id"], QualificationRecord.from_object, id_column="qualification_id")
            # A replacement cannot use an event to switch endpoint, identity,
            # profile, capability, role-suite, or manifest behind the caller's back.
            bound = ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "provider", "model", "build", "catalog_digest", "config_digest", "harness_digest", "suite_id", "suite_version")
            # ``agent_tool`` is optional (older payloads lack it), so it is compared with ``get``: a successor with another tool is a new qualification.
            if (any(prior.envelope.payload[field] != p[field] for field in bound) or set(prior.envelope.payload["roles"]) != set(p["roles"])
                    or prior.envelope.payload.get("agent_tool") != p.get("agent_tool")):
                raise ConfigurationError("qualification supersession binding changed")
            if datetime.fromisoformat(str(p["observed_at"]).replace("Z", "+00:00")).astimezone(UTC) < datetime.fromisoformat(str(prior.envelope.payload["observed_at"]).replace("Z", "+00:00")).astimezone(UTC):
                raise ConfigurationError("qualification successor precedes predecessor")
            if datetime.fromisoformat(str(e["occurred_at"]).replace("Z", "+00:00")).astimezone(UTC) < datetime.fromisoformat(str(p["observed_at"]).replace("Z", "+00:00")).astimezone(UTC):
                raise ConfigurationError("qualification supersession event precedes successor")
            self._append_on_connection(connection, table="qualification_records", id_column="qualification_id", item=successor, projections=projections, source="NATIVE", legacy_repository_id=None, actor=actor, reason=reason)
            old = connection.execute("SELECT * FROM qualification_events WHERE event_id=?", (event.envelope.object_id,)).fetchone()
            if old is not None:
                self._exact_stored_retry(old, item=event, parser=QualificationEvent.from_object, id_column="event_id", projections=("event_type", "record_id", "record_payload_sha256", "successor_record_id", "successor_payload_sha256", "occurred_at"), collision="immutable qualification event ID collision")
            else:
                if connection.execute("SELECT 1 FROM qualification_events WHERE payload_sha256=?", (event.digest,)).fetchone():
                    raise ConfigurationError("immutable qualification event digest collision")
                if connection.execute("SELECT 1 FROM qualification_events WHERE record_id=? AND event_type='SUPERSEDED'", (e["record_id"],)).fetchone():
                    raise ConfigurationError("qualification event successor fork")
                if self._qualification_cycle_on_connection(connection, e["record_id"], e["successor_record_id"]):
                    raise ConfigurationError("qualification event successor cycle")
                connection.execute("INSERT INTO qualification_events(event_id,payload_sha256,schema_version,payload_json,event_type,record_id,record_payload_sha256,successor_record_id,successor_payload_sha256,occurred_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (event.envelope.object_id,event.digest,event.envelope.schema_version,self._body(event),e["event_type"],e["record_id"],e["record_payload_sha256"],e["successor_record_id"],e["successor_payload_sha256"],e["occurred_at"],utc_now(),actor,reason))
                self._audit_append(connection,kind="qualification_events",object_id=event.envelope.object_id,digest=event.digest,source="NATIVE",actor=actor,reason=reason)
        return successor

    def _qualification_cycle(self, record_id: str, successor_id: str) -> bool:
        current, seen = successor_id, set()
        while current:
            if current == record_id or current in seen: return True
            seen.add(current)
            rows = self.db.query("SELECT successor_record_id FROM qualification_events WHERE record_id=? AND event_type='SUPERSEDED'", (current,))
            current = str(rows[0][0]) if rows else ""
        return False

    def append_publication(self, item: ManualPublicationRecord, *, actor: str, reason: str) -> ManualPublicationRecord:
        item = self._validated(item, ManualPublicationRecord.from_object)
        p = item.envelope.payload
        with self.db.transaction() as connection:
            env = connection.execute("SELECT environment_id,payload_json,schema_version,payload_sha256 FROM environment_specs WHERE environment_id=?", (p["environment_id"],)).fetchone()
            if env is None: raise ConfigurationError("publication environment is unknown")
            parsed_env = self._read_row(env, p["environment_id"], EnvironmentSpec.from_object, id_column="environment_id")
            if p["repository_id"] not in {repo["repository_id"] for repo in parsed_env.envelope.payload["repositories"]}: raise ConfigurationError("publication repository is not in environment")
            old = connection.execute("SELECT * FROM manual_publication_records WHERE publication_id=?", (item.envelope.object_id,)).fetchone()
            if old:
                stored = self._exact_stored_retry(
                    old, item=item, parser=ManualPublicationRecord.from_object,
                    id_column="publication_id",
                    projections=("environment_id", "repository_id", "receipt_state", "observed_at", "expires_at", "predecessor_publication_id"),
                    collision="immutable publication ID collision",
                    projection_aliases={"predecessor_publication_id": "supersedes_record_id"},
                )
                return stored
            chain=[item]; current=p["supersedes_record_id"]; seen=set()
            while current is not None:
                if current in seen: raise ConfigurationError("publication chain cycle")
                seen.add(current); row=connection.execute("SELECT * FROM manual_publication_records WHERE publication_id=?",(current,)).fetchone()
                if row is None: raise ConfigurationError("publication predecessor is unknown")
                prior=self._read_row(row,current,ManualPublicationRecord.from_object,id_column="publication_id")
                if prior.envelope.payload["environment_id"] != p["environment_id"] or prior.envelope.payload["repository_id"] != p["repository_id"]: raise ConfigurationError("publication predecessor identity mismatch")
                chain.append(prior); current=prior.envelope.payload["supersedes_record_id"]
            derive_publication_receipt(list(reversed(chain)))
            connection.execute("INSERT INTO manual_publication_records(publication_id,payload_sha256,schema_version,payload_json,environment_id,repository_id,receipt_state,observed_at,expires_at,predecessor_publication_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",(item.envelope.object_id,item.digest,item.envelope.schema_version,self._body(item),p["environment_id"],p["repository_id"],p["receipt_state"],p["observed_at"],p["expires_at"],p["supersedes_record_id"],utc_now(),actor,reason))
            self._audit_append(connection,kind="manual_publication_records",object_id=item.envelope.object_id,digest=item.digest,source="NATIVE",actor=actor,reason=reason)
        return item

    @staticmethod
    def _normalized_host_path(host_path: str) -> str:
        """Validate syntax only; bindings deliberately do not resolve a host path."""
        if not isinstance(host_path, str) or not host_path:
            raise ConfigurationError("host binding path must be normalized absolute syntax")
        path = Path(host_path)
        if host_path.startswith("//") or not path.is_absolute() or os.path.normpath(host_path) != host_path:
            raise ConfigurationError("host binding path must be normalized absolute syntax")
        return host_path

    @staticmethod
    def _environment_member_ids(item: EnvironmentSpec) -> set[str]:
        return {str(repo["member_id"]) for repo in item.envelope.payload["repositories"]}

    def _binding_head_on_connection(self, connection: Any, *, environment_id: str, member_id: str) -> Any | None:
        """Return the only current binding head, rejecting a corrupted chain."""
        rows = list(connection.execute(
            "SELECT * FROM environment_host_bindings WHERE environment_id=? AND member_id=? ORDER BY sequence_id",
            (environment_id, member_id),
        ))
        if not rows:
            return None
        by_id = {str(row["binding_id"]): row for row in rows}
        if len(by_id) != len(rows):
            raise ConfigurationError("host binding chain has duplicate identities")
        children: dict[str, int] = {}
        roots = 0
        for row in rows:
            binding_id, predecessor = str(row["binding_id"]), row["predecessor_binding_id"]
            if predecessor is None:
                roots += 1
                continue
            predecessor = str(predecessor)
            if predecessor == binding_id or predecessor not in by_id:
                raise ConfigurationError("host binding predecessor is unknown")
            children[predecessor] = children.get(predecessor, 0) + 1
        if roots != 1 or any(count > 1 for count in children.values()):
            raise ConfigurationError("host binding chain must have one root and no fork")
        heads = [row for row in rows if str(row["binding_id"]) not in children]
        if len(heads) != 1:
            raise ConfigurationError("host binding chain must have one head")
        for row in rows:
            current, seen = str(row["binding_id"]), set()
            while current is not None:
                if current in seen:
                    raise ConfigurationError("host binding chain has a cycle")
                seen.add(current)
                predecessor = by_id[current]["predecessor_binding_id"]
                current = str(predecessor) if predecessor is not None else None
        return heads[0]

    def _append_environment_host_binding_on_connection(self, connection: Any, *, binding_id: str, environment: EnvironmentSpec, member_id: str, host_path: str, predecessor_binding_id: str | None, actor: str, reason: str) -> bool:
        path = self._normalized_host_path(host_path)
        if not isinstance(binding_id, str) or not binding_id or len(binding_id) > 128:
            raise ConfigurationError("host binding identity is invalid")
        if member_id not in self._environment_member_ids(environment):
            raise ConfigurationError("host binding member is unknown")
        if predecessor_binding_id == binding_id:
            raise ConfigurationError("host binding cannot supersede itself")
        environment_id = environment.envelope.object_id
        existing = connection.execute("SELECT * FROM environment_host_bindings WHERE binding_id=?", (binding_id,)).fetchone()
        if existing is not None:
            expected = (environment_id, member_id, path, predecessor_binding_id)
            actual = (str(existing["environment_id"]), str(existing["member_id"]), str(existing["host_path"]), existing["predecessor_binding_id"])
            if actual != expected:
                raise ConfigurationError("immutable host binding ID collision")
            return False
        head = self._binding_head_on_connection(connection, environment_id=environment_id, member_id=member_id)
        current_head = str(head["binding_id"]) if head is not None else None
        if predecessor_binding_id != current_head:
            raise ConfigurationError("host binding predecessor is not the current member head")
        connection.execute(
            "INSERT INTO environment_host_bindings(binding_id,environment_id,member_id,host_path,predecessor_binding_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?)",
            (binding_id, environment_id, member_id, path, predecessor_binding_id, utc_now(), actor, reason),
        )
        digest = hashlib.sha256(canonical_json_bytes({"environment_id": environment_id, "member_id": member_id, "host_path": path, "predecessor_binding_id": predecessor_binding_id})).hexdigest()
        self._audit_append(connection, kind="environment_host_bindings", object_id=binding_id, digest=digest, source="HOST_BINDING", actor=actor, reason=reason)
        return True

    def append_environment_host_binding(self, *, binding_id: str, environment_id: str, member_id: str, host_path: str, predecessor_binding_id: str | None = None, actor: str, reason: str) -> None:
        # Validate all caller-controlled input before opening the write
        # transaction.  The environment is re-parsed inside the transaction.
        self._normalized_host_path(host_path)
        if predecessor_binding_id == binding_id:
            raise ConfigurationError("host binding cannot supersede itself")
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM environment_specs WHERE environment_id=?", (environment_id,)).fetchone()
            if row is None:
                raise ConfigurationError("host binding environment is unknown")
            environment = self._read_row(row, environment_id, EnvironmentSpec.from_object, id_column="environment_id")
            self._append_environment_host_binding_on_connection(
                connection, binding_id=binding_id, environment=environment,
                member_id=member_id, host_path=host_path,
                predecessor_binding_id=predecessor_binding_id, actor=actor,
                reason=reason,
            )

    def prepare_environment_saga(self, preview: Any, *, registry_path: str, policy_path: str, confirmation: str, actor: str, reason: str,
                                 authority_export: dict[str, Any] | None = None,
                                 authority_rederive: Callable[[Any], dict[str, Any]] | None = None) -> dict[str, Any]:
        """Reinspect and atomically append the prepared-only environment saga.

        This intentionally bypasses the normal per-row append helpers: one
        acceptance represents one composite fact and therefore produces exactly
        one redacted audit record, never an audit record per member/binding.
        """
        from .environment_preview import EnvironmentInspection, EnvironmentPreview, reinspect
        preview = EnvironmentPreview.from_object(preview.envelope if hasattr(preview, "envelope") else preview)
        # Confirmation is checked before inspection and again after BEGIN
        # IMMEDIATE.  A stale/wrong/missing value cannot allocate a database
        # row or consume any other controller state.
        if confirmation != preview.digest:
            raise ConfigurationError("environment confirmation must equal the preview payload SHA-256")
        # O1 (FC-PX-9): the plan must be what the controller itself builds from the inspection, its policy and the editable fields; checked before any checkout is opened.
        from .environment_preview import registry_facts_from_policy as _policy_facts, verify_preview_authority
        verify_preview_authority(preview, _policy_facts(policy_path)[1])
        prior = preview.envelope["payload"]["inspection"]
        current = reinspect(EnvironmentInspection.from_object(prior), registry_path=registry_path, policy_path=policy_path)
        if current.digest != prior["payload_sha256"]:
            raise ConfigurationError("environment preview facts changed; create a new preview")
        spec = EnvironmentSpec.from_object(preview.envelope["payload"]["environment_spec"])
        from .environment_preview import registry_facts_from_policy
        confirmed_policy = registry_facts_from_policy(policy_path)[1]
        p = current.envelope["payload"]
        saga_id = "saga-" + hashlib.sha256(canonical_json_bytes({"preview_id": preview.envelope["object_id"], "preview_digest": preview.digest})).hexdigest()[:48]
        saga_payload = {"preview": preview.envelope, "state": "PREPARED", "inspection_digest": current.digest,
                        "confirmation_digest": confirmation}
        if "check_catalog_digest" in confirmed_policy:
            saga_payload["check_catalog_digest"] = confirmed_policy["check_catalog_digest"]
        if authority_export is not None:
            saga_payload["authority_digest"] = authority_export["authority_digest"]
            saga_payload["check_catalog_digest"] = authority_export["controller"]["check_catalog_digest"]
        # A saga with no confirmed check catalog digest can never be queued (execute_environment_saga refuses it), so it is refused here, before
        # the write transaction opens: saga_payload is final at this point (the transaction re-checks the policy's digest is unchanged and never
        # edits the payload), so no spec, binding, saga, member or audit row can be written for it.
        if not isinstance(saga_payload.get("check_catalog_digest"), str):
            raise ConfigurationError(NO_CHECK_CATALOG_WORDS)
        saga_digest = hashlib.sha256(canonical_json_bytes(saga_payload)).hexdigest()
        if not isinstance(actor, str) or not actor or not isinstance(reason, str) or not reason:
            raise ConfigurationError("environment confirmation actor/reason is required")
        members = p["members"]
        spec_members = {item["member_id"]: item for item in spec.envelope.payload["repositories"]}
        if set(spec_members) != {item["member_id"] for item in members}:
            raise ConfigurationError("environment preview member identity is inconsistent")
        with self.db.transaction() as connection:
            if confirmation != preview.digest:
                raise ConfigurationError("environment confirmation must equal the preview payload SHA-256")
            if (authority_export is None) != (authority_rederive is None):
                raise ConfigurationError("environment authority confirmation is incomplete")
            if authority_rederive is not None:
                # No stored digest is authority.  Recreate it after obtaining
                # the SQLite write lock and require byte-for-byte canonical
                # equality before any ledger insert is considered.
                current_authority = authority_rederive(connection)
                if canonical_json_bytes(current_authority) != canonical_json_bytes(authority_export):
                    raise ConfigurationError("environment authority changed; create a new preview")
            # Re-read *after* BEGIN IMMEDIATE.  The preflight only improves
            # operator feedback; this is the authority check which closes the
            # inspection-to-write race.
            current = reinspect(EnvironmentInspection.from_object(prior), registry_path=registry_path, policy_path=policy_path)
            if current.digest != prior["payload_sha256"]:
                raise ConfigurationError("environment preview facts changed; create a new preview")
            current_policy = registry_facts_from_policy(policy_path)[1]
            if current_policy.get("check_catalog_digest") != confirmed_policy.get("check_catalog_digest"):
                raise ConfigurationError("environment check catalog changed; create a new preview and confirmation")
            verify_preview_authority(preview, current_policy)
            p = current.envelope["payload"]
            members = p["members"]
            spec_members = {item["member_id"]: item for item in spec.envelope.payload["repositories"]}
            if set(spec_members) != {item["member_id"] for item in members}:
                raise ConfigurationError("environment preview member identity is inconsistent")
            old_saga = connection.execute("SELECT * FROM environment_sagas WHERE saga_id=?", (saga_id,)).fetchone()
            if old_saga is not None:
                def recorded(*, matches: bool) -> EnvironmentPlanRecorded:
                    """R23-ENV-POLISH item 3: the same preview is already recorded; carry its ids (and its execution, once queued) for the plain words."""
                    queued = connection.execute("SELECT execution_id FROM environment_executions WHERE saga_id=? ORDER BY execution_id LIMIT 1", (saga_id,)).fetchone()
                    return EnvironmentPlanRecorded(saga_id=saga_id, execution_id=None if queued is None else str(queued["execution_id"]), matches=matches)
                expected_saga = (saga_digest, "1.0", canonical_json_bytes(saga_payload).decode("utf-8"), "PREPARED", spec.envelope.object_id, spec.digest, preview.envelope["object_id"], preview.digest, current.digest, confirmation, actor, reason)
                actual_saga = tuple(old_saga[key] for key in ("payload_sha256", "schema_version", "payload_json", "state", "environment_id", "spec_digest", "preview_id", "preview_digest", "inspection_digest", "confirmation_digest", "recorded_by", "reason"))
                if actual_saga != expected_saga:
                    # The same plan when the stored row names this preview and specification; it was confirmed another time (another
                    # actor or reason, or under other controller settings).  Any other difference is a stored record that disagrees.
                    same_plan = (old_saga["preview_id"], old_saga["preview_digest"], old_saga["environment_id"], old_saga["spec_digest"]) == (preview.envelope["object_id"], preview.digest, spec.envelope.object_id, spec.digest)
                    raise recorded(matches=same_plan)
                stored_spec = connection.execute("SELECT * FROM environment_specs WHERE environment_id=?", (spec.envelope.object_id,)).fetchone()
                if stored_spec is None or self._read_row(stored_spec, spec.envelope.object_id, EnvironmentSpec.from_object, id_column="environment_id").digest != spec.digest or stored_spec["source"] != "NATIVE":
                    raise recorded(matches=False)
                expected_members: dict[str, tuple[Any, ...]] = {}
                for member in members:
                    declared = spec_members[member["member_id"]]
                    if declared["repository_id"] != member["repository_id"] or declared["base_sha"] != member["base_sha"] or declared["ref_policy"]["ref"] != member["ref"] or member["dirty"]:
                        raise ConfigurationError("environment preview immutable repository facts changed")
                    binding_id = "binding-" + hashlib.sha256(canonical_json_bytes({"environment_id": spec.envelope.object_id, "member_id": member["member_id"], "path": member["path"], "device": member["device"], "inode": member["inode"], "base_sha": member["base_sha"], "ref": member["ref"]})).hexdigest()[:40]
                    binding = connection.execute("SELECT * FROM environment_host_bindings WHERE binding_id=?", (binding_id,)).fetchone()
                    if not self._same_environment_binding(binding, environment_id=spec.envelope.object_id, member_id=member["member_id"], host_path=member["path"]):
                        raise recorded(matches=False)
                    expected_members[member["member_id"]] = (binding_id, spec.envelope.object_id, spec.digest, member["repository_id"], member["path"], member["device"], member["inode"], member["ref"], member["base_sha"], member["head_sha"], 0, member["context_digest"], member["registry_digest"], p["policy"]["policy_digest"])
                stored_members = list(connection.execute("SELECT * FROM saga_members WHERE saga_id=? ORDER BY member_id", (saga_id,)))
                if len(stored_members) != len(expected_members) or {str(row["member_id"]) for row in stored_members} != set(expected_members):
                    raise recorded(matches=False)
                for row in stored_members:
                    if tuple(row[key] for key in ("binding_id", "environment_id", "spec_digest", "repository_id", "path", "device", "inode", "ref", "base_sha", "head_sha", "dirty", "context_digest", "registry_digest", "policy_digest")) != expected_members[str(row["member_id"])]:
                        raise recorded(matches=False)
                expected_audit = {"saga_id": saga_id, "environment_id": spec.envelope.object_id, "spec_digest": spec.digest, "member_count": len(expected_members), "preview_digest": preview.digest}
                audits = list(connection.execute("SELECT actor,reason,details_json FROM audit_events WHERE event_type='ENVIRONMENT_SAGA_PREPARED'"))
                matches = []
                for audit in audits:
                    try:
                        details = json.loads(str(audit["details_json"]))
                    except (TypeError, json.JSONDecodeError) as exc:
                        raise recorded(matches=False) from exc
                    if isinstance(details, dict) and details.get("saga_id") == saga_id:
                        matches.append(audit)
                if len(matches) != 1 or matches[0]["actor"] != actor or matches[0]["reason"] != reason or json.loads(str(matches[0]["details_json"])) != expected_audit:
                    raise recorded(matches=False)
                return {"status": "PREPARED", "saga_id": saga_id, "environment_id": spec.envelope.object_id, "spec_digest": spec.digest, "idempotent": True}
            # One confirmation per plan (UNIQUE(environment_id,spec_digest)): another preview of this plan is named, not left to the insert to fail.
            same_plan = connection.execute("SELECT saga_id FROM environment_sagas WHERE environment_id=? AND spec_digest=?", (spec.envelope.object_id, spec.digest)).fetchone()
            if same_plan is not None:
                queued = connection.execute("SELECT execution_id FROM environment_executions WHERE saga_id=? ORDER BY execution_id LIMIT 1", (same_plan["saga_id"],)).fetchone()
                raise EnvironmentPlanRecorded(saga_id=str(same_plan["saga_id"]), execution_id=None if queued is None else str(queued["execution_id"]), matches=True, other_draft=True)
            old_spec = connection.execute("SELECT * FROM environment_specs WHERE environment_id=?", (spec.envelope.object_id,)).fetchone()
            if old_spec is not None:
                stored = self._read_row(old_spec, spec.envelope.object_id, EnvironmentSpec.from_object, id_column="environment_id")
                if stored.digest != spec.digest or old_spec["source"] != "NATIVE":
                    raise ConfigurationError("immutable environment specification collision")
            else:
                connection.execute("INSERT INTO environment_specs(environment_id,payload_sha256,schema_version,payload_json,source,legacy_repository_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?)", (spec.envelope.object_id, spec.digest, spec.envelope.schema_version, self._body(spec), "NATIVE", None, utc_now(), actor, reason))
            member_rows: list[tuple[Any, ...]] = []
            for member in members:
                declared = spec_members[member["member_id"]]
                if declared["repository_id"] != member["repository_id"] or declared["base_sha"] != member["base_sha"] or declared["ref_policy"]["ref"] != member["ref"] or member["dirty"]:
                    raise ConfigurationError("environment preview immutable repository facts changed")
                binding_id = "binding-" + hashlib.sha256(canonical_json_bytes({"environment_id": spec.envelope.object_id, "member_id": member["member_id"], "path": member["path"], "device": member["device"], "inode": member["inode"], "base_sha": member["base_sha"], "ref": member["ref"]})).hexdigest()[:40]
                old_binding = connection.execute("SELECT * FROM environment_host_bindings WHERE binding_id=?", (binding_id,)).fetchone()
                if old_binding is None:
                    # A new native EnvironmentSpec must start a fresh binding
                    # chain; a pre-existing chain means identity collision.
                    head = self._binding_head_on_connection(connection, environment_id=spec.envelope.object_id, member_id=member["member_id"])
                    if head is not None:
                        raise ConfigurationError("environment host binding head collision")
                    connection.execute("INSERT INTO environment_host_bindings(binding_id,environment_id,member_id,host_path,predecessor_binding_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?)", (binding_id, spec.envelope.object_id, member["member_id"], member["path"], None, utc_now(), actor, reason))
                elif not self._same_environment_binding(old_binding, environment_id=spec.envelope.object_id, member_id=member["member_id"], host_path=member["path"]):
                    raise ConfigurationError("immutable environment host binding collision")
                member_rows.append((saga_id, member["member_id"], binding_id, spec.envelope.object_id, spec.digest, member["repository_id"], member["path"], member["device"], member["inode"], member["ref"], member["base_sha"], member["head_sha"], 0, member["context_digest"], member["registry_digest"], p["policy"]["policy_digest"]))
            connection.execute("INSERT INTO environment_sagas(saga_id,payload_sha256,schema_version,payload_json,state,environment_id,spec_digest,preview_id,preview_digest,inspection_digest,confirmation_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (saga_id, saga_digest, "1.0", canonical_json_bytes(saga_payload).decode("utf-8"), "PREPARED", spec.envelope.object_id, spec.digest, preview.envelope["object_id"], preview.digest, current.digest, confirmation, utc_now(), actor, reason))
            connection.executemany("INSERT INTO saga_members(saga_id,member_id,binding_id,environment_id,spec_digest,repository_id,path,device,inode,ref,base_sha,head_sha,dirty,context_digest,registry_digest,policy_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", member_rows)
            self._audit(connection, actor=actor, event_type="ENVIRONMENT_SAGA_PREPARED", reason=reason, controller_version=self.controller_version, policy_version=self.policy_version, details={"saga_id": saga_id, "environment_id": spec.envelope.object_id, "spec_digest": spec.digest, "member_count": len(member_rows), "preview_digest": preview.digest})
        return {"status": "PREPARED", "saga_id": saga_id, "environment_id": spec.envelope.object_id, "spec_digest": spec.digest, "idempotent": False}

    def execute_environment_saga(self, saga_id: str, *, policy_body: dict[str, Any], actor: str, reason: str) -> dict[str, Any]:
        """Materialize one prepared saga as immutable queued-only evidence.

        This path deliberately contains no capability, runtime, Git, remote or
        service operation.  Missing facts are durable blockers, never probes.
        """
        if not isinstance(saga_id, str) or not saga_id or not actor or not reason:
            raise ConfigurationError("environment execution identity/actor/reason is required")
        # A retry is never allowed to treat a damaged earlier composite as a
        # successful idempotent result.  Replay is read-only and completes
        # before this BEGIN IMMEDIATE creates (or returns) anything.
        self.replay_contract_ledger()
        with self.db.transaction() as c:
            saga = c.execute("SELECT * FROM environment_sagas WHERE saga_id=?", (saga_id,)).fetchone()
            if saga is None: raise ConfigurationError("environment saga is unknown")
            try:
                saga_body = json.loads(str(saga["payload_json"])); preview = saga_body["preview"]
                spec = EnvironmentSpec.from_object(preview["payload"]["environment_spec"])
            except (TypeError, KeyError, json.JSONDecodeError, ConfigurationError) as exc:
                raise ConfigurationError("environment saga is malformed") from exc
            # A saga with no confirmed catalog digest can never be queued, whatever the catalog holds now, so that is said first (R49 item 2a).
            if not isinstance(saga_body.get("check_catalog_digest"), str):
                raise ConfigurationError("environment saga lacks confirmed check catalog; create a new preview and confirmation")
            checks = sorted({check for node in spec.envelope.payload["nodes"] for check in node["checks"]})
            # Each spec check <member>/<name> is the catalog check <that member's repository id>/<name> and must bind to that repository (P8-04 14.6, R7-3).
            catalog_digest, catalog = resolve_node_checks(policy_body, checks, {item["member_id"]: item["repository_id"] for item in spec.envelope.payload["repositories"]})
            if saga_body["check_catalog_digest"] != catalog_digest:
                raise ConfigurationError("environment check catalog changed; create a new preview and confirmation")
            execution_id = "execution-" + hashlib.sha256(canonical_json_bytes({"saga_id": saga_id, "saga_digest": saga["payload_sha256"]})).hexdigest()[:48]
            payload = {"schema_version":"1.0", "execution_id":execution_id, "saga_id":saga_id, "saga_digest":saga["payload_sha256"], "environment_id":saga["environment_id"], "spec_digest":saga["spec_digest"], "preview_id":saga["preview_id"], "preview_digest":saga["preview_digest"], "confirmation_digest":saga["confirmation_digest"], "policy_digest":spec.envelope.payload["policy"]["policy_digest"], "check_catalog_digest":catalog_digest, "check_catalog":catalog}
            digest, encoded = hashlib.sha256(canonical_json_bytes(payload)).hexdigest(), canonical_json_bytes(payload).decode()
            old = c.execute("SELECT * FROM environment_executions WHERE saga_id=?", (saga_id,)).fetchone()
            if old is not None:
                expected = (digest, encoded, saga["payload_sha256"], saga["environment_id"], saga["spec_digest"], saga["preview_id"], saga["preview_digest"], saga["confirmation_digest"], spec.envelope.payload["policy"]["policy_digest"], catalog_digest, actor, reason)
                actual = tuple(old[key] for key in ("payload_sha256","payload_json","saga_digest","environment_id","spec_digest","preview_id","preview_digest","confirmation_digest","policy_digest","check_catalog_digest","recorded_by","reason"))
                if actual != expected: raise ConfigurationError("immutable environment execution collision")
                self._validate_execution_composite(c, old, spec, actor, reason)
                return {"status":"STARTED","execution_id":execution_id,"queued_nodes":sum(1 for row in c.execute("SELECT task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,)) if row["task_id"] is not None),"idempotent":True}
            c.execute("INSERT INTO environment_executions(execution_id,payload_sha256,schema_version,payload_json,saga_id,saga_digest,environment_id,spec_digest,preview_id,preview_digest,confirmation_digest,policy_digest,check_catalog_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (execution_id,digest,"1.0",encoded,saga_id,saga["payload_sha256"],saga["environment_id"],saga["spec_digest"],saga["preview_id"],saga["preview_digest"],saga["confirmation_digest"],spec.envelope.payload["policy"]["policy_digest"],catalog_digest,utc_now(),actor,reason))
            previous_id: str | None = None; previous_digest: str | None = None
            def append_event(event_type: str, node_id: str | None = None, task_id: str | None = None, *, blocker: str | None = None) -> None:
                nonlocal previous_id, previous_digest
                event_id = "environment-event-" + hashlib.sha256(canonical_json_bytes({"execution_id":execution_id,"event_type":event_type,"node_id":node_id,"predecessor":previous_id})).hexdigest()[:40]
                body = {"event_id":event_id,"execution_id":execution_id,"event_type":event_type,"node_id":node_id,"task_id":task_id,"attempt_id":None,"artifact_evidence_digest":None,"blocker":blocker,"predecessor_event_id":previous_id,"predecessor_event_digest":previous_digest}
                event_digest = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
                c.execute("INSERT INTO environment_execution_events(event_id,execution_id,payload_sha256,payload_json,event_type,node_id,task_id,attempt_id,artifact_evidence_digest,predecessor_event_id,predecessor_event_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (event_id,execution_id,event_digest,canonical_json_bytes(body).decode(),event_type,node_id,task_id,None,None,previous_id,previous_digest,utc_now(),actor,reason))
                previous_id, previous_digest = event_id, event_digest
            append_event("STARTED")
            repositories = {item["member_id"]: item for item in spec.envelope.payload["repositories"]}; queued = 0
            for node in sorted(spec.envelope.payload["nodes"], key=lambda item: (item["order"], item["node_id"])):
                repo = repositories.get(node["member_id"]) if node["kind"] == "repository" else None
                ready = bool(repo and node["scopes"] and node["checks"] and node["outputs"] and spec.envelope.payload["acceptance_criteria"])
                task_id = brief_id = plan_id = objective_plan_id = None
                stripped_scopes = [item.removeprefix(str(node["member_id"]) + "/") for item in node["scopes"]]
                stripped_checks = [item.removeprefix(str(node["member_id"]) + "/") for item in node["checks"]]
                if ready and repo is not None:
                    seed = hashlib.sha256(canonical_json_bytes({"execution_id":execution_id,"node_id":node["node_id"]})).hexdigest()[:40]
                    task_id, brief_id, plan_id, objective_plan_id = "environment-task-"+seed, "environment-brief-"+seed, "environment-plan-"+seed, "environment-objective-"+seed
                    now = utc_now()
                    brief = {"schema_version":"1.0","brief_id":brief_id,"title":"Environment node "+node["node_id"],"goal":"Implement EnvironmentSpec repository node "+node["node_id"],"acceptance_criteria":spec.envelope.payload["acceptance_criteria"],"non_goals":["dispatch, runtime activation, publication, and remote writes"],"context_sources":["environment-spec"],"documentation_references":[],"asset_references":[],"open_questions":[],"submitter_identity":"environment-execution-v1","created_at":now,"repository_id":repo["repository_id"],"requested_write_scope":stripped_scopes,"requested_checks":stripped_checks}
                    brief_digest = hashlib.sha256(canonical_json_bytes(brief)).hexdigest()
                    outputs = [{"artifact_id":item,"media_type":"application/octet-stream","description":"Environment node output"} for item in node["outputs"]]
                    # Cross-repository edges remain only in the immutable
                    # EnvironmentSpec node projection; this one-node PlanSpec
                    # must not receive foreign node/task dependencies.
                    plan = {"schema_version":"1.0","planner_identity":"environment-execution-v1","brief_digest":brief_digest,"repository_id":repo["repository_id"],"nodes":[{"node_id":node["node_id"],"task_type":"implementation","title":"Environment node "+node["node_id"],"objective":"Implement EnvironmentSpec repository node "+node["node_id"],"dependencies":[],"read_scope":stripped_scopes,"write_scope":stripped_scopes,"required_tools":["acp"],"model_role":"implementation","minimum_context":1,"slots":1,"checks":stripped_checks,"required_inputs":node["inputs"] or ["brief"],"outputs":outputs}]}
                    plan_digest = hashlib.sha256(canonical_json_bytes(plan)).hexdigest()
                    c.execute("INSERT INTO task_briefs(brief_id,schema_version,repository_id,canonical_json,digest,submitter_identity,created_at) VALUES(?,?,?,?,?,?,?)", (brief_id,"1.0",repo["repository_id"],canonical_json_bytes(brief).decode(),brief_digest,"environment-execution-v1",now))
                    c.execute("INSERT INTO plan_specs(plan_spec_id,schema_version,brief_digest,repository_id,planner_identity,canonical_json,digest,created_at) VALUES(?,?,?,?,?,?,?,?)", (plan_id,"1.0",brief_digest,repo["repository_id"],"environment-execution-v1",canonical_json_bytes(plan).decode(),plan_digest,now))
                    c.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,created_at,updated_at,brief_id,brief_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (task_id,repo["repository_id"],"QUEUED","Environment node "+node["node_id"],100,spec.envelope.payload["risk"],"none",canonical_json_bytes(stripped_scopes).decode(),canonical_json_bytes(stripped_checks).decode(),2,now,now,brief_id,brief_digest)); queued += 1
                    context_id = "environment-context-" + seed; context = {"execution_id":execution_id,"node_id":node["node_id"],"repository_id":repo["repository_id"],"ref":repo["ref_policy"]["ref"],"base_sha":repo["base_sha"],"inputs":node["inputs"],"outputs":node["outputs"]}; context_digest = hashlib.sha256(canonical_json_bytes(context)).hexdigest()
                    c.execute("INSERT INTO repository_contexts(context_id,schema_version,repository_id,base_sha,digest,summary_json,created_at,stale_after,valid) VALUES(?,?,?,?,?,?,?,?,?)", (context_id,"1.0",repo["repository_id"],repo["base_sha"],context_digest,canonical_json_bytes(context).decode(),now,"9999-12-31T23:59:59+00:00",1))
                    c.execute("INSERT INTO objective_plans(plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,context_digest,planner_identity,status,created_at,plan_spec_id,plan_spec_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (objective_plan_id,"1.0",brief_id,brief_digest,repo["repository_id"],context_id,context_digest,"environment-execution-v1","ACTIVE",now,plan_id,plan_digest))
                    c.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,assigned_capability_id,status,task_type,title,read_scope_json,required_inputs_json,outputs_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (objective_plan_id,node["node_id"],task_id,node["order"],"[]",canonical_json_bytes({"repository_id":repo["repository_id"],"model_role":"implementation","required_tools":["acp"],"minimum_context":1,"risk_class":spec.envelope.payload["risk"],"slots":1,"minimum_tier":"basic"}).decode(),None,"QUEUED","implementation","Environment node "+node["node_id"],canonical_json_bytes(stripped_scopes).decode(),canonical_json_bytes(node["inputs"] or ["brief"]).decode(),canonical_json_bytes(outputs).decode()))
                body = {"execution_id":execution_id,"node":node,"node_digest":hashlib.sha256(canonical_json_bytes(node)).hexdigest(),"repository_id":None if repo is None else repo["repository_id"],"ref":None if repo is None else repo["ref_policy"]["ref"],"base_sha":None if repo is None else repo["base_sha"],"brief_id":brief_id,"plan_spec_id":plan_id,"plan_id":objective_plan_id,"task_id":task_id}
                row_digest = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
                c.execute("INSERT INTO environment_execution_nodes(execution_id,node_id,payload_sha256,payload_json,node_digest,node_kind,member_id,repository_id,ref,base_sha,scopes_digest,checks_digest,dependencies_digest,inputs_digest,outputs_digest,brief_id,plan_spec_id,plan_id,task_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (execution_id,node["node_id"],row_digest,canonical_json_bytes(body).decode(),body["node_digest"],node["kind"],node["member_id"],body["repository_id"],body["ref"],body["base_sha"],hashlib.sha256(canonical_json_bytes(node["scopes"])).hexdigest(),hashlib.sha256(canonical_json_bytes(node["checks"])).hexdigest(),hashlib.sha256(canonical_json_bytes(node["depends_on"])).hexdigest(),hashlib.sha256(canonical_json_bytes(node["inputs"])).hexdigest(),hashlib.sha256(canonical_json_bytes(node["outputs"])).hexdigest(),brief_id,plan_id,objective_plan_id,task_id))
                if not ready: append_event("NODE_BLOCKED", node["node_id"], blocker="UNSATISFIED_PRECONDITION" if node["kind"] == "repository" else "NON_EXECUTABLE_NODE_KIND")
            self._audit(c,actor=actor,event_type="ENVIRONMENT_EXECUTION_STARTED",reason=reason,controller_version=self.controller_version,policy_version=self.policy_version,details={"execution_id":execution_id,"saga_id":saga_id,"queued_nodes":queued,"check_catalog_digest":catalog_digest})
            return {"status":"STARTED","execution_id":execution_id,"queued_nodes":queued,"idempotent":False}

    def _validate_execution_composite(self, connection: Any, execution: Any, spec: EnvironmentSpec, actor: str | None = None, reason: str | None = None) -> None:
        """Read-only full-composite validation for an execution ledger root."""
        try:
            payload = json.loads(str(execution["payload_json"]))
        except (TypeError, json.JSONDecodeError) as exc:
            raise ConfigurationError("environment execution payload is malformed") from exc
        fields = ("execution_id","saga_id","saga_digest","environment_id","spec_digest","preview_id","preview_digest","confirmation_digest","policy_digest","check_catalog_digest")
        if (not isinstance(payload, dict) or payload.get("schema_version") != "1.0" or
                any(payload.get(key) != execution[key] for key in fields) or
                hashlib.sha256(canonical_json_bytes(payload)).hexdigest() != execution["payload_sha256"]):
            raise ConfigurationError("environment execution projection is inconsistent")
        if payload.get("policy_digest") != spec.envelope.payload["policy"]["policy_digest"] or not isinstance(payload.get("check_catalog"), list):
            raise ConfigurationError("environment execution authority snapshot is inconsistent")
        catalog_entries: dict[str, list[str]] = {}
        expected_catalog_ids = sorted({check for node in spec.envelope.payload["nodes"] for check in node["checks"]})
        try:
            for item in payload["check_catalog"]:
                if (not isinstance(item, dict) or set(item) != {"check_id", "argv", "command_digest"}
                        or not isinstance(item["check_id"], str) or item["check_id"] in catalog_entries
                        or not isinstance(item["argv"], list) or not item["argv"]
                        or any(not isinstance(part, str) or not part for part in item["argv"])
                        or item["command_digest"] != hashlib.sha256(canonical_json_bytes(item["argv"])).hexdigest()):
                    raise ValueError
                catalog_entries[item["check_id"]] = item["argv"]
        except (KeyError, TypeError, ValueError):
            raise ConfigurationError("environment execution check catalog snapshot is inconsistent") from None
        if sorted(catalog_entries) != expected_catalog_ids:
            raise ConfigurationError("environment execution check catalog snapshot is inconsistent")
        expected_nodes = {item["node_id"]: item for item in spec.envelope.payload["nodes"]}
        rows = list(connection.execute("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution["execution_id"],)))
        if len(rows) != len(expected_nodes) or {row["node_id"] for row in rows} != set(expected_nodes):
            raise ConfigurationError("environment execution node cardinality is inconsistent")
        blocked_expected: set[str] = set()
        for row in rows:
            node = expected_nodes[str(row["node_id"])]
            try: body = json.loads(str(row["payload_json"]))
            except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("environment execution node payload is malformed") from exc
            repo = next((item for item in spec.envelope.payload["repositories"] if item["member_id"] == node["member_id"]), None) if node["kind"] == "repository" else None
            ready = bool(repo and node["scopes"] and node["checks"] and node["outputs"] and spec.envelope.payload["acceptance_criteria"])
            if (hashlib.sha256(canonical_json_bytes(body)).hexdigest() != row["payload_sha256"] or body.get("execution_id") != execution["execution_id"] or body.get("node") != node or body.get("node_digest") != row["node_digest"] or row["node_digest"] != hashlib.sha256(canonical_json_bytes(node)).hexdigest() or row["node_kind"] != node["kind"] or row["member_id"] != node["member_id"] or row["repository_id"] != (None if repo is None else repo["repository_id"]) or row["ref"] != (None if repo is None else repo["ref_policy"]["ref"]) or row["base_sha"] != (None if repo is None else repo["base_sha"]) or body.get("repository_id") != row["repository_id"] or body.get("ref") != row["ref"] or body.get("base_sha") != row["base_sha"] or row["scopes_digest"] != hashlib.sha256(canonical_json_bytes(node["scopes"])).hexdigest() or row["checks_digest"] != hashlib.sha256(canonical_json_bytes(node["checks"])).hexdigest() or row["dependencies_digest"] != hashlib.sha256(canonical_json_bytes(node["depends_on"])).hexdigest() or row["inputs_digest"] != hashlib.sha256(canonical_json_bytes(node["inputs"])).hexdigest() or row["outputs_digest"] != hashlib.sha256(canonical_json_bytes(node["outputs"])).hexdigest()):
                raise ConfigurationError("environment execution node projection is inconsistent")
            if ready:
                if any(row[key] is None for key in ("repository_id","ref","base_sha","brief_id","plan_spec_id","plan_id","task_id")) or body.get("task_id") != row["task_id"] or body.get("plan_id") != row["plan_id"]:
                    raise ConfigurationError("environment repository task projection is inconsistent")
                brief = connection.execute("SELECT * FROM task_briefs WHERE brief_id=?", (row["brief_id"],)).fetchone()
                plan = connection.execute("SELECT * FROM plan_specs WHERE plan_spec_id=?", (row["plan_spec_id"],)).fetchone()
                task = connection.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
                objective = connection.execute("SELECT * FROM objective_plans WHERE plan_id=?", (row["plan_id"],)).fetchone()
                plan_node = connection.execute("SELECT * FROM plan_nodes WHERE plan_id=? AND node_id=? AND task_id=?", (row["plan_id"], row["node_id"], row["task_id"])).fetchone()
                if brief is None or plan is None or task is None or objective is None or plan_node is None:
                    raise ConfigurationError("environment repository task projection is inconsistent")
                try:
                    brief_body, plan_body = json.loads(str(brief["canonical_json"])), json.loads(str(plan["canonical_json"]))
                except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("environment repository canonical object is malformed") from exc
                stripped_scopes = [item.removeprefix(str(node["member_id"]) + "/") for item in node["scopes"]]
                stripped_checks = [item.removeprefix(str(node["member_id"]) + "/") for item in node["checks"]]
                context = connection.execute("SELECT * FROM repository_contexts WHERE context_id=?", (objective["context_id"],)).fetchone()
                requirement = {"repository_id":row["repository_id"],"model_role":"implementation","required_tools":["acp"],"minimum_context":1,"risk_class":spec.envelope.payload["risk"],"slots":1,"minimum_tier":"basic"}
                has_binding = connection.execute("SELECT 1 FROM environment_attempt_bindings WHERE execution_id=? AND node_id=? AND task_id=?", (execution["execution_id"], row["node_id"], row["task_id"])).fetchone() is not None
                cancellations = list(connection.execute(
                    "SELECT attempt_id FROM environment_execution_events WHERE execution_id=? AND node_id=? AND task_id=? AND event_type='CANCELED'",
                    (execution["execution_id"], row["node_id"], row["task_id"]),
                ))
                cancellation_is_exact = (
                    task["state"] == "CANCELED" and len(cancellations) == 1
                    and ((has_binding and cancellations[0]["attempt_id"] is not None)
                         or (not has_binding and cancellations[0]["attempt_id"] is None))
                )
                # A binding is immutable while its task continues through the
                # controller-owned result, documentation, integration, and
                # terminal gates.  Restricting replay to dispatch-only states
                # would make a successful result unrecoverable after restart.
                bound_states = {"LEASED", "RUNNING", "RESULT_PENDING", "VERIFYING_CODE", "CODE_VALID",
                                "DOC_IMPACT_CHECK", "DOCUMENTING", "VERIFYING_DOCS", "READY_FOR_INTEGRATION",
                                "INTEGRATING", "ACCEPTED", "HUMAN_APPROVAL_REQUIRED", "READY_FOR_MANUAL_PUBLICATION", "REWORK",
                                "BLOCKED", "POLICY_BLOCKED", "STALLED"}
                if hashlib.sha256(canonical_json_bytes(brief_body)).hexdigest() != brief["digest"] or hashlib.sha256(canonical_json_bytes(plan_body)).hexdigest() != plan["digest"] or brief_body.get("requested_write_scope") != stripped_scopes or brief_body.get("requested_checks") != stripped_checks or brief_body.get("acceptance_criteria") != spec.envelope.payload["acceptance_criteria"] or plan_body.get("brief_digest") != brief["digest"] or plan_body.get("repository_id") != row["repository_id"] or plan_body.get("nodes", [{}])[0].get("read_scope") != stripped_scopes or (task["state"] != "QUEUED" and not (has_binding and task["state"] in bound_states) and not cancellation_is_exact) or task["attempt_limit"] != 2 or task["risk_class"] != spec.envelope.payload["risk"] or json.loads(str(task["allowed_write_scope_json"])) != stripped_scopes or json.loads(str(task["required_checks_json"])) != stripped_checks or task["brief_id"] != row["brief_id"] or task["brief_digest"] != brief["digest"] or plan["brief_digest"] != brief["digest"] or plan["repository_id"] != row["repository_id"] or objective["plan_spec_id"] != row["plan_spec_id"] or objective["brief_id"] != row["brief_id"] or objective["brief_digest"] != brief["digest"] or objective["repository_id"] != row["repository_id"] or objective["status"] != "ACTIVE" or context is None or context["repository_id"] != row["repository_id"] or context["base_sha"] != row["base_sha"] or objective["context_digest"] != context["digest"] or plan_node["position"] != node["order"] or plan_node["status"] != "QUEUED" or plan_node["task_type"] != "implementation" or plan_node["title"] != "Environment node " + node["node_id"] or plan_node["assigned_capability_id"] is not None or json.loads(str(plan_node["dependencies_json"])) != [] or normalize_requirement_tier(json.loads(str(plan_node["capability_requirement_json"]))) != requirement or json.loads(str(plan_node["read_scope_json"])) != stripped_scopes or json.loads(str(plan_node["required_inputs_json"])) != (node["inputs"] or ["brief"]) or json.loads(str(plan_node["outputs_json"])) != plan_body["nodes"][0]["outputs"]:
                    raise ConfigurationError("environment repository task projection is inconsistent")
            else:
                blocked_expected.add(str(row["node_id"]))
                if any(row[key] is not None for key in ("repository_id","ref","base_sha","brief_id","plan_spec_id","plan_id","task_id")):
                    raise ConfigurationError("environment non-executable node projection is inconsistent")
        events = list(connection.execute("SELECT * FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id", (execution["execution_id"],)))
        if not events or events[0]["event_type"] != "STARTED" or events[0]["predecessor_event_id"] is not None:
            raise ConfigurationError("environment execution event chain is inconsistent")
        previous: Any = None; blocked_seen: set[str] = set()
        for event in events:
            try: body = json.loads(str(event["payload_json"]))
            except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("environment execution event payload is malformed") from exc
            expected_body = {"event_id":event["event_id"],"execution_id":event["execution_id"],"event_type":event["event_type"],"node_id":event["node_id"],"task_id":event["task_id"],"attempt_id":event["attempt_id"],"artifact_evidence_digest":event["artifact_evidence_digest"],"blocker":body.get("blocker"),"predecessor_event_id":event["predecessor_event_id"],"predecessor_event_digest":event["predecessor_event_digest"]}
            if event["event_type"] == "CANCELED" and event["node_id"] is not None and isinstance(body, dict) and "cancel_scope" in body:
                # ECO-D-238: a part cancel carries "cancel_scope": "PART" and, for a dependent, the canceled part it waited on.
                expected_body["cancel_scope"] = "PART"
                cause = body.get("canceled_because_of")
                if "canceled_because_of" in body:
                    if not isinstance(cause, str) or cause == event["node_id"] or cause not in {str(item["node_id"]) for item in rows}:
                        raise ConfigurationError("environment execution event projection is inconsistent")
                    expected_body["canceled_because_of"] = cause
            if body != expected_body or hashlib.sha256(canonical_json_bytes(body)).hexdigest() != event["payload_sha256"]:
                raise ConfigurationError("environment execution event projection is inconsistent")
            if previous is not None and (event["predecessor_event_id"], event["predecessor_event_digest"]) != (previous["event_id"], previous["payload_sha256"]):
                raise ConfigurationError("environment execution event chain is inconsistent")
            if event["event_type"] == "NODE_BLOCKED":
                if event["node_id"] not in blocked_expected or event["node_id"] in blocked_seen or body.get("blocker") not in {"UNSATISFIED_PRECONDITION","NON_EXECUTABLE_NODE_KIND"}:
                    raise ConfigurationError("environment execution blocker projection is inconsistent")
                blocked_seen.add(str(event["node_id"]))
            previous = event
        if blocked_seen != blocked_expected:
            raise ConfigurationError("environment execution blocker cardinality is inconsistent")
        bindings = list(connection.execute("SELECT * FROM environment_attempt_bindings WHERE execution_id=?", (execution["execution_id"],)))
        # Slice 6 has one node-wide repair budget, not one budget per failed
        # attempt.  Reconstruct the sequence from the append-only chain so a
        # coherent re-digest cannot turn a repair into generic retry space.
        for node_row in rows:
            if node_row["node_kind"] != "repository" or node_row["task_id"] is None:
                continue
            node_bindings = [item for item in bindings if item["node_id"] == node_row["node_id"] and item["task_id"] == node_row["task_id"]]
            node_bounds = [event for event in events if event["event_type"] == "ATTEMPT_BOUND" and event["node_id"] == node_row["node_id"] and event["task_id"] == node_row["task_id"]]
            grants = [event for event in events if event["event_type"] == "REPAIR_GRANTED" and event["node_id"] == node_row["node_id"] and event["task_id"] == node_row["task_id"]]
            exhausted = [event for event in events if event["event_type"] == "REPAIR_EXHAUSTED" and event["node_id"] == node_row["node_id"] and event["task_id"] == node_row["task_id"]]
            success_events = [event for event in events if event["event_type"] in {"NODE_VERIFIED_NO_CHANGE", "NODE_VERIFIED_CHANGED", "REVIEW_PASSED"}
                              and event["node_id"] == node_row["node_id"] and event["task_id"] == node_row["task_id"]]
            if len(node_bindings) > 2 or len(node_bounds) > 2 or len(grants) > 1 or len(exhausted) > 1 or len(node_bindings) != len(node_bounds):
                raise ConfigurationError("environment repair cardinality is inconsistent")
            if not grants:
                if len(node_bindings) > 1 or exhausted:
                    raise ConfigurationError("environment replacement lacks its unique repair grant")
                continue
            grant = grants[0]
            if (grant["attempt_id"] is None or grant["artifact_evidence_digest"] is None
                    or not any(item["attempt_id"] == grant["attempt_id"] for item in node_bindings)):
                raise ConfigurationError("environment repair grant is not bound to failed immutable evidence")
            replacements = [item for item in node_bindings if item["attempt_id"] != grant["attempt_id"]]
            if len(replacements) > 1:
                raise ConfigurationError("environment repair created more than one replacement")
            if replacements:
                replacement = replacements[0]
                bound = next((event for event in node_bounds if event["attempt_id"] == replacement["attempt_id"]), None)
                if bound is None or int(bound["sequence_id"]) <= int(grant["sequence_id"]):
                    raise ConfigurationError("environment replacement was not bound after its repair grant")
                attempt = connection.execute("SELECT task_packet_json,status FROM attempts WHERE attempt_id=?", (replacement["attempt_id"],)).fetchone()
                try:
                    packet = json.loads(str(attempt["task_packet_json"])) if attempt is not None else None
                    feedback = packet.get("environment_repair_feedback") if isinstance(packet, dict) else None
                except (TypeError, json.JSONDecodeError):
                    feedback = None
                if feedback != {"prior_attempt_id": grant["attempt_id"], "evidence_digest": grant["artifact_evidence_digest"]}:
                    raise ConfigurationError("environment replacement packet repair feedback is inconsistent")
            if exhausted:
                exhaustion = exhausted[0]
                if (not replacements or exhaustion["attempt_id"] != replacements[0]["attempt_id"]
                        or int(exhaustion["sequence_id"]) <= int(grant["sequence_id"])):
                    raise ConfigurationError("environment repair exhaustion is not bound to its replacement")
                task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (node_row["task_id"],)).fetchone()
                if task is None or task["state"] != "HUMAN_APPROVAL_REQUIRED":
                    raise ConfigurationError("environment repair exhaustion lacks human-stop task state")
                if success_events:
                    raise ConfigurationError("environment repair exhaustion conflicts with terminal success evidence")
            elif success_events:
                # A repair grant records a failed attempt.  Any later success
                # must be owned by its one post-grant replacement, never by
                # the grant attempt itself.
                if not replacements or any(event["attempt_id"] != replacements[0]["attempt_id"] for event in success_events):
                    raise ConfigurationError("environment repair success is not bound to its replacement")
        for binding in bindings:
            try: binding_payload = json.loads(str(binding["payload_json"]))
            except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("environment attempt binding payload is malformed") from exc
            attempt = connection.execute("SELECT * FROM attempts WHERE attempt_id=?", (binding["attempt_id"],)).fetchone()
            try: executor_identity = json.loads(str(binding["executor_identity_json"]))
            except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("environment executor identity is malformed") from exc
            node_projection = connection.execute("SELECT * FROM environment_execution_nodes WHERE execution_id=? AND node_id=? AND task_id=?", (binding["execution_id"], binding["node_id"], binding["task_id"])).fetchone()
            qualification = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (binding["qualification_id"], binding["qualification_digest"])).fetchone()
            activation = connection.execute("SELECT * FROM fleet_activation_events WHERE fleet_id=? AND event_id=? AND payload_sha256=?", (binding["fleet_id"], binding["activation_event_id"], binding["activation_event_digest"])).fetchone()
            strict_packet = attempt is not None and attempt["status"] != "CREATED"
            try:
                packet = json.loads(str(attempt["task_packet_json"])) if attempt is not None else None
                if strict_packet:
                    validate_task_packet(packet)
                    packet_digest = hashlib.sha256(canonical_json_bytes(packet)).hexdigest()
                    packet_context = packet["environment_context"]
                else:
                    packet_digest = binding["task_packet_digest"]
                    packet_context = {key: binding[key] for key in ("execution_id","saga_id","environment_id","spec_digest","node_id","member_id","repository_id","ref","base_sha")}
            except Exception:
                packet = packet_context = None
                packet_digest = None
            runtime = connection.execute("SELECT * FROM runtime_runs WHERE attempt_id=? AND dispatch_id=? AND runtime_kind='omp-acp'", (binding["attempt_id"], attempt["dispatch_id"] if attempt is not None else None)).fetchone()
            try:
                node_body = json.loads(str(node_projection["payload_json"]))["node"] if node_projection is not None else None
                expected_required_checks = [shlex.join(catalog_entries[check_id]) for check_id in node_body["checks"]]
                predecessor_rows = {str(item["node_id"]): item for item in rows}
                dependency_evidence: list[str] = []
                for predecessor_id in node_body["depends_on"]:
                    predecessor = predecessor_rows.get(predecessor_id)
                    if predecessor is None or predecessor["node_kind"] != "repository" or predecessor["task_id"] is None:
                        raise KeyError("predecessor")
                    predecessor_events = [event for event in events if event["node_id"] == predecessor_id and event["task_id"] == predecessor["task_id"]]
                    verified = [event for event in predecessor_events if event["event_type"] == "NODE_VERIFIED_NO_CHANGE" and event["attempt_id"] is not None]
                    conflicting = [event for event in predecessor_events if event["event_type"] in {
                        "REPAIR_EXHAUSTED", "NODE_VERIFIED_CHANGED", "REVIEW_PASSED", "HUMAN_APPROVAL_REQUIRED",
                    }]
                    predecessor_task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (predecessor["task_id"],)).fetchone()
                    if len(verified) != 1 or conflicting or predecessor_task is None or predecessor_task["state"] != "ACCEPTED":
                        raise KeyError("predecessor verification")
                    reference = {"execution_id": str(execution["execution_id"]), "node_id": predecessor_id,
                                 "task_id": str(predecessor["task_id"]), "attempt_id": str(verified[0]["attempt_id"]),
                                 "event_id": str(verified[0]["event_id"]), "event_payload_sha256": str(verified[0]["payload_sha256"])}
                    dependency_evidence.append(hashlib.sha256(canonical_json_bytes(reference)).hexdigest())
                dependency_digest = (None if not dependency_evidence
                                     else hashlib.sha256(canonical_json_bytes(dependency_evidence)).hexdigest())
                bound_events = [event for event in events if event["event_type"] == "ATTEMPT_BOUND" and event["attempt_id"] == binding["attempt_id"] and event["node_id"] == binding["node_id"] and event["task_id"] == binding["task_id"]]
                release_events = [event for event in events if len(bound_events) == 1 and event["event_id"] == bound_events[0]["predecessor_event_id"] and event["payload_sha256"] == bound_events[0]["predecessor_event_digest"] and event["event_type"] == "NODE_RELEASED" and event["node_id"] == binding["node_id"] and event["task_id"] == binding["task_id"] and event["attempt_id"] is None and event["artifact_evidence_digest"] == dependency_digest]
                expected_context = {
                    "execution_id": str(execution["execution_id"]), "saga_id": str(execution["saga_id"]),
                    "environment_id": str(execution["environment_id"]), "spec_digest": str(execution["spec_digest"]),
                    "preview_id": str(execution["preview_id"]), "preview_digest": str(execution["preview_digest"]),
                    "confirmation_digest": str(execution["confirmation_digest"]), "node_id": str(node_projection["node_id"]),
                    "node_digest": str(node_projection["node_digest"]), "member_id": str(node_projection["member_id"]),
                    "repository_id": str(node_projection["repository_id"]), "ref": str(node_projection["ref"]),
                    "base_sha": str(node_projection["base_sha"]), "dependency_evidence": dependency_evidence,
                    "declared_inputs": node_body["inputs"], "declared_outputs": node_body["outputs"],
                    "qualification_requirement_digest": hashlib.sha256(canonical_json_bytes(spec.envelope.payload["qualification_requirements"])).hexdigest(),
                    "event_head": {"event_id": str(release_events[0]["event_id"]), "payload_sha256": str(release_events[0]["payload_sha256"])},
                }
                context_exact = (len(bound_events) == 1 and len(release_events) == 1
                                 and packet_context == expected_context
                                 and (not strict_packet or packet["required_checks"] == expected_required_checks))
            except (TypeError, KeyError, IndexError, json.JSONDecodeError, ConfigurationError):
                context_exact = False
            if (not isinstance(binding_payload, dict) or hashlib.sha256(canonical_json_bytes(binding_payload)).hexdigest() != binding["payload_sha256"] or hashlib.sha256(canonical_json_bytes(executor_identity)).hexdigest() != binding["executor_identity_digest"] or binding_payload.get("executor_identity") != executor_identity or any(binding_payload.get(key) != binding[key] for key in ("attempt_id","execution_id","node_id","task_id","saga_id","saga_digest","environment_id","spec_digest","member_id","repository_id","ref","base_sha","fleet_id","manifest_digest","activation_event_id","activation_event_digest","activation_epoch","qualification_id","qualification_digest","capability_id","endpoint_id","profile_id","executor_identity_digest","task_override_event_id","requirement_digest","task_packet_digest")) or attempt is None or attempt["task_id"] != binding["task_id"] or packet is None or packet_digest != binding["task_packet_digest"] or (strict_packet and (packet["attempt_id"] != binding["attempt_id"] or packet["dispatch_id"] != attempt["dispatch_id"] or packet["task_id"] != binding["task_id"] or packet["repository_id"] != binding["repository_id"] or packet["base_sha"] != binding["base_sha"] or not context_exact)) or any(packet_context.get(key) != binding[key] for key in ("execution_id","saga_id","environment_id","spec_digest","node_id","member_id","repository_id","ref","base_sha")) or (strict_packet and (runtime is None or runtime["runner_id"] is None)) or node_projection is None or any(binding[key] != node_projection[key] for key in ("member_id","repository_id","ref","base_sha")) or qualification is None or qualification["manifest_digest"] != binding["manifest_digest"] or qualification["capability_id"] != binding["capability_id"] or qualification["endpoint_id"] != binding["endpoint_id"] or activation is None or activation["manifest_digest"] != binding["manifest_digest"] or binding["activation_epoch"] != activation["sequence_id"]):
                raise ConfigurationError("environment attempt binding projection is inconsistent")
        reviews = list(connection.execute("SELECT * FROM environment_review_invocations WHERE execution_id=?", (execution["execution_id"],)))
        for review in reviews:
            try: review_payload = json.loads(str(review["payload_json"]))
            except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("environment review invocation payload is malformed") from exc
            binding = next((item for item in bindings if item["attempt_id"] == review["attempt_id"]), None)
            activation = connection.execute("SELECT * FROM fleet_activation_events WHERE fleet_id=? AND event_id=? AND payload_sha256=?", (review["fleet_id"], review["activation_event_id"], review["activation_event_digest"])).fetchone()
            qualification = connection.execute("SELECT * FROM qualification_records WHERE qualification_id=? AND payload_sha256=?", (review["qualification_id"], review["qualification_digest"])).fetchone()
            exact_review = all(key in review_payload for key in ("request", "output", "evidence")) if isinstance(review_payload, dict) else False
            semantic_review = True
            if exact_review:
                try:
                    request, output, evidence = review_payload["request"], review_payload["output"], review_payload["evidence"]
                    attempt = connection.execute("SELECT base_sha,result_commit_sha,verification_json FROM attempts WHERE attempt_id=?", (review["attempt_id"],)).fetchone()
                    manifest_row = connection.execute("SELECT payload_json FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (review["fleet_id"], review["manifest_digest"])).fetchone()
                    manifest_body = json.loads(str(manifest_row["payload_json"])) if manifest_row is not None else {}
                    endpoint = next((item for item in manifest_body.get("endpoints", []) if item.get("endpoint_id") == review["capability_id"] or item.get("capability_id") == review["capability_id"]), None)
                    qualification_body = json.loads(str(qualification["payload_json"])) if qualification is not None else {}
                    verification = json.loads(str(attempt["verification_json"])) if attempt is not None else {}
                    identity = request.get("reviewer") if isinstance(request, dict) else None
                    expected_identity = {"capability_id": endpoint["capability_id"], "endpoint_id": endpoint["endpoint_id"], "runtime_identity": identity.get("runtime_identity")} if isinstance(identity, dict) and isinstance(endpoint, dict) else None
                    runtime_identity = identity.get("runtime_identity") if isinstance(identity, dict) else None
                    output_valid = isinstance(output, dict)
                    if output_valid and output.get("response_version") == "2.0":
                        qualified = validate_qualified_review_response(output, evidence)
                        output_valid = output == {
                            "response_version": qualified.response_version,
                            "decision": qualified.decision,
                            "summary": qualified.summary,
                            "findings": list(qualified.findings),
                            "rework_instructions": list(qualified.rework_instructions),
                            "semantic_findings": list(qualified.semantic_findings),
                            "semantic_actions": list(qualified.semantic_actions),
                        }
                    elif output_valid:
                        # Stored four-field v1 receipts remain replayable only
                        # as their historical representation.  They are never
                        # coerced into the qualified v2 route.
                        output_valid = set(output) == {"decision", "summary", "findings", "rework_instructions"}
                    semantic_review = (
                        isinstance(request, dict) and set(request) == {"schema_version","execution_id","node_id","task_id","attempt_id","reviewer","evidence"}
                        and request.get("schema_version") == "1.0" and request.get("execution_id") == review["execution_id"] and request.get("node_id") == review["node_id"] and request.get("task_id") == review["task_id"] and request.get("attempt_id") == review["attempt_id"]
                        and request.get("evidence") == evidence and output_valid
                        and isinstance(endpoint, dict) and endpoint.get("capability_id") == review["capability_id"] and endpoint.get("endpoint_id") == identity.get("endpoint_id")
                        and isinstance(runtime_identity, dict) and runtime_identity.get("endpoint_id") == endpoint.get("endpoint_id") and runtime_identity.get("provider") == endpoint.get("provider") and runtime_identity.get("served_model_id") == endpoint.get("model") and runtime_identity.get("model_identity") == endpoint.get("provider") + "/" + endpoint.get("model")
                        and runtime_identity.get("build") == endpoint.get("build") and runtime_identity.get("catalog_digest") == endpoint.get("catalog_digest") and runtime_identity.get("config_digest") == endpoint.get("config_digest") and runtime_identity.get("harness_digest") == endpoint.get("harness_digest") and runtime_identity.get("resource_profile") == endpoint.get("resource_profile")
                        and expected_identity == identity and hashlib.sha256(canonical_json_bytes(identity)).hexdigest() == review["reviewer_identity_digest"]
                        and qualification_body.get("capability_id") == endpoint.get("capability_id") and qualification_body.get("endpoint_id") == endpoint.get("endpoint_id") and qualification_body.get("provider") == endpoint.get("provider") and qualification_body.get("model") == endpoint.get("model") and qualification_body.get("build") == endpoint.get("build") and "review" in qualification_body.get("roles", []) and tier_in(qualification_body.get("tier"), ("standard", "advanced"))
                        and isinstance(attempt, type(attempt)) and attempt is not None and evidence.get("base_sha") == attempt["base_sha"] and evidence.get("candidate_sha") == attempt["result_commit_sha"] and verification.get("status") == "VERIFIED" and verification.get("candidate_sha") == attempt["result_commit_sha"] and evidence.get("changed_files") == verification.get("changed_files") and evidence.get("checks") == verification.get("checks") and evidence.get("secret_scan") == verification.get("secret_scan") and isinstance(evidence.get("diff"), dict) and evidence["diff"].get("sha256") == verification.get("secret_scan", {}).get("sha256")
                        and output.get("decision") in {"PASS","REWORK","ESCALATE"} and review["decision"] == {"PASS":"PASSED","REWORK":"FAILED","ESCALATE":"HUMAN_APPROVAL_REQUIRED"}[output.get("decision")]
                    )
                except (AttributeError, KeyError, TypeError, ValueError, json.JSONDecodeError, StructuredAgentMalformed):
                    semantic_review = False
            if (not isinstance(review_payload, dict) or not semantic_review or hashlib.sha256(canonical_json_bytes(review_payload)).hexdigest() != review["payload_sha256"] or any(review_payload.get(key) != review[key] for key in ("invocation_id","execution_id","node_id","task_id","attempt_id","request_digest","output_digest","evidence_digest","decision","executor_identity_digest","reviewer_identity_digest","fleet_id","manifest_digest","capability_id","activation_event_id","activation_event_digest","activation_epoch","qualification_id","qualification_digest")) or (exact_review and (hashlib.sha256(canonical_json_bytes(review_payload["request"])).hexdigest() != review["request_digest"] or hashlib.sha256(canonical_json_bytes(review_payload["output"])).hexdigest() != review["output_digest"] or hashlib.sha256(canonical_json_bytes(review_payload["evidence"])).hexdigest() != review["evidence_digest"])) or binding is None or review["executor_identity_digest"] != binding["executor_identity_digest"] or activation is None or activation["manifest_digest"] != review["manifest_digest"] or activation["sequence_id"] != review["activation_epoch"] or qualification is None or qualification["manifest_digest"] != review["manifest_digest"] or qualification["capability_id"] != review["capability_id"]):
                raise ConfigurationError("environment review invocation projection is inconsistent")
        for binding in bindings:
            bound = [event for event in events if event["event_type"] == "ATTEMPT_BOUND" and event["attempt_id"] == binding["attempt_id"] and event["node_id"] == binding["node_id"] and event["task_id"] == binding["task_id"]]
            if len(bound) != 1:
                raise ConfigurationError("environment attempt binding event cardinality is inconsistent")
            verified_no_change = [event for event in events if event["event_type"] == "NODE_VERIFIED_NO_CHANGE" and event["attempt_id"] == binding["attempt_id"]]
            verified_changed = [event for event in events if event["event_type"] == "NODE_VERIFIED_CHANGED" and event["attempt_id"] == binding["attempt_id"]]
            approvals = [event for event in events if event["event_type"] == "HUMAN_APPROVAL_REQUIRED" and event["attempt_id"] == binding["attempt_id"]]
            if len(verified_no_change) > 1 or len(verified_changed) > 1 or len(approvals) > 1:
                raise ConfigurationError("environment terminal event cardinality is inconsistent")
            for event in verified_no_change + verified_changed + approvals:
                if (event["execution_id"], event["node_id"], event["task_id"]) != (binding["execution_id"], binding["node_id"], binding["task_id"]):
                    raise ConfigurationError("environment terminal event binding is inconsistent")
            if verified_no_change and (verified_changed or approvals):
                raise ConfigurationError("environment no-change terminal evidence conflicts with changed evidence")
            passed_review = [review for review in reviews if review["attempt_id"] == binding["attempt_id"] and review["decision"] == "PASSED"]
            task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (binding["task_id"],)).fetchone()
            # An older build wrote "changed" evidence when a person stopped the part before any review ran. That part has no
            # review row, no review event, no publication and still waits for a person. It stays readable and shows review_missing.
            review_missing = bool(
                verified_changed and len(approvals) == 1 and not passed_review and task is not None
                and task["state"] == "HUMAN_APPROVAL_REQUIRED"
                and not any(review["node_id"] == binding["node_id"] for review in reviews)
                and not any(event["event_type"] == "REVIEW_PASSED" and event["attempt_id"] == binding["attempt_id"] for event in events)
                and connection.execute("SELECT 1 FROM environment_publication_intents WHERE execution_id=?", (execution["execution_id"],)).fetchone() is None)
            if verified_changed and not review_missing and (len(approvals) != 1 or len(passed_review) != 1):
                raise ConfigurationError("environment changed terminal evidence lacks human approval event")
            if approvals and verified_no_change:
                raise ConfigurationError("environment human approval event conflicts with no-change evidence")
            if verified_no_change and (task is None or task["state"] != "ACCEPTED"):
                raise ConfigurationError("environment no-change terminal evidence lacks accepted task")
            if (verified_changed or approvals) and (task is None or task["state"] not in {"HUMAN_APPROVAL_REQUIRED", "READY_FOR_MANUAL_PUBLICATION"}):
                raise ConfigurationError("environment changed terminal evidence lacks human approval task")
        completed = [event for event in events if event["event_type"] == "COMPLETED_NO_CHANGE"]
        if len(completed) > 1:
            raise ConfigurationError("environment completion event cardinality is inconsistent")
        if completed:
            if any(event["node_id"] is not None or event["task_id"] is not None or event["attempt_id"] is not None for event in completed):
                raise ConfigurationError("environment completion event projection is inconsistent")
            executable = [row for row in rows if row["node_kind"] == "repository"]
            for node in executable:
                node_events = [event for event in events if event["node_id"] == node["node_id"] and event["task_id"] == node["task_id"]]
                if any(event["event_type"] in {"REPAIR_EXHAUSTED", "NODE_VERIFIED_CHANGED", "REVIEW_PASSED", "HUMAN_APPROVAL_REQUIRED"}
                       for event in node_events):
                    raise ConfigurationError("environment completion event conflicts with non-no-change terminal evidence")
            verified_nodes = {event["node_id"] for event in events if event["event_type"] == "NODE_VERIFIED_NO_CHANGE"}
            accepted_tasks = {
                row["task_id"] for row in executable
                if connection.execute("SELECT state FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()["state"] == "ACCEPTED"
            }
            if ({row["node_id"] for row in executable} != verified_nodes
                    or {row["task_id"] for row in executable} != accepted_tasks):
                raise ConfigurationError("environment completion event does not have exact no-change evidence")
        for review in reviews:
            review_events = [event for event in events if event["event_type"] == "REVIEW_PASSED" and event["attempt_id"] == review["attempt_id"] and event["node_id"] == review["node_id"] and event["task_id"] == review["task_id"]]
            if ((review["decision"] == "PASSED" and len(review_events) != 1) or (review["decision"] != "PASSED" and review_events)
                    or review["executor_identity_digest"] == review["reviewer_identity_digest"]):
                raise ConfigurationError("environment review invocation event cardinality is inconsistent")
        audits = []
        for row in connection.execute("SELECT actor,reason,details_json FROM audit_events WHERE event_type='ENVIRONMENT_EXECUTION_STARTED'"):
            try: details = json.loads(str(row["details_json"]))
            except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("environment execution audit is malformed") from exc
            if isinstance(details, dict) and details.get("execution_id") == execution["execution_id"]: audits.append((row, details))
        expected_audit = {"execution_id": execution["execution_id"], "saga_id": execution["saga_id"], "queued_nodes": sum(1 for row in rows if row["task_id"] is not None), "check_catalog_digest": execution["check_catalog_digest"]}
        if len(audits) != 1 or audits[0][1] != expected_audit or (actor is not None and audits[0][0]["actor"] != actor) or (reason is not None and audits[0][0]["reason"] != reason):
            raise ConfigurationError("environment execution canonical audit is missing or inconsistent")

    def environment_execution_status(self, execution_id: str) -> dict[str, Any]:
        with read_only_connection(self.db.path, expected_schema_version=CURRENT_SCHEMA_VERSION) as connection:
            rows=list(connection.execute("SELECT * FROM environment_executions WHERE execution_id=?",(execution_id,)))
            if not rows: raise ConfigurationError("environment execution is unknown")
            saga = connection.execute("SELECT payload_json FROM environment_sagas WHERE saga_id=? AND payload_sha256=?", (rows[0]["saga_id"], rows[0]["saga_digest"])).fetchone()
            try:
                if saga is None: raise KeyError("saga")
                spec = EnvironmentSpec.from_object(json.loads(str(saga["payload_json"]))["preview"]["payload"]["environment_spec"])
            except (KeyError, TypeError, json.JSONDecodeError, ConfigurationError) as exc:
                raise ConfigurationError("environment execution has no exact saga projection") from exc
            self._validate_execution_composite(connection, rows[0], spec)
            events = list(connection.execute("SELECT * FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id", (execution_id,)))
            nodes = list(connection.execute("SELECT node_id,member_id,task_id,node_kind FROM environment_execution_nodes WHERE execution_id=? ORDER BY node_id",(execution_id,)))
            return self._derive_execution_status(rows[0], events, nodes)

    @staticmethod
    def _derive_execution_status(execution: Any, events: list[Any], nodes: list[Any]) -> dict[str, Any]:
        state = {str(row["node_id"]): ("QUEUED" if row["task_id"] is not None else "UNSATISFIED_PRECONDITION") for row in nodes}
        blockers: dict[str, str | None] = {key: None for key in state}
        cancels: dict[str, dict[str, Any]] = {}      # ECO-D-294 (b): only parts whose cancel event carries the part marker; an older record has none
        execution_state = "STARTED"
        part_canceled = False
        for event in events:
            node_id, event_type = event["node_id"], event["event_type"]
            if event_type == "CANCELED":
                # ECO-D-238: a cancel whose payload says "cancel_scope": "PART" cancels that part only.  A CANCELED
                # event without the marker (or with an unreadable payload) was written when one canceled part
                # canceled the whole environment, and it still reads that way.
                if node_id is not None and _cancel_scope(event) == "PART":
                    part_canceled = True
                    cancels[str(node_id)] = _part_cancel_reason(event)
                else:
                    execution_state = "CANCELED"
                    cancels.pop(str(node_id), None)      # (the last cancel of a part decides what it says)
                if node_id is not None:
                    state[str(node_id)] = "CANCELED"
            elif event_type == "COMPLETED_NO_CHANGE": execution_state = "COMPLETED_NO_CHANGE"
            elif node_id is not None:
                node_key = str(node_id)
                if event_type == "NODE_BLOCKED":
                    blockers[node_key] = str(json.loads(str(event["payload_json"])).get("blocker")); state[node_key] = "UNSATISFIED_PRECONDITION"
                elif event_type == "NODE_RELEASED": state[node_key] = "QUEUED"
                elif event_type == "NODE_VERIFIED_NO_CHANGE": state[node_key] = "VERIFIED_NO_CHANGE"
                elif event_type == "NODE_VERIFIED_CHANGED": state[node_key] = "HUMAN_APPROVAL_REQUIRED"
                elif event_type == "REVIEW_PASSED": state[node_key] = "ACCEPTED"
                elif event_type == "REPAIR_GRANTED": state[node_key] = "QUEUED"
                elif event_type == "REPAIR_EXHAUSTED": state[node_key] = "REPAIR_EXHAUSTED"
                elif event_type == "HUMAN_APPROVAL_REQUIRED": state[node_key] = "HUMAN_APPROVAL_REQUIRED"
        reviewed = {str(e["node_id"]) for e in events if e["event_type"] == "REVIEW_PASSED"}
        unreviewed = {str(e["node_id"]) for e in events if e["event_type"] == "NODE_VERIFIED_CHANGED"} - reviewed
        task_parts = [str(row["node_id"]) for row in nodes if row["task_id"] is not None]
        if execution_state == "STARTED" and part_canceled and task_parts and all(state[part] == "CANCELED" for part in task_parts):
            execution_state = "CANCELED"      # (every part was canceled one by one: nothing is left, so it reads like an old whole-environment cancel)
        elif (execution_state == "STARTED" and part_canceled and task_parts and all(state[part] in PART_OVER_STATES for part in task_parts)
              and any(state[part] in PART_ACCEPTED_STATES for part in task_parts)):
            # ECO-D-292: every part is over, some canceled and some accepted.  Derived here from the part states, never stored,
            # so a record written before this state existed reads the same way.  Accepted parts can still be published.
            execution_state = FINISHED_SOME_CANCELED
        return {"execution_id":execution["execution_id"],"state":execution_state,"saga_id":execution["saga_id"],"event_head":None if not events else {"event_id":events[-1]["event_id"],"payload_sha256":events[-1]["payload_sha256"]},"nodes":[{"node_id":row["node_id"],"member_id":row["member_id"],"task_id":row["task_id"],"state":state[str(row["node_id"])],"blocker":blockers[str(row["node_id"])],
                         **({"cancel": cancels[str(row["node_id"])]} if state[str(row["node_id"])] == "CANCELED" and str(row["node_id"]) in cancels else {}),
                         **({"review_missing": True} if state[str(row["node_id"])] == "HUMAN_APPROVAL_REQUIRED" and str(row["node_id"]) in unreviewed else {})} for row in nodes]}

    def _read(self, table: str, id_column: str, object_id: str, parser: Callable[[Any], T]) -> T | None:
        rows = self.db.query(f"SELECT schema_version,{id_column},payload_json,payload_sha256 FROM {table} WHERE {id_column}=?", (object_id,))
        if not rows: return None
        row = rows[0]
        return self._read_row(row, object_id, parser, id_column=id_column)

    def _read_row(self, row: Any, object_id: str, parser: Callable[[Any], T], *, id_column: str = "event_id") -> T:
        try: return parser({"schema_version": row["schema_version"], "object_id": row[id_column], "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"]})
        except (ValueError, ConfigurationError) as exc: raise ConfigurationError("immutable contract ledger row is malformed") from exc

    def get_environment(self, value: str) -> EnvironmentSpec | None: return self._read("environment_specs", "environment_id", value, EnvironmentSpec.from_object)
    def get_fleet(self, value: str, manifest_digest: str | None = None) -> FleetManifest | None:
        """The NEWEST version of a Fleet id, or exactly the version with ``manifest_digest`` (D-016); None when there is none."""
        if manifest_digest is None:
            rows = self.db.query("SELECT schema_version,fleet_id,payload_json,payload_sha256 FROM fleet_manifests WHERE fleet_id=? ORDER BY sequence_id DESC LIMIT 1", (value,))
        else:
            rows = self.db.query("SELECT schema_version,fleet_id,payload_json,payload_sha256 FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (value, manifest_digest))
        return None if not rows else self._read_row(rows[0], value, FleetManifest.from_object, id_column="fleet_id")
    def get_qualification(self, value: str) -> QualificationRecord | None: return self._read("qualification_records", "qualification_id", value, QualificationRecord.from_object)
    def get_event(self, value: str) -> QualificationEvent | None: return self._read("qualification_events", "event_id", value, QualificationEvent.from_object)
    def get_publication(self, value: str) -> ManualPublicationRecord | None: return self._read("manual_publication_records", "publication_id", value, ManualPublicationRecord.from_object)

    def _list(self, table: str, id_column: str, parser: Callable[[Any], T], *, where: str = "", args: tuple[Any,...] = (), limit: int = 100) -> list[T]:
        if limit < 1 or limit > 128: raise ConfigurationError("ledger list limit is invalid")
        # One query selects whole rows (FR-03: this used to cost 1+N verified connections, N up to 128).
        rows = self.db.query(f"SELECT schema_version,{id_column},payload_json,payload_sha256 FROM {table} {where} ORDER BY sequence_id LIMIT ?", (*args, limit))
        return [self._read_row(row, str(row[id_column]), parser, id_column=id_column) for row in rows]
    def list_environments(self, *, limit: int = 100) -> list[EnvironmentSpec]: return self._list("environment_specs","environment_id",EnvironmentSpec.from_object,limit=limit)
    def list_fleets(self, *, limit: int = 100) -> list[FleetManifest]: return self._list("fleet_manifests","fleet_id",FleetManifest.from_object,limit=limit)
    def list_qualifications(self, *, limit: int = 100) -> list[QualificationRecord]: return self._list("qualification_records","qualification_id",QualificationRecord.from_object,limit=limit)
    def list_qualifications_for_manifest(self, manifest_digest: str) -> list[QualificationRecord]:
        """Every qualification record bound to exactly this manifest version, oldest first.  Not cut at the 128-row listing bound, so a
        record written after many others is never invisible to an activation plan."""
        rows = self.db.query("SELECT schema_version,qualification_id,payload_json,payload_sha256 FROM qualification_records WHERE manifest_digest=? ORDER BY sequence_id", (manifest_digest,))
        return [self._read_row(row, str(row["qualification_id"]), QualificationRecord.from_object, id_column="qualification_id") for row in rows]
    def list_events(self, *, limit: int = 100) -> list[QualificationEvent]: return self._list("qualification_events","event_id",QualificationEvent.from_object,limit=limit)
    def list_publications(self, *, environment_id: str, repository_id: str, limit: int = 100) -> list[ManualPublicationRecord]: return self._list("manual_publication_records","publication_id",ManualPublicationRecord.from_object,where="WHERE environment_id=? AND repository_id=?",args=(environment_id,repository_id),limit=limit)

    def qualification_status(self, record_id: str, fleet_id: str, *, now: datetime) -> str:
        record = self.get_qualification(record_id)
        # D-016: judge the record against the exact manifest version it is bound to (if this id holds it), else the newest.
        fleet = None if record is None else (self.get_fleet(fleet_id, record.envelope.payload["manifest_digest"]) or self.get_fleet(fleet_id))
        if record is None or fleet is None: raise ConfigurationError("qualification record or manifest is unknown")
        rows = self.db.query("SELECT event_id FROM qualification_events WHERE record_id=? ORDER BY sequence_id", (record_id,))
        events = [self.get_event(str(row["event_id"])) for row in rows]
        return carried_source.availability(self.db.query, record, fleet, [event for event in events if event is not None], now=now)

    def publication_receipt(self, publication_id: str) -> str:
        item = self.get_publication(publication_id)
        if item is None: raise ConfigurationError("publication record is unknown")
        p=item.envelope.payload; root=item
        while root.envelope.payload["supersedes_record_id"] is not None:
            parent=self.get_publication(root.envelope.payload["supersedes_record_id"])
            if parent is None: raise ConfigurationError("publication predecessor is unknown")
            root=parent
        chain=[root]
        while True:
            rows=self.db.query("SELECT publication_id FROM manual_publication_records WHERE predecessor_publication_id=?",(chain[-1].envelope.object_id,))
            if len(rows)>1: raise ConfigurationError("publication chain fork")
            if not rows: break
            child=self.get_publication(str(rows[0]["publication_id"]))
            if child is None: raise ConfigurationError("publication chain is malformed")
            chain.append(child)
        return derive_publication_receipt(chain)

    def replay_contract_ledger(self) -> dict[str, list[str]]:
        """Rebuild every ledger relationship from one read-only snapshot.

        Replay intentionally does not call public lookup helpers: they use the
        normal controller connection, which both breaks snapshot consistency
        and can enable WAL.  A malformed projection or an impossible chain is
        evidence corruption, not a condition to repair opportunistically.
        """
        summary: dict[str, list[str]] = {}
        specs = (
            ("environments", "environment_specs", "environment_id", EnvironmentSpec.from_object),
            ("fleets", "fleet_manifests", "fleet_id", FleetManifest.from_object),
            ("qualifications", "qualification_records", "qualification_id", QualificationRecord.from_object),
            ("events", "qualification_events", "event_id", QualificationEvent.from_object),
            ("publications", "manual_publication_records", "publication_id", ManualPublicationRecord.from_object),
        )

        def metadata(row: Any, *, environment: bool = False) -> None:
            for field in ("recorded_at", "recorded_by", "reason"):
                value = row[field]
                if not isinstance(value, str) or not value:
                    raise ConfigurationError("immutable contract ledger source metadata is malformed")
            try:
                recorded = datetime.fromisoformat(str(row["recorded_at"]).replace("Z", "+00:00"))
            except ValueError as exc:
                raise ConfigurationError("immutable contract ledger source timestamp is malformed") from exc
            if recorded.tzinfo is None:
                raise ConfigurationError("immutable contract ledger source timestamp is malformed")
            if environment:
                source, legacy = row["source"], row["legacy_repository_id"]
                if source not in {"NATIVE", "LEGACY_ADAPTER"} or ((source == "NATIVE") != (legacy is None)):
                    raise ConfigurationError("immutable environment source metadata is malformed")

        def canonical_row(row: Any, object_id: str, parser: Callable[[Any], T], *, key: str) -> T:
            item = self._read_row(row, object_id, parser, id_column=key)
            if row["payload_json"] != self._body(item):
                raise ConfigurationError("immutable contract ledger payload is not canonical")
            return item

        def ordered_chains(rows: list[Any], *, id_key: str, predecessor_key: str, label: str, one_root: bool) -> list[list[Any]]:
            """Validate rooted, unforked immutable predecessor chains."""
            by_id = {str(row[id_key]): row for row in rows}
            if len(by_id) != len(rows):
                raise ConfigurationError(f"{label} has duplicate identities")
            children: dict[str, int] = {}
            roots: list[Any] = []
            for row in rows:
                record_id, predecessor = str(row[id_key]), row[predecessor_key]
                if predecessor is None:
                    roots.append(row)
                    continue
                predecessor = str(predecessor)
                if predecessor == record_id or predecessor not in by_id:
                    raise ConfigurationError(f"{label} predecessor is unknown")
                children[predecessor] = children.get(predecessor, 0) + 1
            if not roots or (one_root and len(roots) != 1) or any(count > 1 for count in children.values()):
                root_requirement = "one root and no fork" if one_root else "one or more roots and no fork"
                raise ConfigurationError(f"{label} must have {root_requirement}")
            chains: list[list[Any]] = []
            visited: set[str] = set()
            for root in roots:
                ordered = [root]
                while str(ordered[-1][id_key]) in children:
                    parent = str(ordered[-1][id_key])
                    next_rows = [row for row in rows if row[predecessor_key] == parent]
                    if len(next_rows) != 1:
                        raise ConfigurationError(f"{label} must have one successor")
                    ordered.append(next_rows[0])
                visited.update(str(row[id_key]) for row in ordered)
                chains.append(ordered)
            if len(visited) != len(rows):
                raise ConfigurationError(f"{label} has a cycle")
            return chains

        with read_only_connection(self.db.path, expected_schema_version=CURRENT_SCHEMA_VERSION) as connection:
            connection.execute("BEGIN")
            parsed: dict[str, dict[str, Any]] = {}
            raw: dict[str, list[Any]] = {}
            for name, table, key, parser in specs:
                values: list[str] = []
                by_id: dict[str, Any] = {}
                rows = list(connection.execute(f"SELECT * FROM {table} ORDER BY sequence_id"))
                raw[name] = rows
                for row in rows:
                    object_id = str(row[key])
                    item = canonical_row(row, object_id, parser, key=key)
                    metadata(row, environment=name == "environments")
                    values.append(item.digest)
                    by_id[item.digest if name == "fleets" else object_id] = item  # Fleet ids hold versions (D-016): key by digest
                parsed[name] = by_id
                summary[name] = values

            environments = parsed["environments"]
            for row in raw["environments"]:
                item = environments[str(row["environment_id"])]
                if row["source"] == "LEGACY_ADAPTER":
                    repositories = item.envelope.payload["repositories"]
                    if len(repositories) != 1 or repositories[0]["repository_id"] != row["legacy_repository_id"]:
                        raise ConfigurationError("legacy environment source metadata does not match payload")

            fleets = parsed["fleets"]
            qualifications = parsed["qualifications"]
            qualification_rows = {str(row["qualification_id"]): row for row in raw["qualifications"]}
            for record_id, item in qualifications.items():
                row, p = qualification_rows[record_id], item.envelope.payload
                if p["manifest_digest"] not in {fleet.digest for fleet in fleets.values()}:
                    raise ConfigurationError("qualification manifest digest is unknown")
                for field in ("manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "suite_version", "result", "observed_at", "expires_at"):
                    if row[field] != p[field]:
                        raise ConfigurationError("qualification projection is inconsistent")

            event_rows = {str(row["event_id"]): row for row in raw["events"]}
            successor_edges: dict[str, str] = {}
            for event_id, item in parsed["events"].items():
                row, p = event_rows[event_id], item.envelope.payload
                for field in ("event_type", "record_id", "record_payload_sha256", "successor_record_id", "successor_payload_sha256", "occurred_at"):
                    if row[field] != p[field]:
                        raise ConfigurationError("qualification event projection is inconsistent")
                record = qualifications.get(p["record_id"])
                if record is None or record.digest != p["record_payload_sha256"]:
                    raise ConfigurationError("qualification event record identity is unknown")
                if p["event_type"] == "SUPERSEDED":
                    successor = qualifications.get(p["successor_record_id"])
                    if successor is None or successor.digest != p["successor_payload_sha256"]:
                        raise ConfigurationError("qualification event successor identity is unknown")
                    if p["record_id"] in successor_edges:
                        raise ConfigurationError("qualification event successor fork")
                    successor_edges[p["record_id"]] = str(p["successor_record_id"])
            for start in successor_edges:
                current, seen = start, set()
                while current in successor_edges:
                    if current in seen:
                        raise ConfigurationError("qualification event successor cycle")
                    seen.add(current)
                    current = successor_edges[current]

            binding_rows = list(connection.execute("SELECT * FROM environment_host_bindings ORDER BY sequence_id"))
            binding_summary: list[str] = []
            binding_groups: dict[tuple[str, str], list[Any]] = {}
            for row in binding_rows:
                metadata(row)
                environment_id, member_id = str(row["environment_id"]), str(row["member_id"])
                environment = environments.get(environment_id)
                if environment is None or member_id not in self._environment_member_ids(environment):
                    raise ConfigurationError("host binding environment/member is unknown")
                path = str(row["host_path"])
                if self._normalized_host_path(path) != path:
                    raise ConfigurationError("immutable host binding ledger row is malformed")
                if row["predecessor_binding_id"] == row["binding_id"]:
                    raise ConfigurationError("immutable host binding ledger row is malformed")
                binding_groups.setdefault((environment_id, member_id), []).append(row)
                binding_summary.append(str(row["binding_id"]))
            for rows in binding_groups.values():
                ordered_chains(rows, id_key="binding_id", predecessor_key="predecessor_binding_id", label="host binding chain", one_root=True)
            summary["bindings"] = binding_summary

            publication_rows = {str(row["publication_id"]): row for row in raw["publications"]}
            publication_groups: dict[tuple[str, str], list[Any]] = {}
            for publication_id, item in parsed["publications"].items():
                row, p = publication_rows[publication_id], item.envelope.payload
                for field in ("environment_id", "repository_id", "receipt_state", "observed_at", "expires_at"):
                    if row[field] != p[field]:
                        raise ConfigurationError("publication projection is inconsistent")
                if row["predecessor_publication_id"] != p["supersedes_record_id"]:
                    raise ConfigurationError("publication predecessor projection is inconsistent")
                environment = environments.get(p["environment_id"])
                if environment is None or p["repository_id"] not in {repo["repository_id"] for repo in environment.envelope.payload["repositories"]}:
                    raise ConfigurationError("publication environment/repository identity is unknown")
                publication_groups.setdefault((p["environment_id"], p["repository_id"]), []).append(row)
            for rows in publication_groups.values():
                for ordered in ordered_chains(rows, id_key="publication_id", predecessor_key="predecessor_publication_id", label="publication chain", one_root=False):
                    records = [parsed["publications"][str(row["publication_id"])] for row in ordered]
                    derive_publication_receipt(records)

            # Schema 19/20 evidence is intentionally replayed in this same
            # read-only snapshot.  It cannot become routing authority, but a
            # corrupted immutable row must make review fail rather than be
            # silently omitted.
            def lifecycle_row(row: Any, fields: set[str], label: str) -> dict[str, Any]:
                try:
                    payload = json.loads(str(row["payload_json"]))
                except (TypeError, json.JSONDecodeError) as exc:
                    raise ConfigurationError(f"{label} payload is malformed") from exc
                if (not isinstance(payload, dict) or set(payload) != fields or
                        canonical_json_bytes(payload).decode("utf-8") != row["payload_json"] or
                        hashlib.sha256(canonical_json_bytes(payload)).hexdigest() != row["payload_sha256"]):
                    raise ConfigurationError(f"{label} envelope/payload is inconsistent")
                return payload

            activation_rows = list(connection.execute("SELECT * FROM fleet_activation_events ORDER BY sequence_id"))
            activation_by_id = {str(row["event_id"]): row for row in activation_rows}
            activation_groups: dict[str, list[Any]] = {}
            activation_payloads: dict[str, dict[str, Any]] = {}
            activation_fields = {"event_id", "event_type", "fleet_id", "manifest_digest", "predecessor", "plan_digest", "plan_binding", "deployment_profile_id", "resource_snapshot", "resource_snapshot_digest", "qualification_snapshot", "qualification_snapshot_digest", "network_posture", "network_posture_digest", "confirmation_ids", "occurred_at", "actor", "reason"}
            for row in activation_rows:
                p = lifecycle_row(row, activation_fields, "fleet activation")
                if any(p[key] != row[key] for key in ("event_id", "event_type", "fleet_id", "manifest_digest", "plan_digest", "deployment_profile_id", "resource_snapshot_digest", "qualification_snapshot_digest", "network_posture_digest", "occurred_at")):
                    raise ConfigurationError("fleet activation projection is inconsistent")
                fleet = fleets.get(p["manifest_digest"])
                if fleet is None or p["fleet_id"] != fleet.envelope.object_id:
                    raise ConfigurationError("fleet activation manifest binding is inconsistent")
                if not isinstance(p["plan_binding"], dict):
                    raise ConfigurationError("fleet activation plan binding is inconsistent")
                expected = {key: value for key, value in p["plan_binding"].items() if key not in {"plan_digest", "requires_confirmation", "logical_only"}}
                if p["plan_binding"].get("plan_digest") != p["plan_digest"] or hashlib.sha256(canonical_json_bytes(expected)).hexdigest() != p["plan_digest"]:
                    raise ConfigurationError("fleet activation plan binding is inconsistent")
                predecessor = p["predecessor"]
                if ((predecessor is None) != (row["predecessor_event_id"] is None) or
                        (predecessor is not None and (predecessor.get("event_id"), predecessor.get("payload_sha256")) != (row["predecessor_event_id"], row["predecessor_event_digest"]))):
                    raise ConfigurationError("fleet activation predecessor projection is inconsistent")
                activation_payloads[str(row["event_id"])] = p
                activation_groups.setdefault(str(row["fleet_id"]), []).append(row)
            for rows in activation_groups.values():
                ordered_chains(rows, id_key="event_id", predecessor_key="predecessor_event_id", label="fleet activation chain", one_root=True)
            summary["activations"] = [str(row["payload_sha256"]) for row in activation_rows]

            confirmation_rows = list(connection.execute("SELECT * FROM fleet_confirmation_records ORDER BY sequence_id"))
            confirmations: dict[str, dict[str, Any]] = {}
            confirmation_fields = {"confirmation_id", "confirmation_type", "fleet_id", "plan_digest", "deployment_profile_id", "network_posture_digest", "expires_at", "actor", "reason"}
            for row in confirmation_rows:
                p = lifecycle_row(row, confirmation_fields, "fleet confirmation")
                if any(p[key] != row[key] for key in ("confirmation_id", "confirmation_type", "fleet_id", "plan_digest", "deployment_profile_id", "network_posture_digest", "expires_at", "actor", "reason")):
                    raise ConfigurationError("fleet confirmation projection is inconsistent")
                confirmations[str(row["confirmation_id"])] = p
            consumption_rows = list(connection.execute("SELECT * FROM fleet_confirmation_consumptions ORDER BY sequence_id"))
            for row in consumption_rows:
                confirmation, activation = confirmations.get(str(row["confirmation_id"])), activation_payloads.get(str(row["activation_event_id"]))
                if confirmation is None or activation is None or row["plan_digest"] != confirmation["plan_digest"] or row["plan_digest"] != activation["plan_digest"] or str(row["confirmation_id"]) not in activation["confirmation_ids"]:
                    raise ConfigurationError("fleet confirmation consumption binding is inconsistent")
            summary["confirmations"] = [str(row["payload_sha256"]) for row in confirmation_rows]
            summary["confirmation_consumptions"] = [str(row["confirmation_id"]) for row in consumption_rows]

            override_rows = list(connection.execute("SELECT * FROM fleet_override_events ORDER BY sequence_id"))
            override_groups: dict[tuple[str, str], list[Any]] = {}
            override_fields = {"event_id", "event_type", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "requirement", "requirement_digest", "predecessor", "occurred_at", "actor", "reason"}
            for row in override_rows:
                p = lifecycle_row(row, override_fields, "fleet override")
                if any(p[key] != row[key] for key in ("event_id", "event_type", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "requirement_digest", "occurred_at")) or hashlib.sha256(canonical_json_bytes(p["requirement"])).hexdigest() != p["requirement_digest"]:
                    raise ConfigurationError("fleet override projection is inconsistent")
                override_groups.setdefault((str(row["fleet_id"]), str(row["requested_capability_id"])), []).append(row)
            for rows in override_groups.values():
                ordered_chains(rows, id_key="event_id", predecessor_key="predecessor_event_id", label="fleet override chain", one_root=True)
            summary["fleet_overrides"] = [str(row["payload_sha256"]) for row in override_rows]

            snapshot_rows = list(connection.execute("SELECT * FROM task_override_requirement_snapshots ORDER BY sequence_id"))
            snapshots: dict[tuple[str, str, str], dict[str, Any]] = {}
            for row in snapshot_rows:
                try:
                    envelope = json.loads(str(row["payload_json"]))
                except (TypeError, json.JSONDecodeError) as exc:
                    raise ConfigurationError("task override snapshot is malformed") from exc
                if (not isinstance(envelope, dict) or set(envelope) != {"schema_version", "object_id", "payload", "payload_sha256"} or not isinstance(envelope.get("payload"), dict) or envelope["schema_version"] != "1.0" or row["schema_version"] != "1.0" or envelope["object_id"] != row["snapshot_id"] or envelope["payload_sha256"] != row["payload_sha256"] or hashlib.sha256(canonical_json_bytes(envelope["payload"])).hexdigest() != row["payload_sha256"] or canonical_json_bytes(envelope).decode("utf-8") != row["payload_json"]):
                    raise ConfigurationError("task override snapshot envelope is inconsistent")
                p = envelope["payload"]
                task_binding, brief, spec = p.get("task_binding"), p.get("brief"), p.get("plan_spec")
                policy, fleet, requirement = p.get("policy_profile"), p.get("fleet"), p.get("requirement")
                if (not all(isinstance(value, dict) for value in (task_binding, brief, spec, policy, fleet, requirement)) or
                        set(requirement) != {"role", "tools", "minimum_tier", "risk_class", "minimum_context", "minimum_output", "slots", "resource_profile", "supports_developer_role", "supports_multiple_system_messages"} or
                        not isinstance(fleet.get("requested_baseline"), dict) or not isinstance(fleet.get("activation_epoch"), dict) or
                        (p.get("task_id"), task_binding.get("plan_id"), task_binding.get("node_id"), brief.get("brief_id"), brief.get("brief_digest"), spec.get("plan_spec_id"), spec.get("plan_spec_digest"), policy.get("policy_id"), policy.get("body_digest"), fleet.get("fleet_id"), fleet.get("manifest_digest"), fleet.get("activation_epoch", {}).get("event_id"), fleet.get("activation_epoch", {}).get("payload_sha256"), p.get("requested_capability_id"), hashlib.sha256(canonical_json_bytes(fleet["requested_baseline"])).hexdigest(), hashlib.sha256(canonical_json_bytes(requirement)).hexdigest()) != (row["task_id"], row["plan_id"], row["node_id"], row["brief_id"], row["brief_digest"], row["plan_spec_id"], row["plan_spec_digest"], row["policy_profile_id"], row["policy_profile_digest"], row["fleet_id"], row["manifest_digest"], row["activation_event_id"], row["activation_event_digest"], row["requested_capability_id"], row["requested_baseline_digest"], row["requirement_digest"]) or
                        p.get("repository_id") is None or p.get("risk_class") != requirement["risk_class"]):
                    raise ConfigurationError("task override snapshot projection is inconsistent")
                snapshots[(str(row["task_id"]), str(row["snapshot_id"]), str(row["payload_sha256"]))] = p
            task_rows = list(connection.execute("SELECT * FROM task_override_events ORDER BY sequence_id"))
            task_groups: dict[str, list[Any]] = {}
            task_fields = {"event_id", "event_type", "task_id", "snapshot_id", "snapshot_digest", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "predecessor", "occurred_at", "actor", "reason"}
            for row in task_rows:
                p = lifecycle_row(row, task_fields | ({"plan_binding"} if row["event_type"] == "SET" else set()), "task override")
                snapshot = snapshots.get((str(row["task_id"]), str(row["snapshot_id"]), str(row["snapshot_digest"])))
                if snapshot is None or any(p[key] != row[key] for key in ("event_id", "event_type", "task_id", "snapshot_id", "snapshot_digest", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "occurred_at")):
                    raise ConfigurationError("task override projection or snapshot binding is inconsistent")
                if p["event_type"] == "SET" and (not isinstance(p["plan_binding"], dict) or p["plan_binding"].get("snapshot", {}).get("payload") != snapshot):
                    raise ConfigurationError("task override event plan binding is inconsistent")
                task_groups.setdefault(str(row["task_id"]), []).append(row)
            for rows in task_groups.values():
                ordered_chains(rows, id_key="event_id", predecessor_key="predecessor_event_id", label="task override chain", one_root=True)
            summary["task_override_snapshots"] = [str(row["payload_sha256"]) for row in snapshot_rows]
            summary["task_overrides"] = [str(row["payload_sha256"]) for row in task_rows]
            # Schema-21 replay binds the nested preview and every immutable
            # filesystem/member projection back to the EnvironmentSpec and
            # host-binding evidence.  It remains read-only and has no saga
            # execution transition because PREPARED is the only durable state.
            saga_rows = list(connection.execute("SELECT * FROM environment_sagas ORDER BY sequence_id"))
            saga_ids: set[str] = set()
            for row in saga_rows:
                try:
                    body = json.loads(str(row["payload_json"]))
                except (TypeError, json.JSONDecodeError) as exc:
                    raise ConfigurationError("environment saga payload is malformed") from exc
                if (not isinstance(body, dict) or set(body) not in ({"preview", "state", "inspection_digest", "confirmation_digest"}, {"preview", "state", "inspection_digest", "confirmation_digest", "check_catalog_digest"}, {"preview", "state", "inspection_digest", "confirmation_digest", "authority_digest", "check_catalog_digest"}) or
                        row["schema_version"] != "1.0" or
                        row["state"] != "PREPARED" or body["state"] != "PREPARED" or
                        ("check_catalog_digest" in body and (not isinstance(body["check_catalog_digest"], str) or not re.fullmatch(r"[0-9a-f]{64}", body["check_catalog_digest"]))) or
                        canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or
                        hashlib.sha256(canonical_json_bytes(body)).hexdigest() != row["payload_sha256"]):
                    raise ConfigurationError("environment saga payload/projection is inconsistent")
                from .environment_preview import EnvironmentInspection, EnvironmentPreview
                preview = EnvironmentPreview.from_object(body["preview"])
                inspection = EnvironmentInspection.from_object(preview.envelope["payload"]["inspection"])
                spec = EnvironmentSpec.from_object(preview.envelope["payload"]["environment_spec"])
                if (row["environment_id"], row["spec_digest"], row["preview_id"], row["preview_digest"], row["inspection_digest"], body["inspection_digest"], row["confirmation_digest"], body["confirmation_digest"]) != (spec.envelope.object_id, spec.digest, preview.envelope["object_id"], preview.digest, inspection.digest, inspection.digest, preview.digest, preview.digest):
                    raise ConfigurationError("environment saga nested preview binding is inconsistent")
                if environments.get(spec.envelope.object_id) is None or environments[spec.envelope.object_id].digest != spec.digest:
                    raise ConfigurationError("environment saga specification is unknown")
                audits = list(connection.execute("SELECT actor,reason,details_json FROM audit_events WHERE event_type='ENVIRONMENT_SAGA_PREPARED'"))
                matching = []
                for audit in audits:
                    try:
                        details = json.loads(str(audit["details_json"]))
                    except (TypeError, json.JSONDecodeError) as exc:
                        raise ConfigurationError("environment saga audit is malformed") from exc
                    if isinstance(details, dict) and details.get("saga_id") == row["saga_id"]:
                        matching.append((audit, details))
                if len(matching) != 1 or matching[0][0]["actor"] != row["recorded_by"] or matching[0][0]["reason"] != row["reason"] or matching[0][1] != {"saga_id": row["saga_id"], "environment_id": row["environment_id"], "spec_digest": row["spec_digest"], "member_count": len(inspection.envelope["payload"]["members"]), "preview_digest": row["preview_digest"]}:
                    raise ConfigurationError("environment saga canonical audit is missing or inconsistent")
                metadata(row); saga_ids.add(str(row["saga_id"]))
            saga_member_rows = list(connection.execute("SELECT * FROM saga_members ORDER BY sequence_id"))
            if {str(row["saga_id"]) for row in saga_member_rows} - saga_ids:
                raise ConfigurationError("environment saga member has unknown saga")
            counts: dict[str, int] = {}
            for row in saga_member_rows:
                saga = next(item for item in saga_rows if str(item["saga_id"]) == str(row["saga_id"]))
                spec = environments.get(str(row["environment_id"]))
                binding = connection.execute("SELECT * FROM environment_host_bindings WHERE binding_id=? AND environment_id=? AND member_id=?", (row["binding_id"], row["environment_id"], row["member_id"])).fetchone()
                expected = next((item for item in EnvironmentInspection.from_object(EnvironmentPreview.from_object(json.loads(str(saga["payload_json"]))["preview"]).envelope["payload"]["inspection"]).envelope["payload"]["members"] if item["member_id"] == row["member_id"]), None)
                if (spec is None or expected is None or spec.digest != row["spec_digest"] or binding is None or binding["host_path"] != row["path"] or
                        row["dirty"] != 0 or row["environment_id"] != saga["environment_id"] or row["spec_digest"] != saga["spec_digest"] or
                        any(row[key] != expected[key] for key in ("repository_id", "path", "device", "inode", "ref", "base_sha", "head_sha", "context_digest", "registry_digest")) or
                        row["policy_digest"] != EnvironmentInspection.from_object(EnvironmentPreview.from_object(json.loads(str(saga["payload_json"]))["preview"]).envelope["payload"]["inspection"]).envelope["payload"]["policy"]["policy_digest"]):
                    raise ConfigurationError("environment saga member projection is inconsistent")
                counts[str(row["saga_id"])] = counts.get(str(row["saga_id"]), 0) + 1
            if any(counts.get(saga_id, 0) != len(EnvironmentInspection.from_object(EnvironmentPreview.from_object(json.loads(str(next(item for item in saga_rows if str(item["saga_id"]) == saga_id)["payload_json"]))["preview"]).envelope["payload"]["inspection"]).envelope["payload"]["members"]) for saga_id in saga_ids):
                raise ConfigurationError("environment saga has no members")
            summary["environment_sagas"] = [str(row["payload_sha256"]) for row in saga_rows]
            summary["saga_members"] = [str(row["binding_id"]) for row in saga_member_rows]
            executions = list(connection.execute("SELECT * FROM environment_executions ORDER BY sequence_id"))
            for execution in executions:
                saga = connection.execute("SELECT payload_json,payload_sha256 FROM environment_sagas WHERE saga_id=? AND payload_sha256=?", (execution["saga_id"], execution["saga_digest"])).fetchone()
                try:
                    if saga is None: raise KeyError("saga")
                    spec = EnvironmentSpec.from_object(json.loads(str(saga["payload_json"]))["preview"]["payload"]["environment_spec"])
                except (TypeError, KeyError, json.JSONDecodeError, ConfigurationError) as exc:
                    raise ConfigurationError("environment execution has no exact saga projection") from exc
                self._validate_execution_composite(connection, execution, spec)
            if executions:
                summary["environment_executions"] = [str(row["payload_sha256"]) for row in executions]
            # Schema 23 readiness is a separate immutable composite; it must
            # never be inferred from a caller-authored ManualPublicationRecord.
            intents = list(connection.execute("SELECT * FROM environment_publication_intents ORDER BY sequence_id"))
            observations = list(connection.execute("SELECT * FROM environment_publication_observations ORDER BY sequence_id"))
            for intent in intents:
                try: payload = json.loads(str(intent["payload_json"]))
                except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("publication intent payload is malformed") from exc
                projected = {key: intent[key] for key in intent.keys() if key not in {"sequence_id", "schema_version", "payload_json", "payload_sha256", "effective_policy_digest"}}
                if (not isinstance(payload, dict) or payload != projected or hashlib.sha256(canonical_json_bytes(payload)).hexdigest() != intent["payload_sha256"]
                        or intent["schema_version"] != "1.0" or intent["integration_status"] != "SIMULATED" or intent["root_receipt_state"] != "PENDING"):
                    raise ConfigurationError("publication intent projection is inconsistent")
                root = connection.execute("SELECT * FROM manual_publication_records WHERE publication_id=?", (intent["publication_id"],)).fetchone()
                task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (intent["task_id"],)).fetchone()
                binding = connection.execute("SELECT base_sha,environment_id,repository_id FROM environment_attempt_bindings WHERE execution_id=? AND node_id=? AND task_id=? AND attempt_id=?", (intent["execution_id"], intent["node_id"], intent["task_id"], intent["attempt_id"])).fetchone()
                execution = connection.execute("SELECT environment_id FROM environment_executions WHERE execution_id=?", (intent["execution_id"],)).fetchone()
                review = connection.execute("SELECT payload_sha256,decision,execution_id,node_id,task_id,attempt_id FROM environment_review_invocations WHERE invocation_id=?", (intent["review_invocation_id"],)).fetchone()
                job = connection.execute("SELECT status,integration_sha,candidate_sha,repository_id,task_id,attempt_id,verification_json FROM integration_jobs WHERE integration_job_id=?", (intent["integration_job_id"],)).fetchone()
                try:
                    root_payload = json.loads(str(root["payload_json"])) if root is not None else None
                    root_valid = root is not None and isinstance(root_payload, dict) and hashlib.sha256(canonical_json_bytes(root_payload)).hexdigest() == root["payload_sha256"]
                except (TypeError, json.JSONDecodeError):
                    root_valid = False
                shared = ("publication_id","environment_id","repository_id","base_sha","candidate_sha","integration_sha","expected_remote","expected_ref","command_digest","checklist_digest","change_digest","evidence_digest","expires_at")
                try:
                    evidence_digest = hashlib.sha256(canonical_json_bytes(json.loads(str(job["verification_json"])))).hexdigest() if job is not None else None
                except (TypeError, json.JSONDecodeError):
                    evidence_digest = None
                if (not root_valid or any(root_payload.get(key) != intent[key] for key in shared) or root_payload.get("observed_at") != intent["approved_at"] or root_payload.get("actor") != intent["approved_by"] or root["recorded_by"] != intent["approved_by"] or root["reason"] != intent["reason"] or root_payload.get("observed_ref") is not None or root_payload.get("attestation") is not None or root_payload.get("verification_evidence_digest") is not None or root_payload.get("divergence_reason") is not None or root_payload.get("supersedes_record_id") is not None or root["receipt_state"] != "PENDING" or task is None or task["state"] != "READY_FOR_MANUAL_PUBLICATION"
                        or execution is None or execution["environment_id"] != intent["environment_id"] or binding is None or binding["base_sha"] != intent["base_sha"] or binding["environment_id"] != intent["environment_id"] or binding["repository_id"] != intent["repository_id"]
                        or review is None or review["decision"] != "PASSED" or review["payload_sha256"] != intent["review_invocation_digest"] or review["execution_id"] != intent["execution_id"] or review["node_id"] != intent["node_id"] or review["task_id"] != intent["task_id"] or review["attempt_id"] != intent["attempt_id"]
                        or job is None or job["status"] != "SIMULATED" or job["integration_sha"] != intent["integration_sha"] or job["candidate_sha"] != intent["candidate_sha"] or job["repository_id"] != intent["repository_id"] or job["task_id"] != intent["task_id"] or job["attempt_id"] != intent["attempt_id"] or evidence_digest != intent["integration_evidence_digest"]):
                    raise ConfigurationError("publication readiness composite is inconsistent")
                audits = list(connection.execute("SELECT details_json FROM audit_events WHERE event_type='ENVIRONMENT_LOCAL_PUBLICATION_APPROVED' AND task_id=?", (intent["task_id"],)))
                matched = []
                for audit in audits:
                    try: details = json.loads(str(audit["details_json"]))
                    except (TypeError, json.JSONDecodeError): continue
                    expected_audit = {"intent_id":intent["intent_id"],"publication_id":intent["publication_id"],"plan_digest":intent["plan_digest"],"command_digest":intent["command_digest"],"checklist_digest":intent["checklist_digest"],"change_digest":intent["change_digest"],"evidence_digest":intent["evidence_digest"]}
                    if details == expected_audit:
                        matched.append(details)
                if len(matched) != 1:
                    raise ConfigurationError("publication readiness audit is inconsistent")
                ledger_audits = list(connection.execute("SELECT details_json FROM audit_events WHERE event_type='CONTRACT_LEDGER_APPENDED'"))
                if sum(1 for audit in ledger_audits if isinstance(json.loads(str(audit["details_json"])), dict) and json.loads(str(audit["details_json"])).get("kind") == "manual_publication_records" and json.loads(str(audit["details_json"])).get("id") == intent["publication_id"] and json.loads(str(audit["details_json"])).get("digest") == root["payload_sha256"]) != 1:
                    raise ConfigurationError("publication root ledger audit is inconsistent")
            for observation in observations:
                try: payload = json.loads(str(observation["payload_json"]))
                except (TypeError, json.JSONDecodeError) as exc: raise ConfigurationError("publication observation payload is malformed") from exc
                projected = {key: observation[key] for key in observation.keys() if key not in {"sequence_id","schema_version","payload_json","payload_sha256"}}
                if not isinstance(payload,dict) or payload != projected or hashlib.sha256(canonical_json_bytes(payload)).hexdigest() != observation["payload_sha256"]:
                    raise ConfigurationError("publication observation projection is inconsistent")
                intent = connection.execute("SELECT * FROM environment_publication_intents WHERE intent_id=?", (observation["intent_id"],)).fetchone()
                successor = connection.execute("SELECT * FROM manual_publication_records WHERE publication_id=?", (observation["publication_id"],)).fetchone()
                predecessor = connection.execute("SELECT * FROM manual_publication_records WHERE publication_id=?", (observation["predecessor_publication_id"],)).fetchone()
                expected_state = {"RECORDED":"RECORDED","MATCH":"VERIFIED","DIVERGED":"DIVERGED","UNKNOWN":"UNKNOWN"}.get(observation["outcome"])
                try: successor_payload=json.loads(str(successor["payload_json"])) if successor is not None else None
                except (TypeError,json.JSONDecodeError): successor_payload=None
                try:
                    started = datetime.fromisoformat(str(observation["started_at"]).replace("Z","+00:00")); completed = datetime.fromisoformat(str(observation["completed_at"]).replace("Z","+00:00"))
                    if started.tzinfo is None or completed.tzinfo is None or completed < started: raise ValueError("time")
                except (TypeError,ValueError):
                    raise ConfigurationError("publication observation timestamps are invalid")
                attestation = successor_payload.get("attestation") if isinstance(successor_payload,dict) else None
                expected_request = hashlib.sha256(canonical_json_bytes({"intent_id":observation["intent_id"],"request_key":observation["request_key"],"actor":observation["actor"],"reason":observation["reason"],"kind":observation["observation_kind"],"attestation":attestation})).hexdigest()
                expected_evidence = hashlib.sha256(canonical_json_bytes({"kind":observation["observation_kind"],"outcome":observation["outcome"],"request_digest":observation["request_digest"],"observed_sha":observation["observed_sha"],"attestation":attestation})).hexdigest()
                shared=("environment_id","repository_id","base_sha","candidate_sha","integration_sha","expected_remote","expected_ref","command_digest","checklist_digest","change_digest","evidence_digest","expires_at")
                expected_evidence_projection = observation["evidence_digest"]
                bad_successor = successor_payload is None or any(successor_payload.get(key) != intent[key] for key in shared) or successor_payload.get("publication_id") != observation["publication_id"] or successor_payload.get("supersedes_record_id") != observation["predecessor_publication_id"] or successor_payload.get("observed_at") != observation["completed_at"] or successor_payload.get("actor") != observation["actor"] or successor["recorded_by"] != observation["actor"] or successor["reason"] != observation["reason"]
                if observation["outcome"] == "RECORDED": bad_successor = bad_successor or successor_payload.get("attestation") is None or successor_payload.get("observed_ref") is not None or successor_payload.get("verification_evidence_digest") is not None
                elif observation["outcome"] in {"MATCH","DIVERGED"}: bad_successor = bad_successor or successor_payload.get("verification_evidence_digest") != expected_evidence_projection or successor_payload.get("observed_ref") != observation["observed_sha"]
                elif observation["outcome"] == "UNKNOWN": bad_successor = bad_successor or successor_payload.get("observed_ref") is not None or successor_payload.get("verification_evidence_digest") is not None
                if intent is None or successor is None or predecessor is None or observation["request_digest"] != expected_request or observation["evidence_digest"] != expected_evidence or (observation["observation_kind"] == "ATTESTATION" and observation["attestation_digest"] != hashlib.sha256(canonical_json_bytes(attestation)).hexdigest()) or bad_successor or observation["environment_id"] != intent["environment_id"] or observation["repository_id"] != intent["repository_id"] or successor["predecessor_publication_id"] != observation["predecessor_publication_id"] or successor["receipt_state"] != expected_state or observation["receipt_state"] != expected_state:
                    raise ConfigurationError("publication observation chain is inconsistent")
                audits = list(connection.execute("SELECT details_json FROM audit_events WHERE event_type=?", ("ENVIRONMENT_PUBLICATION_ATTESTED" if observation["observation_kind"] == "ATTESTATION" else "ENVIRONMENT_PUBLICATION_OBSERVED",)))
                expected_operational_audit = {"intent_id":observation["intent_id"],"publication_id":observation["publication_id"],"request_digest":observation["request_digest"],"evidence_digest":observation["evidence_digest"]}
                matching = []
                for audit in audits:
                    try: details=json.loads(str(audit["details_json"]))
                    except (TypeError,json.JSONDecodeError): continue
                    if details == expected_operational_audit: matching.append(details)
                if len(matching) != 1: raise ConfigurationError("publication observation audit is inconsistent")
                ledger_matches = []
                for audit in connection.execute("SELECT details_json FROM audit_events WHERE event_type='CONTRACT_LEDGER_APPENDED'"):
                    try: details=json.loads(str(audit["details_json"]))
                    except (TypeError,json.JSONDecodeError): continue
                    if details == {"kind":"manual_publication_records","id":observation["publication_id"],"digest":successor["payload_sha256"],"source":"NATIVE"}: ledger_matches.append(details)
                if len(ledger_matches) != 1: raise ConfigurationError("publication successor ledger audit is inconsistent")
                if observation["observation_kind"] == "REMOTE_LOOKUP":
                    git = shutil.which("git")
                    repository = connection.execute(
                        "SELECT local_checkout,remote_url,authoritative_remote FROM repositories WHERE repository_id=?",
                        (intent["repository_id"],),
                    ).fetchone()
                    probe_remote = intent["expected_remote"]
                    if repository is not None and repository["authoritative_remote"] == intent["expected_remote"] and remote_url_digest(str(repository["remote_url"])) == intent["expected_remote_url_digest"]:
                        # Local observations are pinned to the exact canonical
                        # registered target, never the mutable remote alias.
                        probe_remote = local_publication_target(str(repository["remote_url"])) or probe_remote
                    from .gitops import GitCoordinator
                    hardened = [word for item in GitCoordinator.hardened_config for word in ("-c", item)]
                    # The probe as it runs now (hardened settings, the remote after --), and as an earlier release recorded it (an older observation still replays).
                    expected_argvs = ([[str(Path(git).resolve()),"-c","credential.helper=",*hardened,"-C",str(repository["local_checkout"]),"ls-remote","--refs","--",probe_remote,intent["expected_ref"]],
                                       [str(Path(git).resolve()),"-c","credential.helper=","-C",str(repository["local_checkout"]),"ls-remote","--refs",probe_remote,intent["expected_ref"]]]
                                      if git and repository is not None else [])
                    if observation["probe_argv_digest"] not in {hashlib.sha256(canonical_json_bytes(argv)).hexdigest() for argv in expected_argvs}:
                        raise ConfigurationError("publication observation probe binding is inconsistent")
            for intent in intents:
                successors = []
                current = intent["publication_id"]
                while True:
                    children = list(connection.execute("SELECT publication_id FROM manual_publication_records WHERE predecessor_publication_id=?", (current,)))
                    if not children: break
                    if len(children) != 1: raise ConfigurationError("publication successor chain is forked")
                    current = children[0]["publication_id"]; successors.append(current)
                observed = {str(row["publication_id"]) for row in observations if row["intent_id"] == intent["intent_id"]}
                if set(successors) != observed:
                    raise ConfigurationError("publication successor lacks exact observation")
            if intents:
                summary["environment_publication_intents"] = [str(row["payload_sha256"]) for row in intents]
        return summary

    def import_legacy_repository_environment(self, *, host_checkout: str | None, actor: str, reason: str, **facts: Any) -> EnvironmentSpec:
        """Atomically append a legacy environment and its optional host binding.

        The host binding is operational metadata rather than part of the
        environment digest.  A changed binding therefore appends a successor;
        an exact retry is a no-op, including for audit evidence.
        """
        item, _ = legacy_repository_environment(host_checkout=host_checkout, **facts)
        item = self._validated(item, EnvironmentSpec.from_object)
        repository_id, member_id = facts.get("repository_id"), facts.get("member_id")
        repositories = item.envelope.payload["repositories"]
        if (
            not isinstance(repository_id, str)
            or not isinstance(member_id, str)
            or len(repositories) != 1
            or repositories[0]["repository_id"] != repository_id
            or repositories[0]["member_id"] != member_id
        ):
            raise ConfigurationError("legacy repository facts do not match environment member")
        normalized_path = self._normalized_host_path(host_checkout) if host_checkout is not None else None
        with self.db.transaction() as connection:
            stored, _ = self._append_on_connection(
                connection, table="environment_specs", id_column="environment_id",
                item=item, projections={}, source="LEGACY_ADAPTER",
                legacy_repository_id=repository_id, actor=actor, reason=reason,
            )
            if normalized_path is None:
                return stored
            head = self._binding_head_on_connection(
                connection, environment_id=stored.envelope.object_id, member_id=member_id,
            )
            if head is not None and str(head["host_path"]) == normalized_path:
                return stored
            predecessor = str(head["binding_id"]) if head is not None else None
            binding_seed = canonical_json_bytes({
                "environment_id": stored.envelope.object_id,
                "member_id": member_id,
                "host_path": normalized_path,
                "predecessor_binding_id": predecessor,
            })
            binding_id = "binding-" + hashlib.sha256(binding_seed).hexdigest()[:40]
            self._append_environment_host_binding_on_connection(
                connection, binding_id=binding_id, environment=stored,
                member_id=member_id, host_path=normalized_path,
                predecessor_binding_id=predecessor, actor=actor, reason=reason,
            )
        return stored
