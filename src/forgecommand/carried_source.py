"""The one ledger-level resolver for carried qualification records (FC-QT-ADMIN A2.1 r2).

A QualificationRecord with ``carried_from`` is judged live against its source record: the source is looked up by id AND payload digest, its own manifest and events
are read, a later FAIL is looked for, and (for ``WITHIN_NEW_LIMITS``) its digest-checked evidence supplies each case's recorded time.  The pure rule is
``environment_contracts.qualification_availability``; this module only gathers what it judges.  Every caller that decides whether a record is available
(fleet lifecycle, the contract ledger, the assistant adapter ledger, the qualification gate) goes through ``availability`` here, so they cannot disagree.

A caller reads through ``query(sql, parameters) -> rows``.  Anything that cannot be read, parsed or verified yields no source, and a carried record with no source is
UNAVAILABLE (fail closed).  A record without ``carried_from`` never touches the source tables: it is judged exactly as before.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping, Sequence

from . import qualification_suite as suite
from .environment_contracts import (CaseTime, CarriedSource, FleetManifest, QualificationEvent, QualificationRecord, _time,
                                    qualification_availability)
from .errors import ConfigurationError

Query = Callable[[str, tuple[Any, ...]], Iterable[Mapping[str, Any]]]
EvidenceReader = Callable[[QualificationRecord], "bytes | None"]

_evidence_reader: EvidenceReader | None = None


def set_evidence_reader(reader: EvidenceReader | None) -> None:
    """Install (or clear) the process's reader of a record's evidence file: ``reader(record)`` returns the file's bytes or None.  The bytes are digest-checked here, so a
    reader only has to find the file.  With none installed, no case time is ever known and ``WITHIN_NEW_LIMITS`` records are UNAVAILABLE (fail closed)."""
    global _evidence_reader
    _evidence_reader = reader


def connection_query(connection: Any) -> Query:
    """A ``Query`` over an open SQLite connection."""
    return lambda sql, parameters=(): connection.execute(sql, parameters).fetchall()


def overtaken_roles(query: Query, record: QualificationRecord, *, now: datetime) -> frozenset[str]:
    """The roles of ``record`` that a later FAIL overtakes (QF-6f): a FAIL for the same manifest/capability/suite id and version, observed after this record and not after
    ``now``, overtakes the record for each role it shares with it.  A FAIL naming none of the record's roles overtakes nothing; a FAIL naming exactly its roles overtakes all of
    them, as before.

    FC-48a: a FAIL that names an agent program overtakes only records that name the same one (a failure of tool B says nothing about tool A);
    a FAIL that names none overtakes every record, as before (fail closed)."""
    p = record.envelope.payload
    tool = p.get("agent_tool")
    observed = _time(p["observed_at"], "observed_at")
    roles = set(p["roles"])
    overtaken: set[str] = set()
    for row in query("SELECT payload_json FROM qualification_records WHERE capability_id=? AND manifest_digest=? AND suite_id=? AND suite_version=? AND result='FAIL'",
                     (p["capability_id"], p["manifest_digest"], p["suite_id"], p["suite_version"])):
        other = json.loads(str(row["payload_json"]))
        if observed < _time(other["observed_at"], "observed_at") <= now and (other.get("agent_tool") is None or other["agent_tool"] == tool):
            overtaken |= roles & set(other["roles"])
    return frozenset(overtaken)


def later_fail(query: Query, record: QualificationRecord, *, now: datetime, role: str | None = None) -> bool:
    """Does a later FAIL overtake this record (``overtaken_roles``)?  With ``role`` it is that role that is judged; with none the caller cannot name the role, so any overlap
    overtakes (fail closed)."""
    overtaken = overtaken_roles(query, record, now=now)
    if role is None or role not in record.envelope.payload["roles"]:     # a role the record does not cover is not a role it can vouch for: judge fail closed
        return bool(overtaken)
    return role in overtaken


def _limit_key(role: str) -> str:
    """The time limit that bounds one role's case, as the qualification run applies them: the answer role, the job roles (and vision) and the agent roles each have their own."""
    if role == suite.ANSWER_ROLE:
        return "answer_case_seconds"
    if role == suite.VISION_ROLE or role in suite.JOB_ROLES:
        return "job_case_seconds"
    return "worker_case_seconds"


def _whole(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _timed(case: Mapping[str, Any]) -> list[CaseTime | None]:
    """The case's own time and that of every nested ``details.cases`` item that carries one (None where the case itself records none)."""
    details = case.get("details") or {}
    own = (_whole(details.get("elapsed_seconds")), _whole(details.get("elapsed_ms")))
    items: list[tuple[int | None, int | None]] = [own]
    nested = details.get("cases")
    if isinstance(nested, list):
        for sub in nested:
            sub_details = sub if isinstance(sub, Mapping) else {}
            pair = (_whole(sub_details.get("elapsed_seconds")), _whole(sub_details.get("elapsed_ms")))
            if pair != (None, None):
                items.append(pair)
    return [None if pair == (None, None) else CaseTime("", *pair) for pair in items]


def _upper_ms(item: CaseTime) -> int:
    """The most this time can be, in ms: the exact reading, or the end of its whole second."""
    return item.elapsed_ms if item.elapsed_ms is not None else (item.seconds or 0) * 1000 + 999


def _slowest(limit_key: str, items: list[CaseTime | None]) -> CaseTime:
    """The slowest of a role's cases; any case with no recorded time makes the role unknown (it never fits).  Never under-states a time."""
    if not items or any(item is None for item in items):
        return CaseTime(limit_key)
    worst = max((item for item in items if item is not None), key=_upper_ms)
    return CaseTime(limit_key, worst.seconds, worst.elapsed_ms)


def case_times(record: QualificationRecord, reader: EvidenceReader | None) -> tuple[CaseTime, ...] | None:
    """Each case's recorded time for a record's roles, from its evidence file, or None when the file cannot be read, does not hash to the record's ``evidence_digest``,
    is not the run evidence, or lacks the completion case or any stated role's case.  A case whose time is not recorded is returned with no time (it never fits a limit)."""
    if reader is None:
        return None
    try:
        data = reader(record)
        if not isinstance(data, bytes) or hashlib.sha256(data).hexdigest() != record.envelope.payload["evidence_digest"]:
            return None
        cases = json.loads(data.decode("utf-8")).get("cases")
        if not isinstance(cases, list):
            return None
        by_role: dict[str, list[Mapping[str, Any]]] = {}
        completion: Mapping[str, Any] | None = None
        for case in cases:
            if case.get("id") == "C2":
                completion = case
            elif isinstance(case.get("role"), str):
                by_role.setdefault(case["role"], []).append(case)
        roles = record.envelope.payload["roles"]
        if completion is None or any(role not in by_role for role in roles):
            return None
        found: list[CaseTime] = []
        details = completion.get("details") or {}
        found.append(CaseTime("completion_seconds", _whole(details.get("elapsed_seconds")), _whole(details.get("elapsed_ms", details.get("latency_ms")))))
        for role in roles:
            found.append(_slowest(_limit_key(role), [item for case in by_role[role] for item in _timed(case)]))
        return tuple(found)
    except (AttributeError, TypeError, ValueError, KeyError, OSError, UnicodeError):
        return None


def resolve_source(query: Query, record: QualificationRecord, *, now: datetime, reader: EvidenceReader | None = None) -> CarriedSource | None:
    """The source of a carried record, or None when the record carries nothing or the source cannot be fully resolved and verified."""
    carried = record.envelope.payload.get("carried_from")
    if carried is None:
        return None
    try:
        rows = list(query("SELECT schema_version,qualification_id,payload_json,payload_sha256 FROM qualification_records WHERE qualification_id=? AND payload_sha256=?",
                          (carried["record_id"], carried["record_payload_sha256"])))
        if len(rows) != 1:
            return None
        source = QualificationRecord.from_object({"schema_version": rows[0]["schema_version"], "object_id": rows[0]["qualification_id"],
                                                  "payload": json.loads(str(rows[0]["payload_json"])), "payload_sha256": rows[0]["payload_sha256"]})
        manifests = list(query("SELECT schema_version,fleet_id,payload_json,payload_sha256 FROM fleet_manifests WHERE payload_sha256=?", (carried["manifest_digest"],)))
        if len(manifests) != 1:
            return None
        manifest = FleetManifest.from_object({"schema_version": manifests[0]["schema_version"], "object_id": manifests[0]["fleet_id"],
                                              "payload": json.loads(str(manifests[0]["payload_json"])), "payload_sha256": manifests[0]["payload_sha256"]})
        events = tuple(QualificationEvent.from_object({"schema_version": row["schema_version"], "object_id": row["event_id"], "payload": json.loads(str(row["payload_json"])),
                                                       "payload_sha256": row["payload_sha256"]})
                       for row in query("SELECT * FROM qualification_events WHERE record_id=? ORDER BY sequence_id", (source.envelope.object_id,)))
        times = case_times(source, reader if reader is not None else _evidence_reader) if carried["basis"] == "WITHIN_NEW_LIMITS" else None
        # QF-6f: the source is overtaken when a later FAIL overlaps the CARRIED record's roles (a FAIL of a role the carried record does not cover leaves it alone)
        overtaken = overtaken_roles(query, source, now=now) & set(record.envelope.payload["roles"])
        return CarriedSource(source, manifest, events, bool(overtaken), times)
    except (ConfigurationError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def availability(query: Query, record: QualificationRecord, manifest: FleetManifest, events: Sequence[QualificationEvent], *, now: datetime,
                 reader: EvidenceReader | None = None) -> str:
    """AVAILABLE or UNAVAILABLE for ``record`` against ``manifest``: the one judgement every ledger caller uses.  Only a carried record resolves a source."""
    source = resolve_source(query, record, now=now, reader=reader) if "carried_from" in record.envelope.payload else None
    return qualification_availability(record, manifest, events, now=now, source=source)
