"""FC-QT-ADMIN QTA-b1: a QualificationRecord may be carried from another record (``carried_from``) and is judged live against its resolved source.

Nothing in a carried record is trusted: the source is found by id and payload digest, must itself be available by the full rule (events and a later FAIL), every
copied field must equal it, and the basis (``LIMITS_RAISED`` or ``WITHIN_NEW_LIMITS``) is checked against the new manifest's limits.  A record without
``carried_from`` is judged exactly as before.  The ledger callers all go through one resolver, so they agree on one carried record.
"""
from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from jsonschema import Draft202012Validator

from forgecommand import __version__, carried_source
from forgecommand import qualification_suite as suite
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import Database
from forgecommand.environment_contracts import (CarriedSource, CaseTime, FleetManifest, QualificationEvent, QualificationRecord, effective_time_limits,
                                                payload_sha256, qualification_availability)
from forgecommand.errors import ConfigurationError
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.qualification_gate import record_usable_on_connection
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from tests import fast_fixtures
from tests.test_environment_contracts import envelope, fleet_body, qualification_body

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 9, 24, 13, tzinfo=UTC)
DEFAULTS = {"completion_seconds": 120, "answer_case_seconds": 180, "job_case_seconds": 240, "worker_case_seconds": 900}
RAISED = {"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}
LOWERED = {**RAISED, "worker_case_seconds": 600}           # one limit under the source's 900, the rest raised
SCHEMAS = {"packaged": ROOT / "src/forgecommand/schemas/qualification-record-v1.schema.json", "root": ROOT / "schemas/qualification-record-v1.schema.json"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def manifest(limits: dict | None = None) -> FleetManifest:
    body = copy.deepcopy(fleet_body())
    if limits is not None:
        body["payload"]["activation_policy"]["health_policy"]["time_limits"] = limits
        body["payload_sha256"] = payload_sha256(body["payload"])
    return FleetManifest.from_object(body)


def evidence_bytes(*, worker_seconds: int | None = 100, worker_ms: int | None = None, completion_ms: int | None = 500, with_worker: bool = True, with_completion: bool = True) -> bytes:
    cases: list[dict] = [{"id": "C1", "name": "catalog", "role": None, "result": "PASS", "details": {}}]
    if with_completion:
        cases.append({"id": "C2", "name": "completion", "role": None, "result": "PASS", "details": {} if completion_ms is None else {"latency_ms": completion_ms}})
    if with_worker:
        details: dict = {}
        if worker_seconds is not None:
            details["elapsed_seconds"] = worker_seconds
        if worker_ms is not None:
            details["elapsed_ms"] = worker_ms
        cases.append({"id": "W-complex", "name": "worker", "role": "complex", "result": "PASS", "details": details})
    return json.dumps({"schema": "forgecommand-qualification-evidence/1", "cases": cases}, sort_keys=True).encode("utf-8")


def source_record(source_manifest: FleetManifest, *, stated: bool = True, evidence: bytes | None = None, qualification_id: str = "qualification-one", **changes) -> QualificationRecord:
    body = copy.deepcopy(qualification_body(source_manifest.digest))
    payload = body["payload"]
    payload.update(qualification_id=qualification_id, evidence_digest=hashlib.sha256(evidence if evidence is not None else evidence_bytes()).hexdigest())
    if stated:
        payload["time_limits"] = effective_time_limits(source_manifest.envelope.payload["activation_policy"]["health_policy"])
    payload.update(changes)
    return QualificationRecord.from_object(envelope(qualification_id, payload))


def carried_record(source: QualificationRecord, new_manifest: FleetManifest, basis: str = "LIMITS_RAISED", *, qualification_id: str = "qualification-carried", **changes) -> QualificationRecord:
    payload = copy.deepcopy(source.envelope.payload)
    payload.update(qualification_id=qualification_id, manifest_digest=new_manifest.digest, actor="operator-two",
                   carried_from={"record_id": source.envelope.object_id, "record_payload_sha256": source.digest, "manifest_digest": source.envelope.payload["manifest_digest"], "basis": basis})
    payload.setdefault("time_limits", effective_time_limits(FleetManifest.from_object(fleet_body()).envelope.payload["activation_policy"]["health_policy"]))
    for key, value in changes.items():
        if value is None:
            payload.pop(key, None)
        else:
            payload[key] = value
    return QualificationRecord.from_object(envelope(qualification_id, payload))


def resolved(source: QualificationRecord, source_manifest: FleetManifest, evidence: bytes | None = None, *, events=(), later_fail: bool = False, readable: bool = True) -> CarriedSource:
    reader = (lambda _record: evidence if evidence is not None else evidence_bytes()) if readable else None
    return CarriedSource(source, source_manifest, tuple(events), later_fail, carried_source.case_times(source, reader))


def revoked(record: QualificationRecord, event_id: str = "event-one", occurred: str = "2026-09-24T12:30:00+00:00") -> QualificationEvent:
    payload = {"event_id": event_id, "event_type": "REVOKED", "actor": "tester", "reason": "test", "record_id": record.envelope.object_id, "record_payload_sha256": record.digest,
               "occurred_at": occurred, "successor_record_id": None, "successor_payload_sha256": None}
    return QualificationEvent.from_object(envelope(event_id, payload))


class ParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.m1, self.m2 = manifest(), manifest(RAISED)
        self.source = source_record(self.m1)

    def payload_with(self, **changes) -> dict:
        body = copy.deepcopy(carried_record(self.source, self.m2).envelope.payload)
        for key, value in changes.items():
            body[key] = value
        return envelope(body["qualification_id"], body)

    def test_a_carried_record_parses_and_keeps_its_own_digest(self) -> None:
        record = carried_record(self.source, self.m2)
        self.assertEqual("LIMITS_RAISED", record.envelope.payload["carried_from"]["basis"])
        self.assertEqual(record.digest, payload_sha256(record.envelope.payload))

    def test_the_shape_is_closed_and_no_maxima_are_stored(self) -> None:
        good = carried_record(self.source, self.m2).envelope.payload["carried_from"]
        for name, bad in (("basis", {**good, "basis": "WIDER"}), ("stored maxima", {**good, "case_max_seconds": {"completion_seconds": 10}}), ("missing basis", {k: v for k, v in good.items() if k != "basis"}),
                          ("bad digest", {**good, "record_payload_sha256": "xyz"}), ("same manifest", {**good, "manifest_digest": self.m2.digest}), ("self", {**good, "record_id": "qualification-carried"}),
                          ("not an object", "qualification-one")):
            with self.subTest(name), self.assertRaises(ConfigurationError):
                QualificationRecord.from_object(self.payload_with(carried_from=bad))

    def test_a_carried_record_must_state_its_time_limits(self) -> None:
        body = copy.deepcopy(carried_record(self.source, self.m2).envelope.payload)
        del body["time_limits"]
        with self.assertRaises(ConfigurationError):
            QualificationRecord.from_object(envelope(body["qualification_id"], body))

    def test_both_schemas_describe_carried_from_as_the_parser_does(self) -> None:
        schemas = {name: json.loads(path.read_text()) for name, path in SCHEMAS.items()}
        rules = {name: schema["properties"]["payload"]["properties"]["carried_from"] for name, schema in schemas.items()}
        self.assertEqual(rules["packaged"], rules["root"])
        record = carried_record(self.source, self.m2).envelope
        document = {"schema_version": "1.0", "object_id": record.object_id, "payload": record.payload, "payload_sha256": record.payload_sha256}
        for name, schema in schemas.items():
            validator = Draft202012Validator(schema)
            with self.subTest(schema=name):
                if name == "root":      # the root copy predates controller_build (not this slice's to repair); the carried_from rule is what must agree
                    document = copy.deepcopy(document)
                    del document["payload"]["controller_build"]
                self.assertEqual([], list(validator.iter_errors(document)))
                for bad in ({"basis": "WIDER"}, {"case_max_seconds": {"completion_seconds": 10}}, {"record_payload_sha256": "short"}):
                    broken = copy.deepcopy(document)
                    broken["payload"]["carried_from"].update(bad)
                    self.assertTrue(list(validator.iter_errors(broken)), bad)
                missing = copy.deepcopy(document)
                del missing["payload"]["time_limits"]
                self.assertTrue(list(validator.iter_errors(missing)), "a carried record must state time_limits")

    def test_stored_records_keep_their_digest(self) -> None:
        """Widening only: the shipped example (no carried_from, no time_limits) parses to the digest it always had, and stays judged by the ordinary rule."""
        example = json.loads((ROOT / "examples/v1/qualification-record.json").read_text())
        record = QualificationRecord.from_object(example)
        self.assertEqual("05f62d98dc05ca44036b4402f9614f68c2697de21081d7a0a5c308023229ea0b", record.digest)
        self.assertNotIn("carried_from", record.envelope.payload)


class AvailabilityMatrixTests(unittest.TestCase):
    """The pure rule: every row of the QTA-b1 proof matrix."""

    def setUp(self) -> None:
        self.m1, self.m2 = manifest(), manifest(RAISED)
        self.source = source_record(self.m1)
        self.src = resolved(self.source, self.m1)

    def judge(self, record: QualificationRecord, new_manifest: FleetManifest, source: CarriedSource | None, events=()) -> str:
        return qualification_availability(record, new_manifest, list(events), now=NOW, source=source)

    def test_a_record_without_carried_from_is_judged_as_before_and_ignores_any_source(self) -> None:
        self.assertEqual("AVAILABLE", self.judge(self.source, self.m1, None))
        self.assertEqual("AVAILABLE", self.judge(self.source, self.m1, self.src))
        self.assertEqual("UNAVAILABLE", self.judge(self.source, self.m2, self.src), "the manifest digest still binds an ordinary record")
        self.assertEqual("UNAVAILABLE", self.judge(self.source, self.m1, None, [revoked(self.source)]))
        legacy = source_record(self.m1, stated=False)
        self.assertEqual("AVAILABLE", self.judge(legacy, self.m1, None))

    def test_no_source_passed_is_unavailable(self) -> None:
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(self.source, self.m2), self.m2, None))
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(self.source, self.m2, "WITHIN_NEW_LIMITS"), self.m2, None))

    def test_limits_raised_is_available_when_every_limit_is_at_least_the_sources(self) -> None:
        record = carried_record(self.source, self.m2)
        self.assertEqual("AVAILABLE", self.judge(record, self.m2, self.src))
        equal = manifest(DEFAULTS)         # explicit, equal limits: not lower, so it holds
        self.assertEqual("AVAILABLE", self.judge(carried_record(self.source, equal), equal, self.src))

    def test_limits_raised_refuses_any_lowered_limit(self) -> None:
        lowered = manifest(LOWERED)
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(self.source, lowered), lowered, self.src))
        for key in DEFAULTS:
            with self.subTest(key=key):
                one = manifest({**RAISED, key: DEFAULTS[key] - 10})
                self.assertEqual("UNAVAILABLE", self.judge(carried_record(self.source, one), one, self.src))

    def test_within_new_limits_with_case_times_inside(self) -> None:
        lowered = manifest(LOWERED)        # worker limit 600; the recorded worker case took 100 s
        record = carried_record(self.source, lowered, "WITHIN_NEW_LIMITS")
        self.assertEqual("AVAILABLE", self.judge(record, lowered, self.src))

    def test_the_second_boundary_s_plus_one_must_fit(self) -> None:
        """A stored whole second ``s`` means the real time is in [s, s+1): 10 stored is up to 10.99 s, which does not fit a 10 s limit."""
        for seconds, ms, limit, expected in ((10, None, 10, "UNAVAILABLE"), (9, None, 10, "AVAILABLE"), (None, 10900, 10, "UNAVAILABLE"), (None, 10000, 10, "AVAILABLE"),
                                             (9, 10900, 10, "UNAVAILABLE"), (10, 9500, 10, "AVAILABLE")):
            with self.subTest(seconds=seconds, ms=ms, limit=limit):
                evidence = evidence_bytes(worker_seconds=seconds, worker_ms=ms)
                source = source_record(self.m1, evidence=evidence)
                new = manifest({**RAISED, "worker_case_seconds": limit})
                self.assertEqual(expected, self.judge(carried_record(source, new, "WITHIN_NEW_LIMITS"), new, resolved(source, self.m1, evidence)))

    def test_within_new_limits_is_refused_without_case_times_or_with_unverifiable_evidence(self) -> None:
        lowered = manifest(LOWERED)
        record = carried_record(self.source, lowered, "WITHIN_NEW_LIMITS")
        no_time = evidence_bytes(worker_seconds=None)
        source_no_time = source_record(self.m1, evidence=no_time)
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(source_no_time, lowered, "WITHIN_NEW_LIMITS"), lowered, resolved(source_no_time, self.m1, no_time)), "no per-case time")
        self.assertEqual("UNAVAILABLE", self.judge(record, lowered, resolved(self.source, self.m1, readable=False)), "evidence not readable")
        self.assertEqual("UNAVAILABLE", self.judge(record, lowered, resolved(self.source, self.m1, evidence_bytes(worker_seconds=1))), "evidence does not hash to the record's digest")
        for name, evidence in (("no worker case", evidence_bytes(with_worker=False)), ("no completion case", evidence_bytes(with_completion=False)), ("no completion time", evidence_bytes(completion_ms=None))):
            with self.subTest(name):
                source = source_record(self.m1, evidence=evidence)
                self.assertEqual("UNAVAILABLE", self.judge(carried_record(source, lowered, "WITHIN_NEW_LIMITS"), lowered, resolved(source, self.m1, evidence)))
        self.assertEqual("UNAVAILABLE", self.judge(record, lowered, CarriedSource(self.source, self.m1, (), False, ())), "an empty list of case times is not a proof")
        self.assertEqual("UNAVAILABLE", self.judge(record, lowered, CarriedSource(self.source, self.m1, (), False, None)))

    def test_each_case_is_judged_against_its_own_limit_kind(self) -> None:
        evidence = evidence_bytes(worker_seconds=100, completion_ms=60500)     # completion took 60.5 s, so it needs more than 60 s
        source = source_record(self.m1, evidence=evidence)
        src = resolved(source, self.m1, evidence)
        for completion_limit, expected in ((60, "UNAVAILABLE"), (61, "AVAILABLE")):
            with self.subTest(completion_limit=completion_limit):
                new = manifest({**RAISED, "completion_seconds": completion_limit})
                self.assertEqual(expected, self.judge(carried_record(source, new, "WITHIN_NEW_LIMITS"), new, src))
        self.assertEqual([("completion_seconds", None, 60500), ("worker_case_seconds", 100, None)], [(item.limit_key, item.seconds, item.elapsed_ms) for item in src.case_times])

    def test_role_kinds_map_to_the_limits_the_run_applies(self) -> None:
        self.assertEqual(["answer_case_seconds", "job_case_seconds", "job_case_seconds", "job_case_seconds", "job_case_seconds", "worker_case_seconds"],
                         [carried_source._limit_key(role) for role in (suite.ANSWER_ROLE, *suite.JOB_ROLES, suite.VISION_ROLE, "complex")])
        self.assertFalse(CaseTime("bogus_seconds", 1).fits(10_000))

    def test_source_revoked_or_superseded_or_expired_or_overtaken_is_refused(self) -> None:
        record = carried_record(self.source, self.m2)
        self.assertEqual("UNAVAILABLE", self.judge(record, self.m2, resolved(self.source, self.m1, events=[revoked(self.source)])))
        self.assertEqual("UNAVAILABLE", self.judge(record, self.m2, resolved(self.source, self.m1, later_fail=True)), "S3: a later FAIL after carrying")
        expired = source_record(self.m1, expires_at="2026-09-24T12:30:00+00:00")
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(expired, self.m2), self.m2, resolved(expired, self.m1)), "expiry is the source's and never extended")

    def test_source_that_does_not_match_the_named_record_is_refused(self) -> None:
        record = carried_record(self.source, self.m2)
        other = source_record(self.m1, qualification_id="qualification-other")
        self.assertEqual("UNAVAILABLE", self.judge(record, self.m2, resolved(other, self.m1)), "wrong record id")
        edited = source_record(self.m1, kind="STANDARD")
        self.assertEqual("UNAVAILABLE", self.judge(record, self.m2, resolved(edited, self.m1)), "wrong payload digest")
        self.assertEqual("UNAVAILABLE", self.judge(record, self.m2, resolved(self.source, self.m2)), "the source's manifest is not the one named")
        moved = carried_record(self.source, self.m2)
        wrong_manifest = QualificationRecord.from_object(envelope("qualification-carried", {**moved.envelope.payload, "carried_from": {**moved.envelope.payload["carried_from"], "manifest_digest": "e" * 64}}))
        self.assertEqual("UNAVAILABLE", self.judge(wrong_manifest, self.m2, resolved(self.source, self.m1)), "wrong manifest digest")

    def test_every_copied_field_must_equal_the_sources(self) -> None:
        for name, changes in (("expiry extended", {"expires_at": "2026-09-30T12:00:00+00:00"}), ("observed moved", {"observed_at": "2026-09-24T12:30:00+00:00"}), ("kind", {"kind": "STANDARD"}),
                              ("evidence digest", {"evidence_digest": "d" * 64}), ("evidence location", {"evidence_location": "local:qualification/other/evidence.json"}),
                              ("telemetry", {"telemetry": {"oom": False, "restart_count": 0, "latency_ms": 2, "swap_delta_bytes": 0}}), ("controller build dropped", {"controller_build": None}),
                              ("result", {"result": "FAIL"})):
            with self.subTest(name):
                self.assertEqual("UNAVAILABLE", self.judge(carried_record(self.source, self.m2, **changes), self.m2, self.src))

    def test_the_carried_records_time_limits_must_be_the_sources(self) -> None:
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(self.source, self.m2, time_limits=RAISED), self.m2, self.src), "a carried record may not claim the new limits")
        self.assertEqual("AVAILABLE", self.judge(carried_record(self.source, self.m2, time_limits=DEFAULTS), self.m2, self.src))

    def test_a_legacy_source_without_time_limits_means_its_own_manifests_limits(self) -> None:
        legacy = source_record(self.m1, stated=False)
        src = resolved(legacy, self.m1)
        self.assertEqual("AVAILABLE", self.judge(carried_record(legacy, self.m2), self.m2, src))
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(legacy, self.m2, time_limits=RAISED), self.m2, src))
        chosen = manifest({**DEFAULTS, "worker_case_seconds": 1000})     # a legacy source under a manifest that states limits: those are its limits
        legacy_chosen = source_record(chosen, stated=False)
        self.assertEqual("AVAILABLE", self.judge(carried_record(legacy_chosen, self.m2, time_limits={**DEFAULTS, "worker_case_seconds": 1000}), self.m2, resolved(legacy_chosen, chosen)))
        lowered = manifest({**RAISED, "worker_case_seconds": 950})
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(legacy_chosen, lowered, time_limits={**DEFAULTS, "worker_case_seconds": 1000}), lowered, resolved(legacy_chosen, chosen)),
                         "950 is under the source's derived 1000")

    def test_chains_are_refused(self) -> None:
        first = carried_record(self.source, self.m2)
        m3 = manifest({**RAISED, "worker_case_seconds": 2400})
        second = carried_record(first, m3, qualification_id="qualification-chained")
        self.assertEqual("AVAILABLE", self.judge(first, self.m2, self.src))
        self.assertEqual("UNAVAILABLE", self.judge(second, m3, CarriedSource(first, self.m2, (), False, None)), "a carried record is never a source")

    def test_the_carried_records_own_events_and_checks_apply_under_the_new_manifest(self) -> None:
        record = carried_record(self.source, self.m2)
        self.assertEqual("UNAVAILABLE", self.judge(record, self.m2, self.src, [revoked(record)]), "revoked after carrying")
        self.assertEqual("UNAVAILABLE", self.judge(record, self.m1, self.src), "the carried record is bound to the new manifest only")
        with_policy = copy.deepcopy(fleet_body())
        with_policy["payload"]["activation_policy"]["health_policy"].update(max_latency_ms=0, time_limits=RAISED)
        with_policy["payload_sha256"] = payload_sha256(with_policy["payload"])
        strict = FleetManifest.from_object(with_policy)
        self.assertEqual("UNAVAILABLE", self.judge(carried_record(self.source, strict), strict, self.src), "the new manifest's health bounds still apply")


class OvertakenRolesTests(unittest.TestCase):
    """QF-6f: ``carried_source.overtaken_roles`` is the one rule; ``later_fail`` is built on it (the shared function for the gate, the trust check and carried sources)."""
    TOOL_A = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "1", "sha256": "a" * 64}
    TOOL_B = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "2", "sha256": "b" * 64}

    def setUp(self) -> None:
        self.m1 = manifest()
        self.record = source_record(self.m1, roles=["complex", "review"])

    def rows(self, *fails: tuple[list[str], dict | None]):
        out = []
        for roles, tool in fails:
            payload = {"result": "FAIL", "roles": roles, "observed_at": "2026-09-24T12:30:00+00:00"}
            if tool is not None:
                payload["agent_tool"] = tool
            out.append({"payload_json": json.dumps(payload)})
        return lambda *_: out

    def roles(self, *fails, record=None) -> frozenset[str]:
        return carried_source.overtaken_roles(self.rows(*fails), record or self.record, now=NOW)

    def test_overlap_overtakes_the_shared_roles_only(self) -> None:
        self.assertEqual(frozenset({"review"}), self.roles((["review"], None)))
        self.assertEqual(frozenset({"review"}), self.roles((["review", "other"], None)), "roles the record does not cover are ignored")
        self.assertEqual(frozenset({"complex", "review"}), self.roles((["review"], None), (["complex"], None)), "separate FAILs add up")
        self.assertEqual(frozenset({"complex", "review"}), self.roles((["complex", "review"], None)), "an equal role set overtakes all, as before")
        self.assertEqual(frozenset(), self.roles((["other"], None)), "a disjoint FAIL overtakes nothing")

    def test_later_fail_judges_one_role_or_fails_closed_without_one(self) -> None:
        query = self.rows((["review"], None))
        self.assertTrue(carried_source.later_fail(query, self.record, now=NOW, role="review"))
        self.assertFalse(carried_source.later_fail(query, self.record, now=NOW, role="complex"))
        self.assertTrue(carried_source.later_fail(query, self.record, now=NOW), "no role named: any overlap overtakes")
        self.assertFalse(carried_source.later_fail(self.rows((["other"], None)), self.record, now=NOW))
        self.assertTrue(carried_source.later_fail(query, self.record, now=NOW, role="other"), "a role the record does not cover: any overlap overtakes (fail closed)")

    def test_only_a_later_fail_observed_by_now_counts(self) -> None:
        self.assertEqual(frozenset(), carried_source.overtaken_roles(self.rows((["review"], None)), self.record, now=datetime(2026, 9, 24, 12, 15, tzinfo=UTC)))
        earlier = source_record(self.m1, roles=["complex", "review"], observed_at="2026-09-24T12:45:00+00:00")
        self.assertEqual(frozenset(), self.roles((["review"], None), record=earlier), "a FAIL observed before the record does not overtake it")

    def test_the_agent_tool_rule_holds_with_overlap(self) -> None:
        tooled = source_record(self.m1, roles=["complex", "review"], agent_tool=self.TOOL_A)
        self.assertEqual(frozenset({"review"}), self.roles((["review"], self.TOOL_A), record=tooled), "the same tool")
        self.assertEqual(frozenset(), self.roles((["review"], self.TOOL_B), record=tooled), "a FAIL of another tool says nothing about this one")
        self.assertEqual(frozenset({"review"}), self.roles((["review"], None), record=tooled), "a FAIL naming no tool overtakes every record (fail closed)")
        self.assertEqual(frozenset(), self.roles((["review"], self.TOOL_A)), "a FAIL naming a tool does not overtake a record naming none")


class LedgerAgreementTests(unittest.TestCase):
    """The ledger callers (the contract ledger, the Fleet lifecycle and the qualification gate) agree on one carried record; the assistant adapter ledger uses the same resolver."""

    def setUp(self) -> None:
        carried_source.set_evidence_reader(None)
        self.addCleanup(carried_source.set_evidence_reader, None)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "carried.sqlite3")
        self.db.migrate()
        self.ledger = ContractLedger(self.db, audit=self.db.audit, controller_version=__version__, policy_version="test")
        self.life = FleetLifecycle(self.db, self.ledger, audit=self.db.audit, controller_version=__version__, policy_version="test", clock=lambda: NOW, dispatch_grade=lambda *_: None)
        self.m1 = self.ledger.append_fleet(manifest(), actor="tester", reason="import")
        self.evidence = evidence_bytes()
        self.source = self.ledger.append_qualification(source_record(self.m1, evidence=self.evidence), actor="operator-one", reason="record")

    def add_manifest(self, limits: dict) -> FleetManifest:
        return self.ledger.append_fleet(manifest(limits), actor="tester", reason="import")

    def add_carried(self, new: FleetManifest, basis: str = "LIMITS_RAISED", **changes) -> QualificationRecord:
        return self.ledger.append_qualification(carried_record(self.source, new, basis, **changes), actor="operator-two", reason="carry")

    def verdicts(self, record: QualificationRecord, new: FleetManifest) -> tuple[bool, bool, bool]:
        with self.db.connect() as connection:
            gate = record_usable_on_connection(connection, record, new, NOW)
        return (self.ledger.qualification_status(record.envelope.object_id, "fleet-one", now=NOW) == "AVAILABLE", self.life._record_usable(record, new, now=NOW), gate)

    def test_a_raised_carried_record_is_available_everywhere_and_a_lowered_one_nowhere(self) -> None:
        raised = self.add_manifest(RAISED)
        self.assertEqual((True, True, True), self.verdicts(self.add_carried(raised), raised))
        lowered = self.add_manifest(LOWERED)
        self.assertEqual((False, False, False), self.verdicts(self.add_carried(lowered, qualification_id="qualification-lowered"), lowered))

    def test_within_new_limits_follows_the_evidence_reader_the_same_everywhere(self) -> None:
        lowered = self.add_manifest(LOWERED)
        record = self.add_carried(lowered, "WITHIN_NEW_LIMITS")
        self.assertEqual((False, False, False), self.verdicts(record, lowered), "no evidence reader installed: no case time is known")
        carried_source.set_evidence_reader(lambda _record: b"changed bytes")
        self.assertEqual((False, False, False), self.verdicts(record, lowered), "evidence that does not hash to the record's digest")
        carried_source.set_evidence_reader(lambda _record: self.evidence)
        self.assertEqual((True, True, True), self.verdicts(record, lowered))
        tight = self.add_manifest({**LOWERED, "worker_case_seconds": 100})     # the recorded 100 s case needs 101 s
        self.assertEqual((False, False, False), self.verdicts(self.add_carried(tight, "WITHIN_NEW_LIMITS", qualification_id="qualification-tight"), tight))

    def test_a_revoked_source_and_a_later_source_fail_refuse_everywhere(self) -> None:
        raised = self.add_manifest(RAISED)
        record = self.add_carried(raised)
        self.assertEqual((True, True, True), self.verdicts(record, raised))
        failing = copy.deepcopy(qualification_body(self.m1.digest))["payload"]
        failing.update(qualification_id="qualification-fail", result="FAIL", observed_at="2026-09-24T12:30:00+00:00")
        self.ledger.append_qualification(QualificationRecord.from_object(envelope("qualification-fail", failing)), actor="operator-one", reason="later fail")
        self.assertEqual((False, False, False), self.verdicts(record, raised), "S3: the source is overtaken by a later FAIL")
        other = self.add_manifest({**RAISED, "worker_case_seconds": 2400})
        revoke = revoked(self.source)
        self.ledger.append_event(revoke, actor="tester", reason="revoke")
        self.assertEqual((False, False, False), self.verdicts(self.add_carried(other, qualification_id="qualification-other-carried"), other))

    def test_an_unresolvable_source_refuses_everywhere(self) -> None:
        raised = self.add_manifest(RAISED)
        ghost = copy.deepcopy(self.source.envelope.payload)
        ghost.update(qualification_id="qualification-ghost")
        ghost_record = QualificationRecord.from_object(envelope("qualification-ghost", ghost))
        self.assertEqual((False, False, False), self.verdicts(self.add_carried_from(ghost_record, raised, "qualification-ghost-carried"), raised), "no such source stored")
        wrong_sha = carried_record(self.source, raised, qualification_id="qualification-wrong-sha")
        body = copy.deepcopy(wrong_sha.envelope.payload)
        body["carried_from"]["record_payload_sha256"] = "f" * 64
        stored = self.ledger.append_qualification(QualificationRecord.from_object(envelope("qualification-wrong-sha", body)), actor="operator-two", reason="carry")
        self.assertEqual((False, False, False), self.verdicts(stored, raised), "right id, wrong payload digest")

    def add_carried_from(self, source: QualificationRecord, new: FleetManifest, qualification_id: str) -> QualificationRecord:
        return self.ledger.append_qualification(carried_record(source, new, qualification_id=qualification_id), actor="operator-two", reason="carry")

    def test_a_fail_under_the_new_manifest_after_carrying_overtakes_the_carried_record_at_the_gate(self) -> None:
        raised = self.add_manifest(RAISED)
        record = self.add_carried(raised)
        self.assertTrue(self.verdicts(record, raised)[2])
        failing = copy.deepcopy(qualification_body(raised.digest))["payload"]
        failing.update(qualification_id="qualification-new-fail", result="FAIL", observed_at="2026-09-24T12:30:00+00:00")
        self.ledger.append_qualification(QualificationRecord.from_object(envelope("qualification-new-fail", failing)), actor="operator-one", reason="fail under the new manifest")
        self.assertFalse(self.verdicts(record, raised)[2])

    def fail_under(self, manifest_digest: str, roles: list[str], qid: str) -> None:
        failing = copy.deepcopy(qualification_body(manifest_digest))["payload"]
        failing.update(qualification_id=qid, result="FAIL", roles=roles, observed_at="2026-09-24T12:30:00+00:00")
        self.ledger.append_qualification(QualificationRecord.from_object(envelope(qid, failing)), actor="operator-one", reason="later fail")

    def test_an_overlapping_later_source_fail_overtakes_a_carried_record_at_every_caller(self) -> None:
        """QF-6f: a later FAIL of the source overlapping the carried record's roles overtakes it at every caller (a disjoint FAIL is pinned in ``OvertakenRolesTests``,
        since the ledger accepts a FAIL only for roles the manifest requires)."""
        raised = self.add_manifest(RAISED)
        record = self.add_carried(raised)
        self.assertEqual(["complex"], record.envelope.payload["roles"])
        self.assertEqual((True, True, True), self.verdicts(record, raised))
        self.fail_under(self.m1.digest, ["complex"], "qualification-overlap")
        self.assertEqual((False, False, False), self.verdicts(record, raised), "an overlapping FAIL of the source overtakes the carried record")

    def test_an_ordinary_record_is_judged_as_before_by_every_caller(self) -> None:
        self.assertEqual((True, True, True), self.verdicts(self.source, self.m1))

    def test_the_assistant_adapter_ledger_and_every_other_caller_use_the_one_resolver(self) -> None:
        """The assistant adapter binding needs a full activation to run; here, that it and the other callers reach availability only through ``carried_source``."""
        for name in ("adapter_ledger", "contract_ledger", "fleet_lifecycle", "qualification_gate"):
            text = (ROOT / "src/forgecommand" / f"{name}.py").read_text()
            with self.subTest(module=name):
                self.assertNotIn("qualification_availability(", text)
                self.assertIn("carried_source.availability(", text)


if __name__ == "__main__":
    unittest.main()
