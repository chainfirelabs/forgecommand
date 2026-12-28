"""QTA-d2a: a WITHIN_NEW_LIMITS carried record is judged from its real evidence file through the controller's installed reader."""
from __future__ import annotations

import gc
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import __version__, carried_source, qualification_run
from forgecommand.contract_ledger import ContractLedger
from forgecommand.controller import Controller
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.qualification_gate import record_usable_on_connection
from tests import fast_fixtures
from tests.test_carried_records import LOWERED, NOW, carried_record, manifest, source_record


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def evidence(worker: dict | list, completion_ms: int = 500) -> bytes:
    cases = [{"id": "C1", "name": "catalog", "role": None, "result": "PASS", "details": {}},
             {"id": "C2", "name": "completion", "role": None, "result": "PASS", "details": {"latency_ms": completion_ms}}]
    for details in worker if isinstance(worker, list) else [worker]:
        cases.append({"id": "W-complex", "name": "worker", "role": "complex", "result": "PASS", "details": details})
    return json.dumps({"schema": "forgecommand-qualification-evidence/1", "cases": cases}, sort_keys=True).encode()


class EvidenceReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        carried_source.set_evidence_reader(None)
        self.addCleanup(carried_source.set_evidence_reader, None)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
        self.controller = Controller.from_root(root)
        self.run_dir = Path(self.controller.settings.runtime_dir) / "qualification" / "run-one"
        self.run_dir.mkdir(parents=True)
        db = self.controller.db
        self.ledger = ContractLedger(db, audit=db.audit, controller_version=__version__, policy_version="test")
        self.life = FleetLifecycle(db, self.ledger, audit=db.audit, controller_version=__version__, policy_version="test", clock=lambda: NOW, dispatch_grade=lambda *_: None)
        self.m1 = self.ledger.append_fleet(manifest(), actor="tester", reason="import")
        self.n = 0

    def carry(self, data: bytes, limit: int = 10, *, location: str | None = "local:qualification/run-one/evidence.json", write: bool = True):
        """A source record whose evidence is ``data``, carried WITHIN_NEW_LIMITS under a manifest whose worker limit is ``limit``."""
        self.n += 1
        if write:
            (self.run_dir / "evidence.json").write_bytes(data)
        changes = {} if location is None else {"evidence_location": location}
        source = self.ledger.append_qualification(source_record(self.m1, evidence=data, qualification_id=f"source-{self.n}", **changes), actor="operator-one", reason="record")
        new = self.ledger.append_fleet(manifest({**LOWERED, "worker_case_seconds": limit}), actor="tester", reason="import")
        record = self.ledger.append_qualification(carried_record(source, new, "WITHIN_NEW_LIMITS", qualification_id=f"carried-{self.n}"), actor="operator-two", reason="carry")
        return record, new

    def verdict(self, record, new) -> tuple[bool, bool]:
        with self.controller.db.connect() as connection:
            gate = record_usable_on_connection(connection, record, new, NOW)
        return gate, self.life._record_usable(record, new, now=NOW)

    def test_a_real_evidence_file_makes_a_carried_record_available(self) -> None:
        self.assertEqual((True, True), self.verdict(*self.carry(evidence({"elapsed_seconds": 5, "elapsed_ms": 4200}))))

    def test_millisecond_boundary(self) -> None:
        self.assertEqual((False, False), self.verdict(*self.carry(evidence({"elapsed_seconds": 10, "elapsed_ms": 10900}))))
        self.assertEqual((True, True), self.verdict(*self.carry(evidence({"elapsed_seconds": 10, "elapsed_ms": 10000}))))

    def test_old_evidence_judges_by_whole_seconds_plus_one(self) -> None:
        self.assertEqual((True, True), self.verdict(*self.carry(evidence({"elapsed_seconds": 9}))))
        self.assertEqual((False, False), self.verdict(*self.carry(evidence({"elapsed_seconds": 10}))))

    def test_the_slower_of_two_cases_for_a_role_is_judged(self) -> None:
        self.assertEqual((False, False), self.verdict(*self.carry(evidence([{"elapsed_ms": 2000}, {"elapsed_ms": 11000}]))))
        self.assertEqual((False, False), self.verdict(*self.carry(evidence([{"elapsed_ms": 11000}, {"elapsed_ms": 2000}]))))

    def test_a_slow_nested_case_and_an_untimed_role_case_are_refused(self) -> None:
        self.assertEqual((False, False), self.verdict(*self.carry(evidence({"elapsed_ms": 2000, "cases": [{"name": "x", "elapsed_ms": 12000}]}))))
        self.assertEqual((True, True), self.verdict(*self.carry(evidence({"elapsed_ms": 2000, "cases": [{"name": "x", "passed": True}]}))))
        self.assertEqual((False, False), self.verdict(*self.carry(evidence([{"elapsed_ms": 2000}, {}]))))

    def test_unsafe_evidence_is_unavailable(self) -> None:
        good = evidence({"elapsed_ms": 1000})
        record, new = self.carry(good)
        self.assertEqual((True, True), self.verdict(record, new))
        (self.run_dir / "evidence.json").write_bytes(good + b" ")            # tampered after the record
        self.assertEqual((False, False), self.verdict(record, new))
        (self.run_dir / "evidence.json").unlink()
        outside = Path(self.temp.name) / "outside.json"
        outside.write_bytes(good)
        (self.run_dir / "evidence.json").symlink_to(outside)                  # a link, even to the right bytes
        self.assertEqual((False, False), self.verdict(record, new))
        self.assertEqual((False, False), self.verdict(*self.carry(good, location="local:qualification/../../outside.json", write=False)))
        (Path(self.controller.settings.runtime_dir) / "other.json").write_bytes(good)
        self.assertEqual((False, False), self.verdict(*self.carry(good, location="local:other.json", write=False)))

    def test_no_reader_or_a_dropped_controller_is_unavailable(self) -> None:
        record, new = self.carry(evidence({"elapsed_ms": 1000}))
        self.assertEqual((True, True), self.verdict(record, new))
        carried_source.set_evidence_reader(None)
        self.assertEqual((False, False), self.verdict(record, new))

    def test_a_dropped_controller_leaves_no_reader_target(self) -> None:
        from forgecommand import controller as module
        before = len(module._EVIDENCE_OWNERS)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "second"
            fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            extra = Controller.from_root(root)
            self.assertEqual(before + 1, len(module._EVIDENCE_OWNERS))
            del extra
            gc.collect()
        self.assertEqual(before, len(module._EVIDENCE_OWNERS))

    def test_the_reader_only_reads_its_own_run_directory(self) -> None:
        data = evidence({"elapsed_ms": 1000})
        record, _ = self.carry(data)
        other = SimpleNamespace(settings=SimpleNamespace(runtime_dir=Path(self.temp.name) / "elsewhere"))
        self.assertIsNone(qualification_run.read_local_evidence(other.settings, record))
        self.assertEqual(data, qualification_run.read_local_evidence(self.controller.settings, record))


class NewRunsWriteMillisecondsTests(unittest.TestCase):
    def test_record_elapsed_writes_both_from_one_reading(self) -> None:
        for reading, seconds, ms in ((0.0, 0, 0), (9.0004, 9, 9001), (10.9, 10, 10900), (-1.0, 0, 0), (2.0, 2, 2000)):
            details: dict = {}
            qualification_run._record_elapsed(details, reading)
            self.assertEqual({"elapsed_seconds": seconds, "elapsed_ms": ms}, details, reading)

    def test_a_worker_case_writes_elapsed_ms(self) -> None:
        clock = iter([100.0, 102.5, 102.5, 102.5])
        seams = SimpleNamespace(monotonic=lambda: next(clock), runner_sweep=lambda *a, **k: {})
        with tempfile.TemporaryDirectory() as folder, patch.object(qualification_run, "_drive_case", return_value=(True, "")), patch.object(qualification_run, "_mkdir_private", side_effect=lambda p: p):
            result = qualification_run.run_worker_case(SimpleNamespace(settings=None), SimpleNamespace(summary="s"), "complex", seams, Path(folder))
        self.assertEqual((2, 2500), (result["details"]["elapsed_seconds"], result["details"]["elapsed_ms"]))

    def test_every_case_runner_uses_the_one_helper(self) -> None:
        source = Path(qualification_run.__file__).read_text()
        self.assertNotIn('["elapsed_seconds"] = max(0', source)
        self.assertEqual(4, source.count("_record_elapsed(result["))


if __name__ == "__main__":
    unittest.main()
