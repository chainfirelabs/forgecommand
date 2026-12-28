"""PX-R9 B4 step 2 (ECO-D-157): the runtime stop guard is OFF by default on a worker.  Off means the worker neither guards nor claims to: no loop, no ledger gate, no guard state,
no per-job cgroup, no process-identity refusal, and a report that says so (an unqualified field, never silence).  The only enable path is the ``Runner`` keyword (a test seam)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from jsonschema import Draft202012Validator

from forgecommand.worker import job_group
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution
from forgecommand.worker.guard_state import STATE_NAME
from forgecommand.worker.optin import OPTIN_NAME
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.space_guard import GUARD_OFF_WORDS, guard_off_report
from tests.px11_r9_schema import with_r9_fields

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = [ROOT / "tests" / "fixtures" / "px11" / f"worker-protocol-v1.schema.{sha}.json" for sha in ("2a4f3eed", "cb7d8f96", "1f9e0d78", "c6067820", "eb23da47")]
MACHINE = "example-machine"
OLD_OPTIN = {"version": 1, "machine_id": MACHINE, "key_fingerprint": "sha256:" + "5c" * 32, "revision": 3, "state": "granted", "issued_at": 1_795_610_000, "by": "operator@admin"}


def fallback(root: Path) -> SimpleNamespace:
    return SimpleNamespace(mechanism="fallback", reason="not delegated", bound_reason=job_group.NO_JOB_CGROUP, root=root, folder=lambda _job: None, parents=lambda: [],
                           create=mock.Mock(), trampoline=mock.Mock())


class GuardOffWorld(unittest.TestCase):
    def make(self, *, optin: bool = False, **options) -> WorkerRunner:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "worker"
        self.root.mkdir()
        if optin:
            (self.root / OPTIN_NAME).write_text(json.dumps(OLD_OPTIN))
            (self.root / STATE_NAME).write_bytes(b"old guard state")
            self.before = {path.name: path.read_bytes() for path in self.root.iterdir()}
        self.config = WorkerConfig(root=self.root, controller="worker.example.test:9443", machine_id=MACHINE)
        return WorkerRunner(self.config, **options)

    def names(self) -> set[str]:
        return {path.name for path in self.root.rglob("*")}


class DefaultOffTests(GuardOffWorld):
    def test_a_fresh_runner_is_off_and_creates_no_guard_artifacts(self) -> None:
        runner = self.make()
        self.assertIs(False, runner.stop_guard_enabled)
        self.assertIs(False, runner.space_guard.enabled)
        names = self.names()
        self.assertNotIn(STATE_NAME, names)
        self.assertNotIn(job_group.UNQUALIFIED_NAME, names)
        self.assertFalse([name for name in names if name.startswith("fc-job-")])
        self.assertEqual("fallback", runner.job_groups.mechanism)

    def test_no_config_key_or_environment_variable_enables_it(self) -> None:
        self.assertNotIn("stop_guard_enabled", WorkerConfig.__dataclass_fields__)
        with mock.patch.dict("os.environ", {"FORGECOMMAND_WORKER_STOP_GUARD": "1"}):
            self.assertIs(False, self.make().stop_guard_enabled)

    def test_no_space_guard_loop(self) -> None:
        self.assertNotIn("space-guard", [name for name, _ in self.make()._loops()])      # noqa: SLF001
        self.assertIn("space-guard", [name for name, _ in self.make(stop_guard_enabled=True)._loops()])      # noqa: SLF001

    def test_no_ledger_gate_and_reserve_never_consults_one(self) -> None:
        runner = self.make()
        self.assertIsNone(runner.space.gate)
        with mock.patch.object(runner.space_guard, "admission_gate") as gate, mock.patch.object(runner.space_guard, "ensure_reconciled") as reconcile:
            runner.space.reserve("job-a", 1, self.root)
        gate.assert_not_called()
        reconcile.assert_not_called()
        self.assertIsNotNone(self.make(stop_guard_enabled=True).space.gate)

    def test_the_guard_state_is_never_created_or_reconciled(self) -> None:
        runner = self.make()
        runner.resume_jobs()
        self.assertEqual([], runner.space_guard.held_ids() + runner.space_guard.released_ids() + runner.space_guard.stopped_ids())
        self.assertFalse(runner.space_guard.reconciled())
        self.assertNotIn(STATE_NAME, self.names())
        self.assertIsNone(runner.space.degraded() if callable(getattr(runner.space, "degraded", None)) else None)

    def test_the_report_is_the_unqualified_field_and_validates(self) -> None:
        field = self.make().space_guard_report()
        self.assertEqual(guard_off_report(), field)
        self.assertEqual({"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}, field["signal_bound"])
        self.assertEqual("Preview: the runtime stop guard is OFF on this worker; no stop guarantee and no qualification evidence.", GUARD_OFF_WORDS)
        self.assertEqual(GUARD_OFF_WORDS, field["words"])
        self.assertNotIn("retained", field)
        self.assertNotIn("process_group_optin", field)
        for path in SCHEMAS:
            schema = json.loads(path.read_text(encoding="utf-8"))
            Draft202012Validator({"$ref": "#/$defs/spaceGuardReport", "$defs": with_r9_fields(schema["$defs"])}).validate(field)

    def test_a_pod_still_reports_nothing(self) -> None:
        runner = self.make()
        runner.single_job = True
        self.assertIsNone(runner.space_guard_report())

    def test_the_retained_release_is_refused_and_deletes_nothing(self) -> None:
        answer = self.make()._release_retained({"command_id": 5, "job_id": "job-a", "retention_id": "x", "requested_by": "admin", "reason": "r", "retained_at": 1, "valid_for_seconds": 60})      # noqa: SLF001
        self.assertEqual("refused", answer["outcome"])
        self.assertIn("off", answer["detail"])

    def test_the_identity_gate_returns_and_no_cgroup_is_attempted(self) -> None:
        runner = self.make()
        groups = fallback(self.root)
        runner.job_groups = groups
        job = JobExecution(runner, {"job_id": "job-off", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": "a", "lease_id": "l", "packet_sha256": "a" * 64,
                                    "base_sha": "b" * 40, "inputs": [{"name": "packet", "sha256": "a" * 64, "bytes": 10}], "heartbeat_seconds": 15, "lease_seconds": 120,
                                    "endpoint": "local-model"})
        job._process_identity_gate()      # noqa: SLF001 - on, this fallback worker without an opt-in raises ProcessIdentityRefused
        self.assertFalse(job.identity_refused)
        groups.create.assert_not_called()
        groups.trampoline.assert_not_called()
        runner.stop_guard_enabled = True
        with self.assertRaises(Exception):
            job._process_identity_gate()      # noqa: SLF001 - the same worker with the guard on is refused


class UpgradeTests(GuardOffWorld):
    def test_an_old_guard_state_and_optin_are_not_read_written_or_enabled(self) -> None:
        runner = self.make(optin=True)
        self.assertIs(False, runner.stop_guard_enabled)
        self.assertNotIn("space-guard", [name for name, _ in runner._loops()])      # noqa: SLF001
        runner.resume_jobs()
        self.assertEqual(guard_off_report(), runner.space_guard_report())
        self.assertEqual(self.before, {path.name: path.read_bytes() for path in self.root.iterdir() if path.name in self.before})
        self.assertEqual(set(self.before), {path.name for path in self.root.iterdir() if path.is_file() and not path.name.endswith((".db", ".db-wal", ".db-shm"))} & set(self.before))
        self.assertFalse([path for path in self.root.iterdir() if "unreadable" in path.name or path.name == job_group.UNQUALIFIED_NAME])
        self.assertEqual([], runner.space_guard.held_ids())


if __name__ == "__main__":
    unittest.main()
