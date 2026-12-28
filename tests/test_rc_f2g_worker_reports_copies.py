"""RC-F2g: a worker's report lists the folder copies it holds, so the controller can say a copy is present.

The proof joins a real controller service to a real worker runner in one test.  The other tests read the report body the runner builds.  Neutral names only; the scratch folder is the
only place anything is written, and nothing here reaches a network or the live controller.
"""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand import folder_snapshot
from forgecommand.admin_machines import AdminMachineSections
from forgecommand.directory_grants import DirectoryGrants
from forgecommand.intents import IntentService
from forgecommand.worker import folders_report as _folders_report_function  # noqa: F401 - makes sure the module is loaded
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker_protocol import ProtocolError
from tests import test_rc_f2b_retention as base
from tests.test_rc_f1_folders_controller import DIGEST, GRANT, JOB, PROJECT
from tests.test_rc_f2_folders_worker import force_remove
from tests.worker_world import ListenerWorld, good_report

FIELDS = {"job_id", "grant_id", "manifest_digest", "bytes", "placed_at", "state", "storage"}
MACHINE = "example-machine"
SENT = folder_snapshot.COPY_SENT


def folders_module() -> Any:
    return sys.modules["forgecommand.worker.folders_report"]


def answer_of(status: int, body: dict[str, Any] | None = None) -> Any:
    return SimpleNamespace(status=status, error=lambda: ("", ""), json=lambda: dict(body or {}))


def make_runner(base_folder: Path) -> WorkerRunner:
    """A runner on a scratch root with its self-test already done, so a report is built without running the checks."""
    import time
    config = WorkerConfig(root=base_folder, controller="controller.example.test:1", machine_id=MACHINE)
    config.root.mkdir(mode=0o700, exist_ok=True)
    config.jobs_dir.mkdir(exist_ok=True)
    runner = WorkerRunner(config)
    runner._self_test = good_report()["self_test"]
    runner._self_test_at = time.monotonic() + 3600
    runner.flush_activity = lambda job: None      # type: ignore[method-assign]
    return runner


class RecordingClient:
    """Keeps each report body.  ``refuse_snapshots`` answers 422 to a body that carries ``snapshots``, as an older controller does."""

    def __init__(self, *, refuse_snapshots: bool = False) -> None:
        self.bodies: list[dict[str, Any]] = []
        self.refuse_snapshots = refuse_snapshots

    def post_json(self, path: str, body: dict[str, Any], *, timeout: float | None = None) -> Any:  # noqa: ARG002
        self.bodies.append(json.loads(json.dumps(body)))
        if self.refuse_snapshots and "snapshots" in body:
            return answer_of(422)
        return answer_of(200)


class RunnerWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.mkdtemp(prefix="rc-f2g-")
        self.addCleanup(force_remove, Path(self.temp))
        self.runner = make_runner(Path(self.temp) / "worker")
        self.addCleanup(self.runner.stopping.set)
        self.snap = self.runner.snapshot_roots[0]
        self.snap.ensure()
        gate = patch.object(folders_module(), "LAUNCH_TAKES_COPIES", True)
        gate.start()
        self.addCleanup(gate.stop)

    def serve(self, client: Any) -> Any:
        self.runner.client = lambda: client      # type: ignore[method-assign]
        return client

    def place(self, number: int) -> str:
        job_id = f"job-copy-{number:03d}"
        self.snap.record_placed(job_id, f"grant-{number:03d}", f"{number % 10}" * 64, 10 + number)
        return job_id


class ReportBodyTests(RunnerWorld):
    def test_a_placed_copy_is_listed_with_exactly_the_seven_fields_and_an_integer_placed_at(self) -> None:
        job_id = self.place(1)
        client = self.serve(RecordingClient())
        self.runner.report_once()
        report = client.bodies[0]
        self.assertEqual(1, len(report.get("snapshots", [])), "the report lists the copy it holds")
        entry = report["snapshots"][0]
        self.assertEqual(FIELDS, set(entry))
        self.assertEqual((job_id, "grant-001", "1" * 64, 11, "disk"), (entry["job_id"], entry["grant_id"], entry["manifest_digest"], entry["bytes"], entry["storage"]))
        self.assertIn(entry["state"], ("live", "held", "removing"))
        self.assertIsInstance(entry["placed_at"], int)
        self.assertNotIsInstance(entry["placed_at"], bool)
        self.assertEqual(1, report.get("snapshots_count"))

    def test_a_worker_that_reports_no_folders_sends_neither_snapshots_nor_the_count(self) -> None:
        self.place(1)
        client = self.serve(RecordingClient())
        self.runner.report_once()
        self.assertTrue("snapshots" in client.bodies[0], "with folders reported the copy is listed")
        with patch.object(folders_module(), "LAUNCH_TAKES_COPIES", False):
            self.runner.report_once()
        self.assertEqual(2, len(client.bodies))
        self.assertNotIn("snapshot_storage", client.bodies[1])
        self.assertNotIn("snapshots", client.bodies[1])
        self.assertNotIn("snapshots_count", client.bodies[1])


class CapTests(RunnerWorld):
    def test_more_than_thirty_two_copies_send_thirty_two_and_the_true_total(self) -> None:
        for number in range(35):
            self.place(number)
        client = self.serve(RecordingClient())
        self.runner.report_once()
        report = client.bodies[0]
        self.assertEqual(32, len(report.get("snapshots", [])))
        self.assertEqual(35, report.get("snapshots_count"))
        keys = {(item["job_id"], item["grant_id"]) for item in report.get("snapshots", [])}
        self.assertEqual(32, len(keys), "no copy is listed twice")


class UnreadableRecordTests(RunnerWorld):
    def test_a_record_that_cannot_be_read_is_left_out_and_the_report_still_goes(self) -> None:
        bad = self.place(1)
        good = [self.place(2), self.place(3)]
        (self.snap.path(bad) / "record.json").write_bytes(b"\xff\xfe not json \x00")
        client = self.serve(RecordingClient())
        self.runner.report_once()
        self.assertEqual(1, len(client.bodies), "the report went")
        self.assertEqual(sorted(good), sorted(item["job_id"] for item in client.bodies[0].get("snapshots", [])))


class OlderControllerTests(RunnerWorld):
    def test_a_422_to_a_body_with_snapshots_is_answered_by_the_same_report_without_them_and_reporting_goes_on(self) -> None:
        self.place(1)
        client = self.serve(RecordingClient(refuse_snapshots=True))
        self.runner.report_once()
        self.assertEqual(2, len(client.bodies), "the report went twice")
        self.assertIn("snapshots", client.bodies[0])
        self.assertNotIn("snapshots", client.bodies[1])
        self.assertNotIn("snapshots_count", client.bodies[1])
        self.runner.report_once()      # (the next report is judged afresh and the worker keeps reporting)
        self.assertGreaterEqual(len(client.bodies), 3)
        self.assertNotIn("snapshots", client.bodies[-1])
        self.assertNotIn("snapshots_count", client.bodies[-1])


class ControllerPipe:
    """A client whose post hands the body to a real controller service and returns its answer; a body the service refuses is a 422."""

    def __init__(self, world: Any) -> None:
        self.world = world
        self.bodies: list[dict[str, Any]] = []

    def post_json(self, path: str, body: dict[str, Any], *, timeout: float | None = None) -> Any:  # noqa: ARG002
        sent = json.loads(json.dumps(body))
        self.bodies.append(copy.deepcopy(sent))
        try:
            return answer_of(200, self.world.service.report(self.world.machine, sent))
        except ProtocolError:
            return answer_of(422)


class ProofTests(ListenerWorld):
    machine_id = MACHINE
    storage = "disk"
    prepare = base.RetentionChecks.prepare
    set_roots = base.RetentionChecks.set_roots
    events = base.RetentionChecks.events
    key = base.RetentionChecks.key
    copy_status = base.RetentionChecks.copy_status
    copies = base.RetentionChecks.copies
    end_job = base.RetentionChecks.end_job
    sweep = base.RetentionChecks.sweep
    offer_step = base.MachineRetentionTests.offer_step
    grant = base.MachineRetentionTests.grant

    def setUp(self) -> None:
        super().setUp()
        self.enroll(self.machine_id)
        self.approve_directly(self.machine_id)
        self.machine = {"machine_id": self.machine_id, "state": "APPROVED", "concurrency": 2}
        self.prepare()
        self.grant()
        self.runner = make_runner(Path(self.temp.name) / "worker-root")
        self.addCleanup(self.runner.stopping.set)
        self.pipe = ControllerPipe(self)
        self.runner.client = lambda: self.pipe      # type: ignore[method-assign]
        gate = patch.object(folders_module(), "LAUNCH_TAKES_COPIES", True)
        gate.start()
        self.addCleanup(gate.stop)

    def one(self) -> dict[str, Any]:
        return self.copies(machine_id=self.machine_id)[0]

    def admin_copies(self) -> list[dict[str, Any]]:
        sections = type("Sections", (AdminMachineSections,), {})()
        sections.db = self.db      # type: ignore[attr-defined]
        sections._clock = lambda: self.now      # type: ignore[attr-defined]
        return sections._folder_copies_of(self.machine_id, {"snapshot_storage": "disk"}, "connected")["copies"]

    def directory_copies(self) -> list[dict[str, Any]]:
        grants = DirectoryGrants(self.db, lambda: (str(Path(self.temp.name) / "shared"),), None, clock=lambda: self.now)
        service = SimpleNamespace(directory_grants=grants, db=self.db, _wp_query=lambda *_args: None, _readable_work_project=lambda *_args: None, _machine_display_name=lambda machine_id: machine_id)
        answer = IntentService.work_project_grants(service, None, PROJECT, {})      # type: ignore[arg-type]
        return answer["live"][0]["copies"]

    def test_the_two_read_paths_list_the_sent_copy_before_any_report(self) -> None:
        """A guard on the harness: both reads work on this database and a copy no report listed is not present."""
        (card,) = self.admin_copies()
        self.assertEqual((JOB, False), (card["job_id"], card["held"]))
        (listed,) = self.directory_copies()
        self.assertEqual((JOB, False), (listed["job_id"], listed["present"]))

    def test_a_copy_the_worker_holds_becomes_present_on_the_controller_and_stays_present_when_unconfirmed(self) -> None:
        self.assertFalse(self.one()["present"], "no report has listed it yet")
        self.runner.snapshot_roots[0].record_placed(JOB, GRANT, DIGEST, 11)
        self.runner.report_once()
        self.assertEqual(1, len(self.pipe.bodies))
        note = self.one()
        self.assertEqual((True, "SENT"), (note["present"], note["state"]), "the controller's copy note shows the machine holds it")
        self.assertIn(note["reported_state"], ("live", "held"))
        self.assertEqual([SENT, folder_snapshot.COPY_REPORTED], self.events())
        self.end_job()
        self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS)
        self.assertEqual("UNCONFIRMED", self.copy_status())
        self.runner.report_once()
        (held,) = self.admin_copies()
        # RC-S8 added `present` to the Admin copies data; on the merged tree the card says the machine still holds the copy (big batch, ECO-D-467 item 2).
        self.assertEqual((True, "UNCONFIRMED", True), (held["held"], held["state"], held["present"]), "the Admin machines copies data lists the held copy as present")
        (listed,) = self.directory_copies()
        self.assertEqual(("UNCONFIRMED", True), (listed["state"], listed["present"]), "the Directories list says the same")


if __name__ == "__main__":
    unittest.main()
