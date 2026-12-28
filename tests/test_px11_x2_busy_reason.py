"""PX-11 X2 (ECO-D-139, finding PX11-R3 S2): the controller's 503 ``busy`` says which busy it is, and reaching the reader ceiling is recorded for the controller's health, rate-limited.

Real controller routes (``WorkerRoutes.emit_input`` over real files, a stalled read as in X1); the ceiling is lowered on the process's register for the test only (the shipped value,
ECO-D-136, is asserted unchanged).
"""

from __future__ import annotations

import json
import time
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import worker_routes
from forgecommand.worker_routes import (BUSY_READER_CEILING, BUSY_SAME_INPUT, BUSY_UPLOAD_CEILING, MAX_LIVE_INPUT_READERS, READER_CEILING_FILE, READER_CEILING_REPORT_SECONDS, WorkerRoutes,
                                        describe_failure)
from forgecommand.worker_service import WorkerRefusal
from tests import test_project_cache_fence as fence
from tests.test_project_cache_fence import DEADLINE, Flight, HashingSink, Receiver

#: The message every busy input refusal kept from X1 (compatibility: only the new ``reason`` field tells them apart).
X1_MESSAGE = "The controller is still reading this input for an earlier request, or is reading as many inputs as it takes at once; try again shortly."


class BusyReasonTests(fence.FenceWorld):
    stall_reads = fence.StalledReadTests.stall_reads
    settle = fence.StuckReaderCapTests.settle
    stuck_stream = fence.StuckReaderCapTests.stuck_stream

    def setUp(self) -> None:
        super().setUp()
        self.slots = worker_routes.READER_SLOTS
        self.assertTrue(self.settle(), "the premise: no reader of an earlier test is still live")
        self.slots._reported_at = None      # (the register is the process's: an earlier test's report must not rate-limit this one's)
        self.slots._at_ceiling = 0
        self.record = Path(self.db.path).parent / READER_CEILING_FILE
        self.record.unlink(missing_ok=True)

    def refusal(self, job: str, name: str = "bundle", routes: WorkerRoutes | None = None) -> WorkerRefusal:
        with self.assertRaises(WorkerRefusal) as caught:
            (routes or self.routes).emit_input(self.tls, self.route(job, name), Receiver(Flight()))
        return caught.exception

    def wait_report(self) -> None:
        thread = self.routes.last_ceiling_report
        self.assertIsNotNone(thread, "the ceiling was reported")
        thread.join(5)
        self.assertFalse(thread.is_alive())

    def test_x2_the_ceiling_values_are_unchanged(self) -> None:
        self.assertEqual(64, MAX_LIVE_INPUT_READERS, "ECO-D-136")
        self.assertEqual(64, self.slots.ceiling)
        self.assertEqual(60.0, READER_CEILING_REPORT_SECONDS)

    def test_x2_same_input_busy_carries_reason_same_input_with_the_x1_code_and_message(self) -> None:
        stuck, release = self.stall_reads(stall_at=1)
        job = self.big_job("job-x2-same", mib=2)
        self.stuck_stream(job)
        self.assertTrue(stuck.is_set())
        refused = self.refusal(job)
        status, body = describe_failure(refused)
        self.assertEqual(503, status)
        self.assertEqual({"code": "busy", "message": X1_MESSAGE, "reason": BUSY_SAME_INPUT}, body["error"])
        self.assertIsNone(self.routes.last_ceiling_report, "one input's own busy is not the ceiling: nothing reported")
        self.assertFalse(self.record.exists())
        release.set()
        self.assertTrue(self.settle())

    def test_x2_ceiling_busy_carries_reason_reader_ceiling_is_reported_once_a_minute_and_recovers_once_readers_drain(self) -> None:
        stuck, release = self.stall_reads(stall_at=1)
        with mock.patch.object(self.slots, "ceiling", 2):
            held = self.big_job("job-x2-held", mib=1)
            self.stuck_stream(held, "packet")
            self.stuck_stream(held, "bundle")
            self.assertEqual(2, self.slots.live(), "the premise: the (lowered) ceiling is reached")
            job = self.big_job("job-x2-ceiling", mib=1)
            started = time.monotonic()
            refused = self.refusal(job)
            self.assertLess(time.monotonic() - started, DEADLINE, "refused at once")
            status, body = describe_failure(refused)
            self.assertEqual((503, {"code": "busy", "message": X1_MESSAGE, "reason": BUSY_READER_CEILING}), (status, body["error"]))
            self.wait_report()
            record = json.loads(self.record.read_text(encoding="utf-8"))
            self.assertEqual({"ceiling": 2, "live": 2, "refusals": 1}, {key: record[key] for key in ("ceiling", "live", "refusals")})
            self.assertIsInstance(record["at"], str)
            self.assertEqual(0o600, self.record.stat().st_mode & 0o777)
            first = self.routes.last_ceiling_report
            for _ in range(5):
                self.assertEqual(BUSY_READER_CEILING, self.refusal(job).extra["reason"])
            self.assertIs(first, self.routes.last_ceiling_report, "rate-limited: no report per request")
            self.assertEqual(record, json.loads(self.record.read_text(encoding="utf-8")))
            # a minute later the next ceiling refusal is reported, counting the ones in between
            self.slots._reported_at = time.monotonic() - READER_CEILING_REPORT_SECONDS - 1
            self.refusal(job)
            self.assertIsNot(first, self.routes.last_ceiling_report)
            self.wait_report()
            self.assertEqual(6, json.loads(self.record.read_text(encoding="utf-8"))["refusals"])
            # recovery: once the stuck readers return and drain below the ceiling, the same request is served in full
            release.set()
            self.assertTrue(self.settle(), "the readers drained")
            sink = HashingSink()
            self.routes.emit_input(self.tls, self.route(job), sink)
            self.assertEqual(sink.digest, sink.hash.hexdigest())
        self.assertTrue(self.settle())

    def test_x2_a_failed_record_never_changes_the_answer(self) -> None:
        stuck, release = self.stall_reads(stall_at=1)
        with mock.patch.object(self.slots, "ceiling", 1), mock.patch.object(worker_routes, "READER_CEILING_FILE", "missing-directory/record.json"):
            held = self.big_job("job-x2-fail-held", mib=1)
            self.stuck_stream(held)
            with self.assertLogs("forgecommand", "WARNING") as logs:
                self.assertEqual(BUSY_READER_CEILING, self.refusal(self.big_job("job-x2-fail", mib=1)).extra["reason"])
                self.wait_report()
            self.assertTrue(any("could not be recorded" in line for line in logs.output), logs.output)
        release.set()
        self.assertTrue(self.settle())

    def test_x2_upload_busy_carries_reason_upload_ceiling(self) -> None:
        import threading
        uploads = threading.BoundedSemaphore(1)
        uploads.acquire()
        routes = WorkerRoutes(self.service, chunk_deadline=DEADLINE, uploads=uploads)
        job = self.big_job("job-x2-upload", mib=1)
        route = worker_routes.Route("artifact", "PUT", f"/worker/v1/jobs/{job}/artifacts/result", job, "result")
        with self.assertRaises(WorkerRefusal) as caught:
            routes.open_artifact(self.tls, route, (Path(self.db.path).parent, 1024), 10, "0" * 64)
        self.assertEqual((503, "busy", BUSY_UPLOAD_CEILING), (caught.exception.status, caught.exception.code, caught.exception.extra["reason"]))


if __name__ == "__main__":
    unittest.main()
