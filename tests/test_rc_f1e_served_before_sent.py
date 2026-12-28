"""RC-F1e: the served row of a folders copy is written before its first chunk can leave.

``WorkerRoutes.emit_input`` used to write ``FOLDER_COPY_BYTES_SERVED`` only after ``sink.write`` of the first chunk returned.  A sweep that ran between the two, on a job that had
ended meanwhile, closed the copy as ``FOLDER_COPY_NOT_SENT`` while the machine held bytes of it.  Now the row commits before the first chunk is handed to the sink (guard 1), and a
served row that arrives after the copy was closed as not sent marks it ``FOLDER_COPY_UNCONFIRMED`` once (guard 2).  Examples use neutral names only.
"""

from __future__ import annotations

import json
import sqlite3
import unittest
from typing import Any
from unittest import mock

from forgecommand import attention, database, folder_snapshot
from forgecommand.access_fence import CHUNK_BYTES, ChunkDeadline
from forgecommand.pull_adapter import job_directory, write_private
from forgecommand.worker_routes import Route, WorkerRoutes
from tests import test_px11_r8_retained_release as r8
from tests import test_px11_worker_receive_bound as bound
from tests.test_rc_f1_folders_controller import ATTEMPT, JOB, LEASE, TASK
from tests.test_rc_f1_folders_controller import _FolderCopyChecks as Seeds
from tests.test_rc_f2b_retention import RetentionChecks
from tests.worker_world import ListenerWorld

DEADLINE = 5.0
REPOSITORY = "repo-folder-1"      # (the repository Seeds.prepare gives the task)


def setUpModule() -> None:
    r8.setUpModule()
    bound.setUpModule()


def tearDownModule() -> None:
    bound.tearDownModule()


class _Refused(Exception):
    pass


class Sink:
    """One worker's end of an input stream.  ``on_begin`` and ``on_first_write`` run inside those calls, before they return."""

    def __init__(self, *, on_begin: Any = None, on_first_write: Any = None) -> None:
        self.on_begin = on_begin
        self.on_first_write = on_first_write
        self.writes = 0
        self.received = 0
        self.begun: tuple[int, str] | None = None
        self.deadlines: list[float] = []

    def begin(self, size: int, digest: str) -> None:
        self.begun = (size, digest)
        if self.on_begin is not None:
            self.on_begin()

    def write(self, chunk: bytes, deadline: float) -> None:
        self.deadlines.append(deadline)
        self.writes += 1
        if self.writes == 1 and self.on_first_write is not None:
            self.on_first_write()
        self.received += len(chunk)


class ServedBeforeSentTests(ListenerWorld):
    machine_id = "example-machine"
    storage = "disk"
    prepare = Seeds.prepare
    set_roots = Seeds.set_roots
    tombstone = RetentionChecks.tombstone
    key = RetentionChecks.key
    events = RetentionChecks.events
    copy_status = RetentionChecks.copy_status
    end_job = RetentionChecks.end_job
    sweep = RetentionChecks.sweep

    def setUp(self) -> None:
        super().setUp()
        self.enroll(self.machine_id)
        self.approve_directly(self.machine_id)
        with self.db.transaction() as connection:      # (the approval lists the seeded task's repository, so the per-chunk check lets the input through)
            approval = json.loads(connection.execute("SELECT approval_json FROM machine_identities WHERE machine_id=?", (self.machine_id,)).fetchone()[0])
            connection.execute("UPDATE machine_identities SET approval_json=? WHERE machine_id=?", (json.dumps({**approval, "repositories": [REPOSITORY]}), self.machine_id))
        self.machine = {"machine_id": self.machine_id, "state": "APPROVED", "concurrency": 2}
        self.routes = WorkerRoutes(self.service, chunk_deadline=DEADLINE)

    def offer_step(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps({"snapshot_storage": self.storage}), self.machine_id))
        self.offer_job(self.machine_id, JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)

    def granted(self, size: int = 64) -> None:
        """The copy row is SENT, the job GRANTED, and a folders input of ``size`` bytes is staged for it."""
        self.prepare()
        self.assertIsNotNone(self.service.offer(self.machine, {"free_slots": 1})["job"])
        digest, written = write_private(job_directory(self.runtime, JOB) / "inputs" / "folders", b"f" * size)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,'[]')", (JOB, "folders", digest, written))

    def emit(self, sink: Sink, name: str = "folders") -> int:
        return self.routes.emit_input(self.machine, Route("input", "GET", f"/worker/v1/jobs/{JOB}/inputs/{name}", JOB, name), sink)

    def served_rows(self) -> int:
        return len(self.db.query("SELECT 1 FROM audit_events WHERE event_type=?", (folder_snapshot.BYTES_SERVED,)))

    def ended_and_swept(self, state: str) -> Any:
        def run() -> None:
            self.end_job(state)
            self.sweep()
        return run

    def attention_items(self) -> list[Any]:
        with self.db.transaction() as connection:
            return attention.folder_copy_items(connection)

    # ---- the race: the job ends and the sweep runs while the first chunk is going out
    def assert_never_not_sent_after_a_chunk(self, state: str, expected: str) -> None:
        self.granted()
        sink = Sink(on_first_write=self.ended_and_swept(state))
        self.assertEqual(64, self.emit(sink))
        self.assertEqual(1, sink.writes)
        self.assertNotIn(folder_snapshot.COPY_NOT_SENT, self.events(), "a chunk went out, so the copy may be on the machine")
        self.assertEqual(expected, self.copy_status())

    def test_a_silent_job_swept_during_the_first_write_is_unconfirmed(self) -> None:
        self.assert_never_not_sent_after_a_chunk("SILENT", "UNCONFIRMED")

    def test_a_finished_job_swept_during_the_first_write_stays_sent(self) -> None:
        self.assert_never_not_sent_after_a_chunk("FINISHED", "SENT")

    def test_a_sweep_before_the_first_chunk_then_a_chunk_ends_unconfirmed(self) -> None:
        """The sweep closes the copy during ``begin``; the served row that follows reopens it as UNCONFIRMED before the chunk goes out."""
        self.granted()
        sink = Sink(on_begin=self.ended_and_swept("FINISHED"))
        self.emit(sink)
        self.assertEqual(1, sink.writes)
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_NOT_SENT, folder_snapshot.COPY_UNCONFIRMED], self.events())
        self.assertEqual("UNCONFIRMED", self.copy_status())

    # ---- guard 1: the served row commits before the first chunk is handed over
    def test_the_served_row_exists_when_the_first_write_starts(self) -> None:
        self.granted()
        seen: list[int] = []
        self.emit(Sink(on_first_write=lambda: seen.append(self.served_rows())))
        self.assertEqual([1], seen)

    def test_a_sink_that_refuses_begin_gets_no_chunk_and_no_row(self) -> None:
        self.granted()
        sink = Sink(on_begin=mock.Mock(side_effect=_Refused))
        with self.assertRaises(_Refused):
            self.emit(sink)
        self.assertEqual((0, 0), (sink.writes, self.served_rows()))

    def test_a_record_that_fails_sends_no_chunk(self) -> None:
        self.granted()
        sink = Sink()
        with mock.patch.object(folder_snapshot, "record_bytes_served", side_effect=sqlite3.OperationalError("disk I/O error")), \
                self.assertRaises(sqlite3.OperationalError):
            self.emit(sink)
        self.assertEqual(0, sink.writes)

    def test_a_record_that_waits_out_its_lock_is_a_chunk_deadline_and_sends_nothing(self) -> None:
        self.granted()
        sink = Sink()
        bounds: list[float] = []

        def locked(*_args: Any) -> int:
            bounds.append(database.lock_wait_seconds())
            raise sqlite3.OperationalError("database is locked")
        with mock.patch.object(folder_snapshot, "record_bytes_served", side_effect=locked), self.assertRaises(ChunkDeadline):
            self.emit(sink)
        self.assertEqual(0, sink.writes)
        self.assertEqual(1, len(bounds))
        self.assertLessEqual(bounds[0], DEADLINE, "the record waits for a lock no longer than the chunk deadline")

    def test_a_long_input_and_its_retries_write_one_served_row(self) -> None:
        self.granted(CHUNK_BYTES + 10)
        with mock.patch.object(folder_snapshot, "record_bytes_served", wraps=folder_snapshot.record_bytes_served) as record:
            first = Sink()
            self.assertEqual(CHUNK_BYTES + 10, self.emit(first))
            self.assertEqual((2, 1), (first.writes, record.call_count), "recorded on the first chunk only")
            self.emit(Sink())
            self.assertEqual(2, record.call_count, "a retry stream calls it again")
        self.assertEqual(1, self.served_rows())
        self.assertEqual([folder_snapshot.COPY_SENT], self.events())

    def test_another_input_writes_no_served_row(self) -> None:
        self.granted()
        sink = Sink()
        self.emit(sink, "packet")
        self.assertGreater(sink.received, 0)
        self.assertEqual(0, self.served_rows())

    # ---- guard 2: a served row after the copy was closed as not sent
    def closed_as_not_sent(self) -> None:
        self.granted()
        self.end_job()
        self.sweep()
        self.assertEqual("NOT_SENT", self.copy_status())

    def test_bytes_served_after_not_sent_mark_the_copy_unconfirmed_once(self) -> None:
        self.closed_as_not_sent()
        self.assertEqual(1, folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id))
        self.assertEqual(0, folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id))
        self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS * 10)
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_NOT_SENT, folder_snapshot.COPY_UNCONFIRMED], self.events())
        self.assertEqual("UNCONFIRMED", self.copy_status())
        row = self.db.query("SELECT actor,details_json FROM audit_events WHERE event_type=?", (folder_snapshot.COPY_UNCONFIRMED,))
        details = json.loads(row[0]["details_json"])
        self.assertEqual(("controller", "UNCONFIRMED", "NOT_SENT", "served_after_end"), (row[0]["actor"], details["state"], details["state_before"], details["cause"]))
        self.assertEqual(1, len(self.attention_items()), "a copy that may exist asks a person again")

    def test_a_later_removed_tombstone_closes_it_as_removed_late(self) -> None:
        self.closed_as_not_sent()
        folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id)
        with self.db.transaction() as connection:
            self.assertEqual(folder_snapshot.COPY_REMOVED_LATE, folder_snapshot.record_tombstone(self.db, connection, self.machine_id, JOB, self.tombstone()))
        self.assertEqual("REMOVED_LATE", self.copy_status())
        self.assertEqual(0, folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id))
        self.assertEqual("REMOVED_LATE", self.copy_status())
        self.assertEqual([], self.attention_items())

    def test_bytes_served_on_a_copy_still_sent_writes_no_unconfirmed_row(self) -> None:
        self.granted()
        self.assertEqual(1, folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id))
        self.assertEqual([folder_snapshot.COPY_SENT], self.events())


if __name__ == "__main__":
    unittest.main()
