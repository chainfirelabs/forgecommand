"""RC-F2e: the copies a machine lists in its report are recorded as what the controller knows about them (contract item 7, no migration: the audit trail holds it).

The report is driven through the real service.  Examples use neutral names only.
"""

from __future__ import annotations

from typing import Any

from forgecommand import folder_snapshot
from forgecommand.worker_protocol import MAX_SNAPSHOTS, ProtocolError
from tests import test_rc_f2b_retention as base
from tests.test_rc_f1_folders_controller import DIGEST, GRANT, JOB
from tests.worker_world import ListenerWorld, good_report

REPORTED = folder_snapshot.COPY_REPORTED
SENT = folder_snapshot.COPY_SENT


class ReportCopyTests(ListenerWorld):
    machine_id = "example-machine"
    storage = "disk"
    prepare = base.RetentionChecks.prepare
    set_roots = base.RetentionChecks.set_roots
    events = base.RetentionChecks.events
    key = base.RetentionChecks.key
    copy_status = base.RetentionChecks.copy_status
    copies = base.RetentionChecks.copies
    end_job = base.RetentionChecks.end_job
    serve_first_byte = base.RetentionChecks.serve_first_byte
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

    def entry(self, **changes: Any) -> dict[str, Any]:
        item = {"job_id": JOB, "grant_id": GRANT, "manifest_digest": DIGEST, "bytes": 11, "placed_at": 1, "state": "live", "storage": "memory"}
        item.update(changes)
        return item

    def report(self, entries: list[dict[str, Any]] | None, machine: dict[str, Any] | None = None) -> dict[str, Any]:
        body = good_report() if entries is None else good_report(snapshots=entries)
        return self.service.report(machine or self.machine, body)

    def one(self) -> dict[str, Any]:
        return self.copies(machine_id=self.machine_id)[0]

    def tombstone(self) -> str | None:
        entry = {"grant_id": GRANT, "manifest_digest": DIGEST, "outcome": "removed", "storage": "memory", "at": 2}
        with self.db.transaction() as connection:
            return folder_snapshot.record_tombstone(self.db, connection, self.machine_id, JOB, entry)

    def test_a_sent_copy_reported_on_memory_then_disk_writes_one_row_each(self) -> None:
        self.assertEqual((self.one()["storage_expected"], self.one()["storage"], self.one()["present"], self.one()["reported_state"]), ("disk", None, False, None))
        self.report([self.entry()])
        self.assertEqual(self.events(), [SENT, REPORTED])
        copy = self.one()
        self.assertEqual((copy["state"], copy["storage"], copy["storage_differs"], copy["present"], copy["reported_state"]), ("SENT", "memory", True, True, "live"))
        self.report([self.entry(storage="disk")])
        self.assertEqual(self.events(), [SENT, REPORTED, REPORTED])
        copy = self.one()
        self.assertEqual((copy["state"], copy["storage"], copy["storage_differs"]), ("SENT", "disk", False))

    def test_the_same_report_twice_writes_once(self) -> None:
        self.report([self.entry()])
        self.report([self.entry()])
        self.assertEqual(self.events(), [SENT, REPORTED])
        self.report([self.entry(state="held")])      # (a changed worker state is news)
        self.assertEqual(self.events(), [SENT, REPORTED, REPORTED])
        self.assertEqual(self.one()["reported_state"], "held")

    def test_an_entry_for_a_copy_sent_to_another_machine_is_dropped(self) -> None:
        self.enroll("other-machine", name="other")
        self.approve_directly("other-machine")
        self.report([self.entry()], {"machine_id": "other-machine", "state": "APPROVED", "concurrency": 2})
        self.assertEqual(self.events(), [SENT])
        self.assertEqual(self.copies(machine_id="other-machine"), [])
        self.assertFalse(self.one()["present"])

    def test_unknown_job_grant_and_digest_are_dropped(self) -> None:
        self.report([self.entry(job_id="unknown-job"), self.entry(grant_id="unknown-grant"), self.entry(manifest_digest="b" * 64)])
        self.assertEqual(self.events(), [SENT])

    def test_a_copy_missing_from_a_report_is_not_removed(self) -> None:
        self.report([])
        self.assertEqual((self.copy_status(), self.events()), ("SENT", [SENT]))
        self.serve_first_byte()
        self.end_job()
        self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS)
        self.assertEqual(self.copy_status(), "UNCONFIRMED")
        self.report([])
        self.assertEqual(self.copy_status(), "UNCONFIRMED")
        self.assertNotIn(folder_snapshot.COPY_REMOVED, self.events())

    def test_an_unconfirmed_copy_reported_again_stays_unconfirmed_and_is_present(self) -> None:
        self.serve_first_byte()
        self.end_job()
        self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS)
        self.report([self.entry()])
        copy = self.one()
        self.assertEqual((copy["state"], copy["present"], copy["storage"]), ("UNCONFIRMED", True, "memory"))

    def test_a_later_tombstone_closes_it_once_and_a_report_after_that_writes_nothing(self) -> None:
        self.report([self.entry()])
        self.assertEqual(self.tombstone(), folder_snapshot.COPY_REMOVED)
        self.assertIsNone(self.tombstone())
        self.assertEqual(self.events(), [SENT, REPORTED, folder_snapshot.COPY_REMOVED])
        self.report([self.entry(storage="disk")])
        self.assertEqual(self.events(), [SENT, REPORTED, folder_snapshot.COPY_REMOVED])
        self.assertEqual(self.copy_status(), "REMOVED")

    def test_more_than_the_bound_is_refused_and_nothing_is_stored(self) -> None:
        with self.assertRaises(ProtocolError):
            self.report([self.entry(grant_id=f"grant-{number}") for number in range(MAX_SNAPSHOTS + 1)])
        self.assertEqual(self.events(), [SENT])

    def test_a_report_with_no_snapshots_changes_nothing(self) -> None:
        self.assertTrue(self.report(None)["recorded"])
        self.assertEqual(self.events(), [SENT])
        self.assertFalse(self.one()["present"])

    def test_the_answer_has_no_new_field(self) -> None:
        self.assertEqual(set(self.report([self.entry()])), set(self.report(None)))

    def test_copies_for_returns_the_reported_storage(self) -> None:
        self.report([self.entry()])
        self.assertEqual([item["storage"] for item in self.copies(grant_id=GRANT)], ["memory"])
        self.assertEqual([item["bytes"] for item in self.copies(grant_id=GRANT)], [11])

    def test_a_reported_sent_copy_is_still_marked_unconfirmed(self) -> None:
        self.report([self.entry()])
        self.end_job()
        self.assertEqual(self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS), [self.key()])
        self.assertEqual(self.copy_status(), "UNCONFIRMED")
