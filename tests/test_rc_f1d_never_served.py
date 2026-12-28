"""RC-F1d (R2-S1b): a copy of a shared folder whose job ended before any byte of its ``folders`` input was served.

The controller's sweep closes such a row as ``FOLDER_COPY_NOT_SENT`` at once, without waiting for the confirmation window, so no attention item asks a person about a copy that
cannot exist.  A copy whose first byte was served keeps the old path: SENT until the window passes, then UNCONFIRMED.  A job still running is never touched.  The worker's
sentence for a short download now says the input was cut short.  Examples use neutral names only.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from forgecommand import attention, folder_snapshot, worker_protocol
from forgecommand.worker.client import ControllerClient, ControllerUnreachable
from tests import test_px11_r8_retained_release as r8
from tests import test_px11_worker_receive_bound as bound
from tests import test_px11_worker_w1bi as w1bi
from tests.test_rc_f1_folders_controller import ATTEMPT, GRANT, JOB, LEASE, TASK
from tests.test_rc_f1_folders_controller import _FolderCopyChecks as Seeds
from tests.test_rc_f2b_card import HELD_JOB, LIVE_JOB, CardWorld
from tests.test_rc_f2b_retention import FINISH_BODY, RetentionChecks
from tests.worker_world import ListenerWorld

CUT_WORDS = "An input was cut short: fewer bytes arrived than the controller granted."
NOT_SENT_JOB, CLOSED_JOB = "job-not-sent-1", "job-closed-1"
NOT_SENT_DIGEST, CLOSED_DIGEST = "d" * 64, "e" * 64


def setUpModule() -> None:
    r8.setUpModule()
    bound.setUpModule()


def tearDownModule() -> None:
    bound.tearDownModule()


class NeverServedSweepTests(ListenerWorld):
    """An ordinary machine driven through the real service, as in the RC-F2b retention checks."""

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
        self.machine = {"machine_id": self.machine_id, "state": "APPROVED", "concurrency": 2}

    def offer_step(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps({"snapshot_storage": self.storage}), self.machine_id))
        self.offer_job(self.machine_id, JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)

    def grant(self) -> None:
        self.assertIsNotNone(self.service.offer(self.machine, {"free_slots": 1})["job"])

    def post(self, route: str, body: dict[str, Any]) -> dict[str, Any]:
        return getattr(self.service, route)(self.machine, JOB, body)

    def serve_first_byte(self) -> None:
        self.assertEqual(1, folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id))

    def attention_items(self) -> list[Any]:
        with self.db.transaction() as connection:
            return attention.folder_copy_items(connection)

    def not_sent_rows(self) -> list[Any]:
        return self.db.query("SELECT actor,details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (folder_snapshot.COPY_NOT_SENT,))

    # ---- no byte served
    def test_zero_bytes_then_finished_closes_as_not_sent_before_the_window(self) -> None:
        self.prepare()
        self.grant()
        self.end_job()
        self.assertEqual([], self.sweep(), "the sweep returns only the copies it marked unconfirmed")
        self.assertEqual("NOT_SENT", self.copy_status())
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_NOT_SENT], self.events())
        rows = self.not_sent_rows()
        self.assertEqual(1, len(rows))
        details = json.loads(rows[0]["details_json"])
        self.assertEqual(("controller", "NOT_SENT", "SENT", "never_served"), (rows[0]["actor"], details["state"], details["state_before"], details["cause"]))

    def assert_closed_at_once(self, state: str) -> None:
        self.prepare()
        self.grant()
        self.end_job(state)
        self.assertEqual([], self.sweep())
        self.assertEqual("NOT_SENT", self.copy_status())
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_NOT_SENT], self.events())

    def test_zero_bytes_then_stopped_closes_as_not_sent(self) -> None:
        self.assert_closed_at_once("STOPPED")

    def test_zero_bytes_then_silent_closes_as_not_sent(self) -> None:
        self.assert_closed_at_once("SILENT")

    def test_a_second_sweep_writes_nothing_more(self) -> None:
        self.prepare()
        self.grant()
        self.end_job()
        self.sweep()
        self.sweep()
        self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS * 10)
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_NOT_SENT], self.events())
        self.assertEqual("NOT_SENT", self.copy_status())

    def test_a_later_never_placed_tombstone_adds_nothing(self) -> None:
        self.prepare()
        self.grant()
        self.end_job()
        self.sweep()
        with self.db.transaction() as connection:
            self.assertIsNone(folder_snapshot.record_tombstone(self.db, connection, self.machine_id, JOB, self.tombstone(outcome="never_placed")))
        answer = self.post("finish", {**FINISH_BODY, "snapshot_tombstones": [self.tombstone(outcome="never_placed")]})
        self.assertEqual(1, len(answer["snapshot_acked"]), "the worker's tombstone is still acknowledged")
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_NOT_SENT], self.events())
        with self.db.transaction() as connection:
            self.assertFalse(folder_snapshot.write_off(self.db, connection, self.key(), "alice", "nothing to write off"))

    def test_a_not_sent_copy_raises_no_attention_item(self) -> None:
        self.prepare()
        self.grant()
        self.end_job()
        self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS * 10)
        self.assertEqual([], self.attention_items())

    # ---- the first byte was served: the old path
    def test_a_served_copy_stays_sent_until_the_window_then_is_unconfirmed(self) -> None:
        self.prepare()
        self.grant()
        self.serve_first_byte()
        self.end_job()
        self.assertEqual([], self.sweep(worker_protocol.LEASE_SECONDS))
        self.assertEqual("SENT", self.copy_status())
        self.assertEqual([self.key()], self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS))
        self.assertEqual("UNCONFIRMED", self.copy_status())
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_UNCONFIRMED], self.events())
        self.assertEqual(1, len(self.attention_items()), "a copy that may exist still asks a person")

    def test_a_served_copy_of_a_silent_job_is_unconfirmed_at_once(self) -> None:
        self.prepare()
        self.grant()
        self.serve_first_byte()
        self.end_job("SILENT")
        self.assertEqual([self.key()], self.sweep())
        self.assertEqual("UNCONFIRMED", self.copy_status())

    def test_a_copy_a_machine_report_listed_keeps_the_old_path_even_with_no_served_row(self) -> None:
        self.prepare()
        self.grant()
        with self.db.transaction() as connection:
            self.assertEqual((1, 0), folder_snapshot.record_reported(self.db, connection, self.machine_id, [
                {"grant_id": GRANT, "job_id": JOB, "manifest_digest": self.key()["manifest_digest"], "storage": "disk", "state": "held", "placed_at": 1, "bytes": 11}]))
        self.end_job()
        self.assertEqual([], self.sweep())
        self.assertEqual("SENT", self.copy_status(), "a copy the machine says it holds is never closed as not sent")
        self.assertEqual([self.key()], self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS))
        self.assertEqual("UNCONFIRMED", self.copy_status())

    # ---- a job still running
    def test_a_running_job_is_never_touched(self) -> None:
        self.prepare()
        self.grant()
        self.assertEqual([], self.sweep(10 * 3600))
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED' WHERE job_id=? AND state='GRANTED'", (JOB,))
        self.assertEqual([], self.sweep(10 * 3600))
        self.assertEqual("SENT", self.copy_status())
        self.assertEqual([folder_snapshot.COPY_SENT], self.events())


class NotSentOnPagesTests(CardWorld):
    """The Admin machine card and the project's directory list leave out a NOT_SENT copy, the same way they leave out a CLOSED one."""

    def setUp(self) -> None:
        super().setUp()
        self.send(NOT_SENT_JOB, NOT_SENT_DIGEST, 2, 7)
        self.send(CLOSED_JOB, CLOSED_DIGEST, 2, 7)
        with self.db.transaction() as connection:
            self.assertEqual(folder_snapshot.COPY_CLOSED, folder_snapshot.record_tombstone(self.db, connection, r8.MACHINE, CLOSED_JOB,
                                                                                         {"grant_id": GRANT, "manifest_digest": CLOSED_DIGEST, "outcome": "never_placed", "at": 1}))
            self.db.audit(connection, actor="controller", event_type=folder_snapshot.COPY_NOT_SENT, reason="the job ended before any byte of the copy was sent", controller_version="v",
                          policy_version="p", details={**self.key(NOT_SENT_JOB, NOT_SENT_DIGEST), "state": "NOT_SENT", "cause": "never_served"},
                          correlation={"machine_id": r8.MACHINE, "dispatch_id": NOT_SENT_JOB, "outcome_class": "SUCCEEDED"})

    def test_the_ledger_folds_the_new_row_to_not_sent(self) -> None:
        with self.db.transaction() as connection:
            states = {item["job_id"]: item["state"] for item in folder_snapshot.copies_for(connection, r8.MACHINE)}
        self.assertEqual(("NOT_SENT", "CLOSED"), (states[NOT_SENT_JOB], states[CLOSED_JOB]))

    def test_the_admin_card_leaves_out_closed_and_not_sent_copies(self) -> None:
        self.assertEqual({LIVE_JOB, HELD_JOB}, set(self.copies()))

    def test_the_directory_list_leaves_out_closed_and_not_sent_copies(self) -> None:
        status, _headers, listed = self.get("/api/v1/work-projects/pj-0123456789abcdef/grants", self.people["alex-phone"])
        self.assertEqual(200, status, listed)
        self.assertEqual({LIVE_JOB, HELD_JOB}, {item["job_id"] for item in listed["live"][0]["copies"]})


class CutSentenceTests(unittest.TestCase):
    """A real TLS scratch server on port 0 that sends part of the body and closes; the retry finds no controller, so the cut's own sentence is what the worker reports."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.target = Path(temporary.name) / "input"

    def fetch(self, *answers: tuple[Any, Any], close_after: int | None = None) -> BaseException:
        source = w1bi.Sequence(*answers)
        self.addCleanup(source.close)
        source.close_after = close_after
        client = ControllerClient("127.0.0.1", source.port, authority_path=Path(bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=10.0)      # type: ignore[union-attr]
        with self.assertRaises(ControllerUnreachable) as caught:
            client.download("/input", self.target, expected_sha256=w1bi.DIGEST, expected_bytes=len(w1bi.PAYLOAD), max_bytes=len(w1bi.PAYLOAD) + 1)
        self.assertFalse(self.target.exists(), "nothing partial is left behind")
        return caught.exception

    def test_a_short_body_says_the_input_was_cut_short(self) -> None:
        self.assertEqual(CUT_WORDS, str(self.fetch(("cut", 1000), close_after=1)))

    def test_a_complete_body_with_a_wrong_digest_keeps_the_digest_sentence(self) -> None:
        self.assertEqual("An input does not match the digest the controller granted.", str(self.fetch(("full", bytes(len(w1bi.PAYLOAD))), (409, w1bi.REMOVED_BODY))))


if __name__ == "__main__":
    unittest.main()
