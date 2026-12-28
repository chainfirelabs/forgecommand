"""FC-43b2: at controller start, an ended attempt whose end check is still PENDING settles UNCONFIRMED (nothing is observed).

* A crash between the result and the settle transaction leaves a PENDING row; it stays untrusted until start, then settles UNCONFIRMED with one audit event and no hold.
* An attempt that is still running keeps its PENDING row.
* A second start does nothing more.
* An attempt that was not qualified also has a PENDING row; it settles too.
Runs in a throwaway tree over a fake model server; no live root and no fixed port.
"""
from __future__ import annotations

import sqlite3

from forgecommand import end_check
from tests.test_fc43_end_check import EndWorld
from tests.test_model_change import setUpModule  # noqa: F401  (setUpModule is picked up by unittest)


class StartSettlesEndedPendingChecksTests(EndWorld):
    def mark(self, attempt_id: str, status: str) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET status=? WHERE attempt_id=?", (status, attempt_id))

    def status(self, attempt_id: str) -> str:
        return str(self.controller.db.query("SELECT status FROM attempts WHERE attempt_id=?", (attempt_id,))[0]["status"])

    def test_an_ended_attempt_left_pending_stays_untrusted_until_start_then_settles_unconfirmed_once(self) -> None:
        attempt_id = self.start()["attempt_id"]
        self.mark(attempt_id, "MISSING_RESULT")      # the result arrived and the controller stopped before the settle transaction
        self.assertEqual("PENDING", self.outcome(attempt_id))
        self.assertIsNotNone(self.trust(attempt_id))
        self.controller.recover()
        self.assertEqual("UNCONFIRMED", self.outcome(attempt_id))
        self.assertIsNotNone(self.trust(attempt_id))
        events = self.events(end_check.UNCONFIRMED_EVENT)
        self.assertEqual([attempt_id], [event["attempt_id"] for event in events])
        self.assertEqual("controller", events[0]["actor"])
        self.assertIn(end_check.UNCONFIRMED_WORDS, events[0]["reason"])
        self.assertIsNone(self.held())
        self.assertEqual({}, self.stored_outcome(attempt_id)["observed"]["observed"])      # nothing was observed
        self.assertEqual([], self.seen_writer_free)      # the endpoint was not read

    def test_a_running_attempts_pending_row_is_left_alone(self) -> None:
        attempt_id = self.start()["attempt_id"]
        self.assertIn(self.status(attempt_id), {"CREATED", "DISPATCHING", "LEASED", "RUNNING"})
        self.controller.recover()
        self.assertEqual("PENDING", self.outcome(attempt_id))
        self.assertEqual([], self.events(end_check.UNCONFIRMED_EVENT))
        self.mark(attempt_id, "RUNNING")
        self.controller.recover()
        self.assertEqual("PENDING", self.outcome(attempt_id))
        self.assertEqual([], self.events(end_check.UNCONFIRMED_EVENT))

    def test_a_second_start_does_nothing_more(self) -> None:
        attempt_id = self.start()["attempt_id"]
        self.mark(attempt_id, "MISSING_RESULT")
        first = self.controller.recover()
        settled_at = self.stored_outcome(attempt_id)["settled_at"]
        second = self.controller.recover()
        self.assertEqual([attempt_id], first["end_checks_settled_unconfirmed"])
        self.assertEqual([], second["end_checks_settled_unconfirmed"])
        self.assertEqual(1, len(self.events(end_check.UNCONFIRMED_EVENT)))
        self.assertEqual(settled_at, self.stored_outcome(attempt_id)["settled_at"])

    def test_an_unqualified_ended_attempts_pending_row_also_settles(self) -> None:
        attempt_id = self.start()["attempt_id"]
        self.mark(attempt_id, "MISSING_RESULT")
        raw = sqlite3.connect(str(self.controller.settings.database), isolation_level=None)
        try:      # (the ledger is immutable; the test builds an unqualified record by recreating the row, which dispatch writes for an unqualified attempt too)
            row = raw.execute("SELECT capability_id,controller_build,recorded_at FROM attempt_qualifications WHERE attempt_id=?", (attempt_id,)).fetchone()
            raw.execute("DROP TRIGGER attempt_qualifications_immutable_delete")
            raw.execute("DELETE FROM attempt_qualifications WHERE attempt_id=?", (attempt_id,))
            raw.execute("INSERT INTO attempt_qualifications(attempt_id,capability_id,status,reason_code,controller_build,policy_required,recorded_at) VALUES(?,?,?,?,?,?,?)",
                        (attempt_id, row[0], "UNQUALIFIED", "NOT_QUALIFIED", row[1], 0, row[2]))
            raw.execute("CREATE TRIGGER attempt_qualifications_immutable_delete BEFORE DELETE ON attempt_qualifications BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
        finally:
            raw.close()
        self.assertEqual("UNQUALIFIED", self.row(attempt_id)["status"])
        self.assertEqual("PENDING", self.outcome(attempt_id))
        self.controller.recover()
        self.assertEqual("UNCONFIRMED", self.outcome(attempt_id))
        self.assertEqual([attempt_id], [event["attempt_id"] for event in self.events(end_check.UNCONFIRMED_EVENT)])
