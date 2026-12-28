"""FC-43b1: the check at the end of an attempt, when its result arrives.

* A matching server settles the attempt's end check MATCH and the trust rule passes it.
* A different server settles it CHANGED: the endpoint is held and ``MODEL_CHANGED_DURING_ATTEMPT`` is appended in the SAME transaction as the settle and the result, the result stays as recorded
  evidence, and the task goes through the one retry decision (class ``UNAVAILABLE_INFERENCE_ENDPOINT``).
* A server that cannot be read settles it UNCONFIRMED: no hold, the same retry.
* A catalog-only endpoint (no declared harness or configuration source) with a matching catalog settles MATCH.
* Repeated failures stop at ``attempt_limit``; a replay or a duplicate settles once and retries once.
* A swap that is undone before the attempt ends passes: the stated limit of one reading at the end (pinned, not endorsed).
* The remote-transfer arrival settles in the same way (``tests/test_fc43_end_check_transfer.py``: that fixture needs the other module-level database set-up).
Everything runs in a throwaway tree over a fake model server; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import dataclasses
import json
import sqlite3
import unittest
from unittest.mock import patch

from forgecommand import end_check
from forgecommand import endpoint_hold as hold
from forgecommand import endpoints, model_change as mc
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from forgecommand.packets import atomic_write_json
from forgecommand.states import TaskState
from tests import fast_fixtures, test_controller
from tests.test_fc43_model_swap import SwapWorld
from tests.test_model_change import ENDPOINT, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

FAR_FUTURE = "2099-01-01T00:00:00+00:00"
CHANGED_WORDS = "the model changed during this work"
UNCONFIRMED_WORDS = "the model could not be confirmed at the end of this work"


class EndWorld(SwapWorld):
    result_packet = test_controller.ControllerTests.result_packet

    def setUp(self) -> None:
        super().setUp()
        self.seen_writer_free: list[bool] = []
        self.dispatch_reads: list[bool] = []

    def rebuild(self) -> None:
        super().rebuild()
        self.controller.end_check_seams = self.end_seams()

    def end_seams(self) -> mc.Seams:
        """Production reading of the fake server, with a probe: at every read, no write transaction may be open (the observation is outside any transaction)."""
        real = endpoints._fetch_catalog
        path = str(self.controller.settings.database)

        def fetch(*args, **kwargs):
            probe = sqlite3.connect(path, timeout=0.2, isolation_level=None)
            try:
                probe.execute("BEGIN IMMEDIATE")
                probe.execute("ROLLBACK")
                self.seen_writer_free.append(True)
            except sqlite3.OperationalError:
                self.seen_writer_free.append(False)
            finally:
                probe.close()
            return real(*args, **kwargs)
        return self.mcs(fetch=fetch)

    # ------------------------------------------------------------------ helpers
    def start(self, task_id: str = "D", attempt_limit: int = 3) -> dict:
        """The first dispatch of a task, or the next one for a task that was queued again.  (Dispatch also reads the server, FC-43b3; those reads are kept apart in ``dispatch_reads``.)"""
        before = len(self.seen_writer_free)
        try:
            if self.controller.db.query("SELECT 1 FROM tasks WHERE task_id=?", (task_id,)):
                self.controller.refresh_ready()
                return self.controller.dispatch_task(task_id)
            receipt = self.dispatch(task_id, attempt_limit=attempt_limit)
            self.assertEqual("PENDING", self.outcome(receipt["attempt_id"]))
            return receipt
        finally:
            self.dispatch_reads.extend(self.seen_writer_free[before:])
            del self.seen_writer_free[before:]

    def finish(self, receipt: dict) -> str:
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.end_check_seams = self.controller.end_check_seams or self.end_seams()
        return self.controller.ingest_result(path)

    def outcome(self, attempt_id: str) -> str | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return hold.end_check_outcome(connection, attempt_id)

    def task_state(self, task_id: str = "D") -> str:
        return str(self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def decisions(self, task_id: str = "D") -> list[dict]:
        return [dict(row) for row in self.controller.db.query("SELECT * FROM retry_decisions WHERE task_id=? ORDER BY rowid", (task_id,))]

    def events(self, event_type: str) -> list[dict]:
        return [dict(row) for row in self.controller.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY rowid", (event_type,))]

    def held(self) -> dict | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return hold.active_hold(connection, ENDPOINT)

    def hold_events(self) -> list[tuple[str, str, str]]:
        return [(row["event"], row["source"], row["reason_code"]) for row in self.controller.db.query("SELECT * FROM endpoint_hold_events ORDER BY event_id")]

    def recorded_result(self, attempt_id: str) -> bool:
        return self.controller.db.query("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (attempt_id,))[0][0] is not None

    def stored_outcome(self, attempt_id: str) -> dict:
        row = self.controller.db.query("SELECT outcome,observed_json,settled_at FROM attempt_end_checks WHERE attempt_id=?", (attempt_id,))[0]
        return {"outcome": row["outcome"], "observed": None if row["observed_json"] is None else json.loads(row["observed_json"]), "settled_at": row["settled_at"]}

    def queue_again(self, task_id: str = "D") -> None:
        """Let the deferred retry come due (the test's clock is far ahead of the decision's delay)."""
        self.assertEqual(1, len(self.controller.apply_due_retries(now=FAR_FUTURE)))
        self.assertEqual("QUEUED", self.task_state(task_id))


class MatchAndMismatchTests(EndWorld):
    def test_a_matching_server_settles_match_and_the_result_is_trusted_and_proceeds_as_before(self) -> None:
        receipt = self.start()
        self.assertEqual("accepted", self.finish(receipt))
        attempt_id = receipt["attempt_id"]
        self.assertEqual("MATCH", self.outcome(attempt_id))
        self.assertIsNone(self.trust(attempt_id))
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state())
        self.assertIsNone(self.held())
        self.assertEqual([], self.events(end_check.CHANGED_EVENT) + self.events(end_check.UNCONFIRMED_EVENT))
        self.assertEqual([], self.decisions())
        stored = self.stored_outcome(attempt_id)
        self.assertEqual(set(stored["observed"]["observed"]), {"catalog_digest", "harness_digest", "config_digest"})
        self.assertTrue(all(len(value) == 64 for value in stored["observed"]["observed"].values()))      # digests only
        self.assertEqual([True], self.seen_writer_free)      # the server was read once, with no write transaction open
        self.assertEqual([True], self.dispatch_reads)      # and once at dispatch, before the attempt was claimed, also with none open

    def test_a_different_server_settles_changed_holds_the_endpoint_records_the_event_and_sends_the_task_back(self) -> None:
        receipt = self.start()
        attempt_id = receipt["attempt_id"]
        self.change_server()
        self.assertEqual("accepted", self.finish(receipt))
        self.assertEqual("CHANGED", self.outcome(attempt_id))
        self.assertEqual("unqualified_capability:" + hold.MODEL_CHANGED_DURING_WORK, self.trust(attempt_id))
        self.assertTrue(self.recorded_result(attempt_id))      # the result stays as recorded evidence
        active = self.held()
        self.assertEqual(("MODEL_CHANGED_DURING_ATTEMPT", "end_check", "controller"), (active["reason_code"], active["source"], active["set_by"]))
        self.assertEqual([("SET", "end_check", "MODEL_CHANGED_DURING_ATTEMPT")], self.hold_events())
        (event,) = self.events(end_check.CHANGED_EVENT)
        self.assertIn(CHANGED_WORDS, event["reason"])
        self.assertEqual(attempt_id, event["attempt_id"])
        detail = json.loads(event["details_json"])
        self.assertEqual([ENDPOINT, ["served_model_id", "catalog_digest", "harness_digest", "config_digest", "build"]], [detail["endpoint_id"], detail["differs_in"]])
        self.assertEqual(TaskState.REWORK, self.task_state())
        (decision,) = self.decisions()
        self.assertEqual((attempt_id, "UNAVAILABLE_INFERENCE_ENDPOINT", "DEFER", "PENDING"), (decision["attempt_id"], decision["failure_class"], decision["action"], decision["status"]))
        self.assertIn(CHANGED_WORDS, decision["reason"])
        self.assertNotIn(self.server.models[0], json.dumps(detail) + decision["reason"] + event["reason"])      # no observed value is shown, only field names
        # the next dispatch to the held endpoint is refused (the task waits), and a person's release brings it back
        self.queue_again()
        self.controller.refresh_ready()
        with self.assertRaises(hold.EndpointHeld):
            self.controller.dispatch_task("D")

    def test_a_server_that_cannot_be_read_settles_unconfirmed_sets_no_hold_and_sends_the_task_back(self) -> None:
        receipt = self.start()
        attempt_id = receipt["attempt_id"]
        self.write_engine("0" * 64, "ref", running=False)
        self.assertEqual("accepted", self.finish(receipt))
        self.assertEqual("UNCONFIRMED", self.outcome(attempt_id))
        self.assertEqual("unqualified_capability:" + hold.MODEL_IDENTITY_UNCONFIRMED, self.trust(attempt_id))
        self.assertIsNone(self.held())
        self.assertEqual([], self.hold_events())
        (event,) = self.events(end_check.UNCONFIRMED_EVENT)
        self.assertIn(UNCONFIRMED_WORDS, event["reason"])
        self.assertIn("harness", event["reason"])      # which source could not be read; never its contents
        self.assertEqual([], self.events(end_check.CHANGED_EVENT))
        self.assertTrue(self.recorded_result(attempt_id))
        self.assertEqual(TaskState.REWORK, self.task_state())
        (decision,) = self.decisions()
        self.assertEqual(("UNAVAILABLE_INFERENCE_ENDPOINT", "DEFER"), (decision["failure_class"], decision["action"]))
        self.assertIn(UNCONFIRMED_WORDS, decision["reason"])
        self.assertIsNone(self.stored_outcome(attempt_id)["observed"]["observed"].get("harness_digest"))      # nothing was read from the unreadable source

    def test_a_catalog_only_endpoint_with_a_matching_catalog_settles_match(self) -> None:
        settings = self.controller.settings
        stripped = tuple(dataclasses.replace(item, identity_sources_json=None) if item.endpoint_id == ENDPOINT else item for item in settings.inference_endpoints)
        self.controller.settings = dataclasses.replace(settings, inference_endpoints=stripped)
        self.assertIsNone(self.controller.settings.endpoint(ENDPOINT).identity_sources)
        first = self.start()
        self.write_engine("0" * 64, "ref", running=False)      # (the sources the endpoint does not declare are not read at all, so this is not a problem)
        self.assertEqual("accepted", self.finish(first))
        self.assertEqual("MATCH", self.outcome(first["attempt_id"]))
        self.assertIsNone(self.trust(first["attempt_id"]))
        self.assertEqual({"catalog_digest"}, set(self.stored_outcome(first["attempt_id"])["observed"]["observed"]))
        self.assertEqual((TaskState.RESULT_PENDING, None), (self.task_state(), self.held()))
        # the part that IS declared is still compared: a different served model is a change, and only that field is named
        second = self.start("E")
        self.server.models = ["next-generation-model"]
        self.assertEqual("accepted", self.finish(second))
        self.assertEqual("CHANGED", self.outcome(second["attempt_id"]))
        (event,) = self.events(end_check.CHANGED_EVENT)
        self.assertEqual(["served_model_id", "catalog_digest"], json.loads(event["details_json"])["differs_in"])

    def test_a_swap_that_is_undone_before_the_attempt_ends_passes_the_stated_limit(self) -> None:
        """One reading at the end cannot see a swap that was put back; the watch loop (FC-43c2) is what narrows this.  Pinned so a change to it is deliberate."""
        receipt = self.start()
        self.change_server()
        self.revert_server()
        self.assertEqual("accepted", self.finish(receipt))
        self.assertEqual("MATCH", self.outcome(receipt["attempt_id"]))
        self.assertIsNone(self.trust(receipt["attempt_id"]))
        self.assertEqual((TaskState.RESULT_PENDING, None, []), (self.task_state(), self.held(), self.decisions()))

    def test_one_transaction_settles_holds_records_the_event_and_retries_or_none_of_it(self) -> None:
        receipt = self.start()
        attempt_id = receipt["attempt_id"]
        self.change_server()
        with patch.object(Controller, "_record_failure_in_transaction", side_effect=ConductorError("boom")):
            with self.assertRaises(ConductorError):
                self.finish(receipt)
        self.assertEqual("PENDING", self.outcome(attempt_id))      # the row, the hold, the event, the result and the task state all rolled back together
        self.assertIsNone(self.held())
        self.assertEqual([], self.events(end_check.CHANGED_EVENT))
        self.assertFalse(self.recorded_result(attempt_id))
        self.assertEqual(TaskState.RUNNING, self.task_state())
        self.assertEqual("accepted", self.finish(receipt))      # and the arrival can simply be retried
        self.assertEqual("CHANGED", self.outcome(attempt_id))


class BoundedRetryTests(EndWorld):
    def test_repeated_unreadable_ends_stop_at_attempt_limit(self) -> None:
        first = self.start(attempt_limit=2)      # (dispatch reads the server too, so it is readable when the work starts and unreadable when the work ends)
        self.write_engine("0" * 64, "ref", running=False)
        self.finish(first)
        self.assertEqual("DEFER", self.decisions()[0]["action"])
        self.queue_again()
        self.revert_server()
        second = self.start()
        self.write_engine("0" * 64, "ref", running=False)
        self.assertEqual(2, self.controller.db.query("SELECT current_attempt FROM tasks WHERE task_id='D'")[0][0])
        self.finish(second)
        self.assertEqual(["UNCONFIRMED", "UNCONFIRMED"], [self.outcome(first["attempt_id"]), self.outcome(second["attempt_id"])])
        last = self.decisions()[-1]
        self.assertEqual((second["attempt_id"], "FAIL", "FINAL"), (last["attempt_id"], last["action"], last["status"]))
        self.assertIn("task attempt limit reached", last["reason"])
        self.assertEqual(TaskState.REWORK, self.task_state())      # the existing attempts-used-up state: a person decides
        self.assertEqual([], self.controller.apply_due_retries(now=FAR_FUTURE))
        self.assertEqual(TaskState.REWORK, self.task_state())
        self.assertEqual(2, self.controller.db.query("SELECT COUNT(*) FROM attempts WHERE task_id='D'")[0][0])

    def test_repeated_mismatches_stop_at_attempt_limit_with_the_hold_released_between(self) -> None:
        first = self.start(attempt_limit=2)
        self.change_server()
        self.finish(first)
        self.assertEqual("CHANGED", self.outcome(first["attempt_id"]))
        self.queue_again()
        with self.controller.db.transaction() as connection:      # a person released the hold after putting the qualified model back, then it changed again
            self.assertTrue(hold.release_hold(connection, ENDPOINT, actor="test", at="2026-11-05T12:00:00Z"))
        self.revert_server()      # (dispatch reads the server too: it is the qualified one when the work starts)
        second = self.start()
        self.change_server()
        self.finish(second)
        self.assertEqual("CHANGED", self.outcome(second["attempt_id"]))
        last = self.decisions()[-1]
        self.assertEqual((second["attempt_id"], "FAIL"), (last["attempt_id"], last["action"]))
        self.assertEqual(TaskState.REWORK, self.task_state())
        self.assertEqual(["SET", "RELEASED", "SET"], [event for event, _source, _reason in self.hold_events()])
        self.assertEqual([], self.controller.apply_due_retries(now=FAR_FUTURE))
        self.assertEqual(2, self.controller.db.query("SELECT COUNT(*) FROM attempts WHERE task_id='D'")[0][0])


class ReplayTests(EndWorld):
    def test_a_replayed_arrival_settles_once_and_retries_once(self) -> None:
        receipt = self.start()
        self.change_server()
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.assertEqual("accepted", self.finish(receipt))
        reads = len(self.seen_writer_free)
        stored = self.stored_outcome(receipt["attempt_id"])
        self.assertEqual("duplicate-identical", self.controller.ingest_result(path))
        self.assertEqual(reads, len(self.seen_writer_free))      # the settled row is not observed again
        self.assertEqual(stored, self.stored_outcome(receipt["attempt_id"]))
        self.assertEqual((1, 1, 1), (len(self.events(end_check.CHANGED_EVENT)), len(self.decisions()), len(self.hold_events())))

    def test_two_arrivals_that_both_observed_settle_once_and_the_second_does_nothing_more(self) -> None:
        receipt = self.start()
        attempt_id = receipt["attempt_id"]
        self.change_server()
        both = [end_check.observe_end_check(self.controller.db, self.controller.settings, attempt_id, self.end_seams()) for _ in range(2)]      # (two arrivals read before either wrote)
        self.assertEqual(["CHANGED", "CHANGED"], [item.outcome for item in both])
        task = self.controller.db.query("SELECT repository_id FROM tasks WHERE task_id='D'")[0]
        results = []
        for item in both:
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE tasks SET state='RESULT_PENDING' WHERE task_id='D' AND state IN ('LEASED','RUNNING')")
                results.append(self.controller._settle_end_check(connection, item, task_id="D", repository_id=task["repository_id"]))
        self.assertEqual([True, False], results)
        self.assertEqual((1, 1, 1), (len(self.events(end_check.CHANGED_EVENT)), len(self.decisions()), len(self.hold_events())))

    def test_a_row_settled_elsewhere_is_left_alone_and_nothing_more_happens(self) -> None:
        receipt = self.start()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"], "UNCONFIRMED")      # (what the start-up settle of a later slice writes)
        self.change_server()
        self.assertEqual("accepted", self.finish(receipt))
        self.assertEqual("UNCONFIRMED", self.outcome(receipt["attempt_id"]))
        self.assertEqual(([], [], None, TaskState.RESULT_PENDING), (self.events(end_check.CHANGED_EVENT), self.decisions(), self.held(), self.task_state()))
        self.assertEqual([], self.seen_writer_free)      # no PENDING row: the server was not read at all
        self.assertEqual("unqualified_capability:" + hold.MODEL_IDENTITY_UNCONFIRMED, self.trust(receipt["attempt_id"]))      # the trust rule still keeps the output away from acceptance


if __name__ == "__main__":
    unittest.main()
