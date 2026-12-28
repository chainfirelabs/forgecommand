"""FC-43b3: dispatch observes the inference endpoint live, outside any transaction, before it claims an attempt.

* A server that matches the active Fleet's manifest endpoint is dispatched exactly as before.
* A different server sets the endpoint hold (source ``watch``, ``observed_by: dispatch``) in its own short transaction and refuses: no attempt, the task stays READY.
* A server that cannot be read defers in plain words naming the unreadable sources: no hold, no attempt, the task stays READY.
* A remote capability, a held endpoint and a task without an active Fleet entry are not observed; dispatch is as it was.
* An active Fleet that changed between the observation and the dispatch transaction defers (try again).
Everything runs in a throwaway tree over a fake model server; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import dispatch, endpoints
from forgecommand import endpoint_hold as hold
from forgecommand.errors import ConductorError
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests.test_fc43_model_swap import SwapWorld
from tests.test_model_change import ENDPOINT, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)


class DispatchObserveWorld(SwapWorld):
    def setUp(self) -> None:
        super().setUp()
        self.reads: list[bool] = []      # one entry per catalog read; True when no write transaction was open at that moment
        self.controller.end_check_seams = self.counting_seams()

    def counting_seams(self, after=None):
        real = endpoints._fetch_catalog
        path = str(self.controller.settings.database)

        def fetch(*args, **kwargs):
            probe = sqlite3.connect(path, timeout=0.2, isolation_level=None)
            try:
                probe.execute("BEGIN IMMEDIATE")
                probe.execute("ROLLBACK")
                self.reads.append(True)
            except sqlite3.OperationalError:
                self.reads.append(False)
            finally:
                probe.close()
            result = real(*args, **kwargs)
            if after is not None:
                after()
            return result
        return self.mcs(fetch=fetch)

    def task_state(self, task_id: str = "D") -> str:
        return str(self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def attempts(self, task_id: str = "D") -> int:
        return int(self.controller.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=?", (task_id,))[0][0])

    def active(self) -> dict | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return hold.active_hold(connection, ENDPOINT)

    def hold_events(self) -> list[dict]:
        return [dict(row) for row in self.controller.db.query("SELECT * FROM endpoint_hold_events ORDER BY event_id")]


class ObserveAtDispatchTests(DispatchObserveWorld):
    def test_a_matching_server_is_dispatched_after_one_read_with_no_write_transaction_open(self) -> None:
        receipt = self.dispatch("D")
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])
        self.assertEqual([True], self.reads)
        self.assertEqual((1, None, []), (self.attempts(), self.active(), self.hold_events()))
        self.assertEqual("QUALIFIED", self.row(receipt["attempt_id"])["status"])

    def test_a_different_server_sets_the_hold_and_dispatch_is_refused_with_no_attempt(self) -> None:
        self.change_server()
        with self.assertRaises(hold.EndpointHeld) as refused:
            self.dispatch("D")
        self.assertEqual((ENDPOINT, "MODEL_CHANGE_DETECTED"), (refused.exception.endpoint_id, refused.exception.reason_code))
        self.assertEqual((0, TaskState.READY, [True]), (self.attempts(), self.task_state(), self.reads))
        active = self.active()
        self.assertEqual(("MODEL_CHANGE_DETECTED", "watch", "controller"), (active["reason_code"], active["source"], active["set_by"]))
        (event,) = self.hold_events()
        self.assertEqual(("SET", "watch", "MODEL_CHANGE_DETECTED", ENDPOINT), (event["event"], event["source"], event["reason_code"], event["endpoint_id"]))
        detail = json.loads(event["detail_json"])
        self.assertEqual("dispatch", detail["observed_by"])
        self.assertEqual("fleet-quick", detail["compared_against_fleet"])
        self.assertEqual(["served_model_id", "catalog_digest", "harness_digest", "config_digest", "build"], detail["differs_in"])
        self.assertNotIn(self.server.models[0], json.dumps(detail))      # field names only, never what the server returned
        # the next dispatch finds the hold and does not read the server again
        with self.assertRaises(hold.EndpointHeld):
            self.controller.dispatch_task("D")
        self.assertEqual([True], self.reads)
        self.assertEqual(1, len(self.hold_events()))

    def test_a_server_that_cannot_be_read_defers_with_no_hold_and_no_attempt(self) -> None:
        self.write_engine("0" * 64, "ref", running=False)
        with self.assertRaises(ConductorError) as refused:
            self.dispatch("D")
        words = str(refused.exception)
        self.assertNotIsInstance(refused.exception, hold.EndpointHeld)
        self.assertIn(f"inference endpoint '{ENDPOINT}'", words)
        self.assertIn("its model could not be confirmed (could not read: harness)", words)
        self.assertIn("Nothing was started", words)
        self.assertIn("Next: check the server is running", words)
        self.assertEqual((0, TaskState.READY, None, []), (self.attempts(), self.task_state(), self.active(), self.hold_events()))
        # once the server can be read again the same task dispatches
        self.write_engine("1" * 64, "ref")
        self.revert_server()
        receipt = self.controller.dispatch_task("D")
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])
        self.assertEqual((1, [True, True]), (self.attempts(), self.reads))

    def test_a_remote_capability_is_not_observed_and_dispatch_is_as_before(self) -> None:
        self.change_server()      # (a local endpoint would be held; a remote one is covered by the end check at trust)
        remote = SimpleNamespace(machine_id="remote-one", capability_id="remote-runner@remote-one", evidence={"inference_endpoint_id": ENDPOINT})
        self.controller.add_task(task_id="D", repository_id="example/forgecommand", objective="edit", risk_class="LOW", documentation_policy="auto",
                                 allowed_write_scope=None, required_checks=None, attempt_limit=3)
        self.controller.refresh_ready()
        with patch.object(type(self.controller), "_selected_capability_for_task", return_value=remote):
            with self.assertRaises(ConductorError) as refused:
                self.controller.dispatch_task("D")
        self.assertIn("is not known to this controller", str(refused.exception))      # (FC-43g3: a remote machine is judged from its own report, not from the controller's server; this one never reported)
        self.assertNotIsInstance(refused.exception, hold.EndpointHeld)
        self.assertEqual(([], None, []), (self.reads, self.active(), self.hold_events()))

    def test_a_held_endpoint_is_not_observed(self) -> None:
        self.change_server()
        with self.controller.db.transaction() as connection:
            self.assertTrue(hold.set_hold(connection, ENDPOINT, reason_code="PREPARING_CHANGE", source="person", actor="test", at="2026-11-05T12:00:00Z"))
        with self.assertRaises(hold.EndpointHeld) as refused:
            self.dispatch("D")
        self.assertEqual("PREPARING_CHANGE", refused.exception.reason_code)
        self.assertEqual(([], 0, 1), (self.reads, self.attempts(), len(self.hold_events())))

    def test_an_active_fleet_that_changed_while_the_endpoint_was_checked_defers(self) -> None:
        real = dispatch.load_active_fleet
        state = {"seen": 0}

        def changed():
            state["seen"] = len(self.reads)

        def load(connection):
            fleet, reason = real(connection)
            if fleet is not None and state["seen"]:      # from the first read on, the active Fleet is another one
                fleet = replace(fleet, activation={**dict(fleet.activation), "fleet_id": "fleet-newer"})
            return fleet, reason
        self.controller.end_check_seams = self.counting_seams(after=changed)
        with patch.object(dispatch, "load_active_fleet", load):
            with self.assertRaises(ConductorError) as refused:
                self.dispatch("D")
        self.assertIn("the active Fleet changed while the endpoint was checked", str(refused.exception))
        self.assertNotIsInstance(refused.exception, hold.EndpointHeld)
        self.assertEqual(([True], 0, TaskState.READY, None), (self.reads, self.attempts(), self.task_state(), self.active()))


if __name__ == "__main__":
    unittest.main()
