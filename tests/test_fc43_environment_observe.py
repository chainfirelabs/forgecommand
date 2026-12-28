"""FC-43b4: the environment dispatch path reads the inference endpoint live, outside any transaction, before it claims an attempt.

* A server that matches the active Fleet's manifest endpoint is dispatched exactly as before.
* A different server sets the endpoint hold (source ``watch``, ``observed_by: dispatch``) and the advance is refused with EndpointHeld: no attempt, claim, worker, worktree, lease, runtime or binding row.
* A server that cannot be read defers in plain words: no hold, and no row.
* An active Fleet that changed between the observation and the writer transaction defers (nothing is left behind).
* A remote capability and an already-held endpoint are not observed.
Everything runs in a throwaway tree with fake catalog seams; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import Mock

from forgecommand import endpoint_hold as hold
from forgecommand import model_change
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.environment_advance_fixture import CATALOG, EnvironmentAdvanceFixture
from tests.test_environment_hold import OWNED

ENDPOINT = "endpoint-one"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EnvironmentObserveTests(EnvironmentAdvanceFixture):
    def setUp(self) -> None:
        super().setUp()
        self.reads = 0
        self.set_server(CATALOG)

    def set_server(self, catalog: bytes | Exception, after=None) -> None:
        def fetch(*args, **kwargs):
            self.reads += 1
            if after is not None:
                after()
            if isinstance(catalog, Exception):
                raise catalog
            return catalog
        self.controller.end_check_seams = model_change.Seams(fetch=fetch)

    def ready(self) -> str:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        self.start = Mock(side_effect=lambda **kwargs: ("fake-session", None))
        self.controller._start_acp_runtime = self.start
        return execution_id

    def assert_nothing_owned(self) -> None:
        for table in OWNED:
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        self.start.assert_not_called()

    def active(self) -> dict | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return hold.active_hold(connection, ENDPOINT)

    def events(self) -> list:
        return self.controller.db.query("SELECT * FROM endpoint_hold_events")

    def test_a_matching_server_is_read_once_and_dispatched(self) -> None:
        execution_id = self.ready()
        result = self.controller.environment_advance(execution_id)
        self.assertEqual("fake-session", result[0]["session_id"])
        self.assertEqual((1, None, []), (self.reads, self.active(), self.events()))
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM attempts")))

    def test_a_different_server_sets_the_hold_and_creates_nothing(self) -> None:
        execution_id = self.ready()
        self.set_server(b'{"data":[{"id":"other-model"}]}')
        with self.assertRaises(hold.EndpointHeld) as refused:
            self.controller.environment_advance(execution_id)
        self.assertEqual((ENDPOINT, "MODEL_CHANGE_DETECTED"), (refused.exception.endpoint_id, refused.exception.reason_code))
        self.assert_nothing_owned()
        active = self.active()
        self.assertEqual(("MODEL_CHANGE_DETECTED", "watch"), (active["reason_code"], active["source"]))
        self.assertEqual("dispatch", json.loads(self.events()[0]["detail_json"])["observed_by"])
        self.assertEqual("QUEUED", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
        # the next advance finds the hold and does not read the server again
        with self.assertRaises(hold.EndpointHeld):
            self.controller.environment_advance(execution_id)
        self.assertEqual(1, self.reads)
        self.assert_nothing_owned()

    def test_a_server_that_cannot_be_read_defers_with_no_hold_and_creates_nothing(self) -> None:
        execution_id = self.ready()
        self.set_server(OSError("connection refused"))
        with self.assertRaises(ConductorError) as refused:
            self.controller.environment_advance(execution_id)
        self.assertNotIsInstance(refused.exception, hold.EndpointHeld)
        self.assertIn("its model could not be confirmed", str(refused.exception))
        self.assertIn("Nothing was started", str(refused.exception))
        self.assertEqual((None, []), (self.active(), self.events()))
        self.assert_nothing_owned()
        # once the server can be read again the same node starts
        self.set_server(CATALOG)
        self.assertEqual("fake-session", self.controller.environment_advance(execution_id)[0]["session_id"])

    def test_an_active_fleet_that_changed_after_the_observation_defers_and_creates_nothing(self) -> None:
        execution_id = self.ready()
        self.set_server(CATALOG, after=lambda: setattr(self.controller, "_active_fleet_binding", lambda connection, endpoint_id: ("fleet-other", "0" * 64)))
        with self.assertRaises(ConductorError) as refused:
            self.controller.environment_advance(execution_id)
        self.assertIn("the active Fleet changed while the endpoint was checked", str(refused.exception))
        self.assertIn("the node stays queued", str(refused.exception))
        self.assertEqual((1, None, []), (self.reads, self.active(), self.events()))
        self.assert_nothing_owned()

    def test_a_remote_capability_is_not_observed(self) -> None:
        execution_id = self.ready()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET machine_id='remote-one' WHERE capability_id=?", ("omp-acp:" + ENDPOINT,))
        try:
            self.controller.environment_advance(execution_id)      # (remote placement is judged elsewhere; this only asserts it is not observed here)
        except Exception:  # noqa: BLE001
            pass
        self.assertEqual((0, None, []), (self.reads, self.active(), self.events()))

    def test_an_already_held_endpoint_is_not_observed(self) -> None:
        execution_id = self.ready()
        with self.controller.db.transaction() as connection:
            hold.set_hold(connection, ENDPOINT, reason_code="MODEL_CHANGE_DETECTED", source="watch", actor="controller", at="2026-01-01T00:00:00+00:00", detail={})
        with self.assertRaises(hold.EndpointHeld):
            self.controller.environment_advance(execution_id)
        self.assertEqual(0, self.reads)
        self.assert_nothing_owned()


if __name__ == "__main__":
    unittest.main()
