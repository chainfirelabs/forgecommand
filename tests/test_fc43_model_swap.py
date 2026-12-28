"""FC-43a: what ForgeCommand did when a model is swapped under running work (measured before any production change; cases 1 to 3 were updated by FC-43b3, where dispatch now reads the server).

Each test swaps the fake server's observed identity (served model, container image, configuration files) while ``controller.json`` stays
as recorded, then asserts what dispatch, the attempt's ``attempt_qualifications`` row and ``trust_refusal`` do, unconditionally.  The
findings are the contract's "Measured" table (FC-43-CONTRACT.md).  Nothing touches a live root, port or model server.
"""
from __future__ import annotations

from unittest.mock import patch

from forgecommand import endpoint_hold as hold, model_change as mc
from forgecommand.controller import Controller
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from forgecommand.qualification_gate import QualifiedDispatchRefusal, attempt_qualification, trust_refusal
from tests import fast_fixtures, test_controller
from tests.test_model_change import ENDPOINT, ModelWorld, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)


class SwapWorld(ModelWorld):
    dispatch = test_controller.ControllerTests.dispatch

    def setUp(self) -> None:
        super().setUp()
        self.rebuild()

    def rebuild(self) -> None:
        """A controller restart: a new controller over the same database and the same, unchanged ``controller.json``."""
        self.controller = Controller.from_root(self.root)

    def row(self, attempt_id: str) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return attempt_qualification(connection, attempt_id) or {}

    def trust(self, attempt_id: str) -> str | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return trust_refusal(connection, attempt_id)

    def observed(self) -> tuple[int, dict]:
        return mc.observe_command(self.fresh(), ENDPOINT, self.mcs())


    def assert_refused_at_dispatch(self, task_id: str) -> None:
        """FC-43b3: dispatch reads the server, finds it is not the one the active Fleet qualified, holds the endpoint and starts nothing."""
        with self.assertRaises(hold.EndpointHeld) as refused:
            self.dispatch(task_id)
        self.assertEqual((ENDPOINT, "MODEL_CHANGE_DETECTED"), (refused.exception.endpoint_id, refused.exception.reason_code))
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=?", (task_id,))[0][0])

    def assert_dispatched_as_qualified(self, task_id: str) -> str:
        """The dispatch was allowed and the attempt's row says QUALIFIED against the Fleet that was active before any swap."""
        attempt_id = self.dispatch(task_id)["attempt_id"]
        fast_fixtures.settle_end_check(self.controller.db, attempt_id)      # FC-43c1: dispatch writes a PENDING end check; nothing settles it yet, so the test does
        row = self.row(attempt_id)
        self.assertEqual(("QUALIFIED", "QUALIFIED", "fleet-quick", PANE_ADAPTER_ID + ":" + ENDPOINT), (row["status"], row["reason_code"], row["fleet_id"], row["capability_id"]))
        self.assertIsNone(self.trust(attempt_id))
        return attempt_id


class SwapUnderRunningWorkTests(SwapWorld):
    def test_case_1_a_swapped_model_with_no_restart_is_still_dispatched_as_qualified_and_trusted(self) -> None:
        running = self.assert_dispatched_as_qualified("D")
        before = self.row(running)
        self.change_server()
        status, observation = self.observed()
        self.assertEqual((1, "CHANGED"), (status, observation["status"]))
        self.assertEqual(["served_model_id", "catalog_digest", "harness_digest", "config_digest", "build"], [item["field"] for item in observation["differences"]])
        self.assert_refused_at_dispatch("E")  # FC-43b3: dispatch asks the server, so the new task is not sent to the swapped model (it was recorded QUALIFIED before b3)
        self.assertEqual(before, self.row(running), "the running attempt's row is never updated")
        self.assertIsNone(self.trust(running))

    def test_case_2_a_controller_restart_with_an_unchanged_controller_json_changes_nothing(self) -> None:
        running = self.assert_dispatched_as_qualified("D")
        before = self.row(running)
        self.change_server()
        self.rebuild()
        self.assert_refused_at_dispatch("E")      # FC-43b3
        self.assertEqual(before, self.row(running))
        self.assertIsNone(self.trust(running))
        status, observation = self.observed()
        self.assertEqual((1, "CHANGED"), (status, observation["status"]))

    def test_case_3_a_changed_digest_with_the_same_model_name_is_seen_by_observe_and_by_dispatch(self) -> None:
        running = self.assert_dispatched_as_qualified("D")
        self.set_files("v2")
        status, observation = self.observed()
        self.assertEqual((1, "CHANGED", ["config_digest"]), (status, observation["status"], [item["field"] for item in observation["differences"]]))
        self.assertEqual(observation["recorded"]["served_model_id"], observation["observed"]["served_model_id"])
        self.assert_refused_at_dispatch("E")      # FC-43b3: the configuration digest differs, so dispatch holds the endpoint
        self.rebuild()
        with self.assertRaises(hold.EndpointHeld):      # and the hold survives a controller restart
            self.dispatch("F")
        self.assertIsNone(self.trust(running))

    def test_case_4_apply_refuses_while_a_lease_is_active_and_after_it_an_earlier_attempt_keeps_its_old_row_and_trust(self) -> None:
        running = self.assert_dispatched_as_qualified("D")
        before = self.row(running)
        self.change_server()
        with self.assertRaises(mc.ModelChangeRefusal) as refused:
            self.plan()
        self.assertEqual("WORK_IN_PROGRESS", refused.exception.code)
        # The idle guard is lifted here only to measure what an earlier attempt records once the change has been applied.
        with patch.object(mc, "_active_leases", return_value=0):
            plan, status, result = self.full_change()
        self.assertEqual((0, "ACTIVATED"), (status, result["status"]))
        self.assertEqual(plan["fleet"]["next"]["fleet_id"], self.active_fleet())
        self.assertEqual(before, self.row(running))
        self.assertEqual("fleet-quick", self.row(running)["fleet_id"])
        self.assertIsNone(self.trust(running))
        # The controller that is still running holds the old endpoint settings, so it refuses against the new Fleet until it restarts.
        with self.assertRaises(QualifiedDispatchRefusal) as stale:
            self.dispatch("E")
        self.assertEqual("RUNTIME_IDENTITY_MISMATCH", stale.exception.verdict.reason_code)
        self.rebuild()
        fresh = self.dispatch("F")["attempt_id"]
        self.assertEqual((plan["fleet"]["next"]["fleet_id"], "QUALIFIED"), (self.row(fresh)["fleet_id"], self.row(fresh)["status"]))
        fast_fixtures.settle_end_check(self.controller.db, fresh)
        self.assertIsNone(self.trust(fresh))
        self.assertIsNone(self.trust(running))
