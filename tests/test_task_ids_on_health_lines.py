"""ECO-D-232 with ECO-D-224: a task id is shown only to a reader who may read that task, and to an administrator it comes as a link target.

Three lines named a task by its id without asking: the Health line "maintenance ... for <task>", the interrupted-request line "for <target>", and the stopped step's
"found none (...)" line, which quoted the audit row's list of the other steps of the plan."""
from __future__ import annotations

import json
import unittest

from forgecommand import operator_state as ops
from forgecommand import visibility
from forgecommand.database import utc_now
from tests import fast_fixtures
from tests.test_availability_recovery import RecoveryFixture


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()


STRANGER = visibility.Reading(False, False, lambda task_id, repository_id: False, lambda repository_id: False, lambda request_id: False, lambda work_project_id: False, False)
ADMIN = visibility.Reading(True, True, lambda task_id, repository_id: True, lambda repository_id: True, lambda request_id: True, lambda work_project_id: True, True)


class TaskIdOnHealthLinesTests(RecoveryFixture):
    def setUp(self) -> None:
        super().setUp()
        self.controller.add_task(task_id="D", repository_id="example/forgecommand", objective="edit", risk_class="LOW", documentation_policy="auto")

    def repeating_fault_on(self, subject: str) -> dict:
        now = utc_now()
        fault = {"phase": "maintenance.dispatch_ready", "subject": subject, "error_type": "OSError", "error": "disk full", "first_seen_at": now, "last_seen_at": now, "count": "3"}
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('maintenance_state',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (json.dumps({"recovered": True, "started_at": now, "last_cycle_completed_at": now, "written_at": now, "interval_seconds": 60.0, "open_faults": [fault]}), now))
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = ops.operator_view(connection)
        return {item["subject"]: item for item in items}["health:maintenance"]

    def interrupted_request_for(self, target: str) -> dict:
        with self.controller.db.transaction() as connection:
            connection.execute(
                "INSERT INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,idempotency_key,issued_at,expires_at,created_at,outcome) "
                "VALUES('intent-cut-1','local:uid:1000','human','local','task.cancel',?,?,'key-cut-1','2026-01-01T00:00:00+00:00','2026-01-01T00:10:00+00:00','2026-01-01T00:00:00+00:00','PENDING')",
                (target, "a" * 64))
        self.controller.recover()
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = ops.operator_view(connection)
        return {item["subject"]: item for item in items}["intent:intent-cut-1"]

    def test_a_maintenance_fault_for_a_task_names_it_only_to_a_reader_of_the_task(self) -> None:
        item = self.repeating_fault_on("D")
        stranger = visibility.operator_item(item, STRANGER)
        self.assertNotIn("for D failed", stranger["reason"])
        self.assertIn("for one task failed", stranger["reason"])
        self.assertNotIn("task", stranger)
        admin = visibility.operator_item(item, ADMIN)
        self.assertIn("for D failed", admin["reason"])
        self.assertEqual("D", admin["task"], "the page makes this id a link to the task's detail view")
        for shown in (stranger, admin):
            self.assertFalse({"reads_task", "reason_unnamed"} & set(shown), "the two working keys never reach a reader")

    def test_a_maintenance_fault_for_something_that_is_not_a_task_is_left_alone(self) -> None:
        stranger = visibility.operator_item(self.repeating_fault_on("lease-7"), STRANGER)
        self.assertIn("for lease-7 failed", stranger["reason"])
        self.assertNotIn("task", stranger)

    def test_the_command_line_view_keeps_the_id(self) -> None:
        self.assertIn("for D failed", self.repeating_fault_on("D")["reason"])

    def test_an_interrupted_request_for_a_task_names_it_only_to_a_reader_of_the_task(self) -> None:
        item = self.interrupted_request_for("D")
        stranger = visibility.operator_item(item, STRANGER)
        self.assertIn("The task.cancel request for a task was interrupted", stranger["reason"])
        self.assertNotIn("for D was", stranger["reason"])
        admin = visibility.operator_item(item, ADMIN)
        self.assertIn("The task.cancel request for D was interrupted", admin["reason"])
        self.assertEqual("D", admin["task"])
        self.assertFalse({"reads_task", "reason_unnamed"} & set(stranger) | {"reads_task", "reason_unnamed"} & set(admin))

    def test_an_interrupted_request_for_something_else_keeps_its_target(self) -> None:
        stranger = visibility.operator_item(self.interrupted_request_for("fleet-a"), STRANGER)
        self.assertIn("request for fleet-a was interrupted", stranger["reason"])

    def test_the_health_summary_controller_row_names_the_task_only_to_a_reader_of_it(self) -> None:
        self.repeating_fault_on("D")
        def controller_row(reading):
            with self.controller.db.transaction(immediate=False) as connection:
                rows = ops.status_summary(connection, self.controller.settings, host={}, servers=[], listener=None,
                                          controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"}, reading=reading)["rows"]
            return next(row for row in rows if row["area"] == "controller")
        stranger, admin = controller_row(STRANGER), controller_row(ADMIN)
        self.assertIn("for one task failed", stranger["sentence"])
        self.assertNotIn("maintenance_task", stranger["facts"])
        self.assertIn("for D failed", admin["sentence"])
        self.assertEqual("D", admin["facts"]["maintenance_task"])
        self.assertIn("for one task failed", controller_row(None)["sentence"], "a caller without sign-in reads no task")

    def test_the_lead_of_the_summary_is_worded_the_same_way(self) -> None:
        item = self.repeating_fault_on("D")
        lead = ops.rollup([item])["lead"]
        self.assertIn("for one task failed", visibility.operator_item(lead, STRANGER)["reason"])


if __name__ == "__main__":
    unittest.main()
