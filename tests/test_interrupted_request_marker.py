"""An interrupted request is served with a marker and a plain title, so the page need not read the "intent:" subject to recognise it.

The task the request was for is served as ``task`` only when the target is a task and the reader may read it (the gate is ``visibility.operator_item``).
For any other reader, and for a target that is not a task, the served item holds no task id at all."""
from __future__ import annotations

import json
import unittest

from forgecommand import attention
from forgecommand import operator_state as ops
from forgecommand import visibility
from tests import fast_fixtures
from tests.test_availability_recovery import RecoveryFixture
from tests.test_task_ids_on_health_lines import ADMIN, STRANGER


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()


TASK = "zorvane-task-41"


class InterruptedRequestMarkerTests(RecoveryFixture):
    def setUp(self) -> None:
        super().setUp()
        self.controller.add_task(task_id=TASK, repository_id="example/forgecommand", objective="edit", risk_class="LOW", documentation_policy="auto")

    def interrupted_request_for(self, target: str) -> dict:
        with self.controller.db.transaction() as connection:
            connection.execute(
                "INSERT INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,idempotency_key,issued_at,expires_at,created_at,outcome) "
                "VALUES('intent-cut-9','local:uid:1000','human','local','task.cancel',?,?,'key-cut-9','2026-01-01T00:00:00+00:00','2026-01-01T00:10:00+00:00','2026-01-01T00:00:00+00:00','PENDING')",
                (target, "a" * 64))
        self.controller.recover()
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = ops.operator_view(connection)
        return {item["subject"]: item for item in items}["intent:intent-cut-9"]

    def served(self, item: dict, reading: visibility.Reading) -> tuple[dict, dict]:
        """The item and the summary lead as ``visibility.anonymise_operator`` serves them to this reader."""
        out = visibility.anonymise_operator({"items": [item], "lead": ops.rollup([item])["lead"]}, reading)
        return out["items"][0], out["lead"]

    def test_the_item_carries_the_marker_and_the_plain_title_for_every_reader(self) -> None:
        item = self.interrupted_request_for(TASK)
        for reading in (STRANGER, ADMIN):
            for shown in self.served(item, reading):
                self.assertIs(True, shown["interrupted"])
                self.assertEqual("An interrupted request needs attention", shown["title"])

    def test_a_reader_of_the_task_is_given_its_id(self) -> None:
        for shown in self.served(self.interrupted_request_for(TASK), ADMIN):
            self.assertEqual(TASK, shown["task"])

    def test_a_reader_who_may_not_read_the_task_finds_its_id_nowhere_in_the_item(self) -> None:
        for shown in self.served(self.interrupted_request_for(TASK), STRANGER):
            self.assertNotIn("task", shown)
            self.assertNotIn(TASK, json.dumps(shown))
            self.assertIn("The task.cancel request for a task was interrupted", shown["reason"])

    def test_a_target_that_is_not_a_task_gives_no_task_id(self) -> None:
        item = self.interrupted_request_for("fleet-zorvane")
        self.assertIs(True, item["interrupted"])
        for reading in (STRANGER, ADMIN):
            for shown in self.served(item, reading):
                self.assertNotIn("task", shown)
                self.assertIn("request for fleet-zorvane was interrupted", shown["reason"])

    def built(self, may_name) -> list[dict]:
        """The attention items the route serves, through the real builder, for a reader who may read every task (None) or the tasks ``may_name`` allows."""
        with self.controller.db.transaction(immediate=False) as connection:
            return [item.to_object() for item in attention.collect(connection, self.controller.settings, may_name=may_name)]

    def interrupted_object(self, may_name) -> dict:
        found = [item for item in self.built(may_name) if item["subject"] == "intent-cut-9"]
        self.assertEqual(1, len(found))
        return found[0]

    def test_the_builder_serves_the_marker_the_plain_title_and_the_task_to_a_reader_of_it(self) -> None:
        self.interrupted_request_for(TASK)
        shown = self.interrupted_object(None)
        self.assertIs(True, shown["interrupted"])
        self.assertEqual("An interrupted request needs attention", shown["title"])
        self.assertEqual(TASK, shown["task_id"])

    def test_the_builder_serves_no_task_id_to_a_reader_who_may_not_read_the_task(self) -> None:
        self.interrupted_request_for(TASK)
        shown = self.interrupted_object(lambda _task: False)
        self.assertIs(True, shown["interrupted"])
        self.assertEqual("An interrupted request needs attention", shown["title"])
        self.assertNotIn("task_id", shown)
        self.assertNotIn(TASK, json.dumps(shown))

    def test_the_builder_serves_no_task_id_for_a_target_that_is_not_a_task(self) -> None:
        self.interrupted_request_for("fleet-zorvane")
        for may_name in (None, lambda _task: False):
            shown = self.interrupted_object(may_name)
            self.assertIs(True, shown["interrupted"])
            self.assertNotIn("task_id", shown)

    def test_no_other_item_the_builder_serves_gains_the_marker(self) -> None:
        self.interrupted_request_for(TASK)
        with self.controller.db.transaction(immediate=False) as connection:
            real, _ = ops.operator_view(connection)
            served = [item.to_object() for item in attention.collect(connection, self.controller.settings, operator_items=[*real, ops.doctor_item("zorvane_check", "BLOCKED", "It cannot run.", "Fix it.")])]
        others = [item for item in served if item["subject"] != "intent-cut-9"]
        self.assertTrue(others)
        for item in others:
            self.assertNotIn("interrupted", item)

    def test_other_items_carry_no_marker(self) -> None:
        item = ops.doctor_item("database", "HEALTHY", "ok", None)
        self.assertNotIn("interrupted", item)
        self.assertNotIn("title", item)


if __name__ == "__main__":
    unittest.main()
