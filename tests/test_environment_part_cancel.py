"""ECO-D-238: canceling one part's task cancels that part and the parts that depend on it; the other parts keep running.

A cancel written by this controller carries ``"cancel_scope": "PART"`` in the environment event payload.  The event
type stays ``CANCELED`` (no new type, no schema change).  A CANCELED event without that marker was written before the
change, when one canceled part canceled the whole environment, and it still reads that way.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import Mock

from forgecommand.contract_ledger import ContractLedger
from forgecommand.environment_requests import execution_finished
from forgecommand import environment_saga
from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _event(number: int, event_type: str, node_id: str | None, **extra: object) -> dict:
    payload = {"event_id": f"event-{number}", "event_type": event_type, "node_id": node_id, **extra}
    return {"event_id": f"event-{number}", "payload_sha256": f"digest-{number}", "event_type": event_type,
            "node_id": node_id, "payload_json": json.dumps(payload)}


def _derive(events: list[dict], parts: tuple[str, ...] = ("part-a", "part-b", "part-c")) -> dict:
    nodes = [{"node_id": part, "member_id": "member-" + part, "task_id": "task-" + part, "node_kind": "repository"} for part in parts]
    return ContractLedger._derive_execution_status({"execution_id": "execution-example", "saga_id": "saga-example"},  # noqa: SLF001 - the one status reducer
                                                   [_event(0, "STARTED", None), *events], nodes)


def _states(status: dict) -> dict[str, str]:
    return {node["node_id"]: node["state"] for node in status["nodes"]}


class PartCancelStatusTests(unittest.TestCase):
    def test_a_part_cancel_keeps_the_environment_started(self) -> None:
        status = _derive([_event(1, "CANCELED", "part-a", cancel_scope="PART")])
        self.assertEqual("STARTED", status["state"])
        self.assertEqual({"part-a": "CANCELED", "part-b": "QUEUED", "part-c": "QUEUED"}, _states(status))
        self.assertFalse(execution_finished(status))

    def test_an_old_cancel_without_the_marker_still_cancels_the_whole_environment(self) -> None:
        status = _derive([_event(1, "CANCELED", "part-a")])
        self.assertEqual("CANCELED", status["state"])
        self.assertEqual({"part-a": "CANCELED", "part-b": "QUEUED", "part-c": "QUEUED"}, _states(status))
        self.assertTrue(execution_finished(status))

    def test_an_unreadable_cancel_payload_reads_as_the_old_whole_environment_cancel(self) -> None:
        event = _event(1, "CANCELED", "part-a")
        event["payload_json"] = "not json"
        self.assertEqual("CANCELED", _derive([event])["state"])

    def test_every_part_canceled_one_by_one_reads_as_a_canceled_environment(self) -> None:
        status = _derive([_event(number, "CANCELED", part, cancel_scope="PART") for number, part in enumerate(("part-a", "part-b", "part-c"), start=1)])
        self.assertEqual("CANCELED", status["state"])
        self.assertTrue(execution_finished(status))

    def test_accepted_and_canceled_parts_close_the_environment_without_canceling_it(self) -> None:
        status = _derive([_event(1, "CANCELED", "part-a", cancel_scope="PART"),
                          _event(2, "REVIEW_PASSED", "part-b"), _event(3, "REVIEW_PASSED", "part-c")])
        self.assertEqual("FINISHED_SOME_CANCELED", status["state"])      # ECO-D-292 (tests.test_environment_closing_state)
        self.assertEqual({"part-a": "CANCELED", "part-b": "ACCEPTED", "part-c": "ACCEPTED"}, _states(status))
        self.assertTrue(execution_finished(status))


class DependentsOfACanceledPartTests(unittest.TestCase):
    def test_transitive_dependents_are_canceled_and_independent_parts_are_not(self) -> None:
        states = {"root": "CANCELED", "middle": "QUEUED", "leaf": "UNSATISFIED_PRECONDITION", "free": "QUEUED", "done": "ACCEPTED"}
        depends = {"root": [], "middle": ["root"], "leaf": ["middle"], "free": [], "done": ["root"]}
        self.assertEqual({"middle": "root", "leaf": "middle"}, environment_saga.parts_canceled_by_dependency(states, depends))

    def test_nothing_is_canceled_when_no_part_is_canceled(self) -> None:
        self.assertEqual({}, environment_saga.parts_canceled_by_dependency({"root": "QUEUED", "next": "QUEUED"}, {"root": [], "next": ["root"]}))


class PartCancelAdvanceTests(EnvironmentAdvanceFixture):
    def _parts(self, execution_id: str, root: str, successor: str) -> tuple[str, str]:
        rows = {row["node_id"]: row["task_id"] for row in self.controller.db.query(
            "SELECT node_id,task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))}
        return rows[root], rows[successor]

    def test_canceling_a_part_cancels_its_dependent_on_the_next_advance(self) -> None:
        execution_id, _successor_repo, root, successor, _successor_id = self._queued_two_repository_execution()
        root_task, successor_task = self._parts(execution_id, root, successor)
        self.controller.cancel_task(root_task)

        status = self.controller.environment_execution_status(execution_id)
        self.assertEqual("STARTED", status["state"])
        self.assertEqual({root: "CANCELED", successor: "QUEUED"}, _states(status))
        marker = self.controller.db.query("SELECT payload_json FROM environment_execution_events WHERE execution_id=? AND event_type='CANCELED'", (execution_id,))
        self.assertEqual(["PART"], [json.loads(row["payload_json"]).get("cancel_scope") for row in marker])

        self.controller._prepare_environment_root = Mock(side_effect=AssertionError("a dependent of a canceled part must not start"))  # noqa: SLF001 - launch seam
        result = self.controller.environment_advance(execution_id)

        self.controller._prepare_environment_root.assert_not_called()  # noqa: SLF001 - launch seam
        self.assertEqual([{"execution_id": execution_id, "node_id": successor, "canceled": "DEPENDENCY_CANCELED", "words": environment_saga.DEPENDENCY_CANCELED_WORDS}], result)
        self.assertEqual("CANCELED", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (successor_task,))[0]["state"])
        events = self.controller.db.query("SELECT payload_json,reason FROM environment_execution_events WHERE execution_id=? AND node_id=? AND event_type='CANCELED'", (execution_id, successor))
        self.assertEqual([environment_saga.DEPENDENCY_CANCELED_WORDS], [row["reason"] for row in events])
        self.assertEqual({"cancel_scope": "PART", "canceled_because_of": root},
                         {key: json.loads(events[0]["payload_json"]).get(key) for key in ("cancel_scope", "canceled_because_of")})
        after = self.controller.environment_execution_status(execution_id)
        self.assertEqual({root: "CANCELED", successor: "CANCELED"}, _states(after))
        self.assertEqual("CANCELED", after["state"])
        self.assertEqual([], self.controller.environment_advance(execution_id))

    def test_a_stored_old_whole_environment_cancel_still_reads_canceled_and_cancels_nothing_more(self) -> None:
        execution_id, _successor_repo, root, successor, _successor_id = self._queued_two_repository_execution()
        root_task, successor_task = self._parts(execution_id, root, successor)
        writer = self.controller._append_environment_event  # noqa: SLF001 - stand in for the writer before ECO-D-238

        def old_writer(connection, **kwargs):
            kwargs.pop("part_cancel", None)
            return writer(connection, **kwargs)
        self.controller._append_environment_event = old_writer  # noqa: SLF001 - an event without the part-cancel marker
        self.controller.cancel_task(root_task)
        del self.controller._append_environment_event  # noqa: SLF001 - back to the real writer

        status = self.controller.environment_execution_status(execution_id)
        self.assertEqual("CANCELED", status["state"])
        self.assertEqual({root: "CANCELED", successor: "QUEUED"}, _states(status))
        self.assertTrue(execution_finished(status))
        self.assertEqual([], self.controller.environment_advance(execution_id))
        self.assertEqual("QUEUED", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (successor_task,))[0]["state"])

    def test_canceling_the_dependent_leaves_the_independent_part_running(self) -> None:
        execution_id, _successor_repo, root, successor, _successor_id = self._queued_two_repository_execution()
        _root_task, successor_task = self._parts(execution_id, root, successor)
        self.controller.cancel_task(successor_task)

        status = self.controller.environment_execution_status(execution_id)
        self.assertEqual("STARTED", status["state"])
        self.assertEqual({root: "QUEUED", successor: "CANCELED"}, _states(status))
        self.assertFalse(execution_finished(status))

        self.controller.environment_eligibility = Mock(return_value={"availability": "AVAILABLE", "reason_codes": [], "task_packet_context": {"dependency_evidence": []}})
        self.controller._environment_checkout_moved = Mock(return_value=None)  # noqa: SLF001 - no real checkout move in this case
        self.controller._prepare_environment_root = Mock(  # noqa: SLF001 - records which parts the call tried to start
            side_effect=lambda _execution_id, node, *_args, **_kwargs: {"node_id": node["node_id"], "attempt_id": "attempt-example"})
        result = self.controller.environment_advance(execution_id)

        self.assertEqual([root], [call.args[1]["node_id"] for call in self.controller._prepare_environment_root.call_args_list])  # noqa: SLF001 - the stand-in set above
        self.assertEqual([{"node_id": root, "attempt_id": "attempt-example"}], result)
        self.assertEqual("STARTED", self.controller.environment_execution_status(execution_id)["state"])


if __name__ == "__main__":
    unittest.main()
