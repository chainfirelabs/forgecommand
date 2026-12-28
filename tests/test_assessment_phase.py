"""FC-27.2 (D-077): how the assessment work sits in the controller's maintenance cycle, following the approval-advice pattern.

* The phase ``run_assessments`` comes BEFORE ``integrate_ready``, and one failing phase never stops the others.
* Pending work is derived from the database and de-duplicated in memory; the network part runs on a daemon thread that writes only event rows, never raises, and never holds a database write lock
  while it talks to the service (so it cannot block scheduling or an intent).
* What needs a person appears in the attention list with its choices bound to a precondition digest, and the request card says in words why a change is waiting.

Fakes only (see ``tests.assessment_world``).  Nothing here touches a live root or a real service.
"""
from __future__ import annotations

import time
import unittest
from unittest.mock import patch

from forgecommand import assessment_client, assessment_runs, attention, service as service_module
from forgecommand.assessment_runs import AssessmentRunService
from forgecommand.controller import Controller
from forgecommand.request_flow import RequestFlow
from tests import fast_fixtures
from tests.assessment_world import AssessmentWorld, policy_with_gate
from tests.fixtures.fake_testsecurity import ALL_SCOPES, KEY


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PhaseWorld(AssessmentWorld, unittest.TestCase):
    def setUp(self) -> None:
        self.build_world()


class CycleTests(PhaseWorld):
    def test_the_assessment_phase_runs_before_integration_and_a_failing_phase_stops_nothing(self) -> None:
        order: list[str] = []
        self.verified(self.submit([self.STEP]))
        real = self.service.run_pending

        def recorded(*args, **kwargs):
            order.append("run_assessments")
            return real(*args, **kwargs)
        with patch.object(self.service, "run_pending", recorded), patch.object(Controller, "integrate_ready", lambda controller: order.append("integrate_ready") or []):
            service_module.run_maintenance_cycle(self.controller)
        self.assertEqual(["run_assessments", "integrate_ready"], [name for name in order if name in {"run_assessments", "integrate_ready"}])
        self.assertEqual("SUBMITTING", self.event_names()[0], "the cycle started the step")

        def broken(*args, **kwargs):
            raise RuntimeError("the assessment phase broke")
        order.clear()
        with patch.object(self.service, "run_pending", broken), patch.object(Controller, "integrate_ready", lambda controller: order.append("integrate_ready") or []):
            service_module.run_maintenance_cycle(self.controller)
        self.assertEqual(["integrate_ready"], order, "the next phase still ran")

    def test_every_cycle_moves_the_steps_on_until_they_end_and_then_sends_nothing(self) -> None:
        self.verified(self.submit([self.STEP]))
        for _ in range(8):
            service_module.run_maintenance_cycle(self.controller)
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED", "COMPLETED"], self.event_names())
        count = len(self.server.requests)
        service_module.run_maintenance_cycle(self.controller)
        self.assertEqual(count, len(self.server.requests))

    def test_the_default_service_is_built_once_and_reads_the_controllers_timeout(self) -> None:
        self.controller._assessment_runs = None
        built = self.controller.assessment_runs()
        self.assertIs(built, self.controller.assessment_runs())
        self.assertEqual(self.settings.assessment_run_timeout_seconds, built.timeout_seconds)
        self.assertEqual(assessment_runs.POLL_SECONDS, built.poll_seconds)


class ThreadTests(PhaseWorld):
    def test_work_is_deduplicated_while_it_is_in_flight_and_the_slot_is_freed_afterwards(self) -> None:
        self.verified(self.submit([self.STEP]))
        queued: list = []
        self.service._start = queued.append
        self.assertEqual(1, self.service.run_pending())
        self.assertEqual(0, self.service.run_pending(), "the same task is not started twice")
        self.assertEqual(0, self.service.run_pending())
        self.assertEqual(1, len(queued))
        queued[0]()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())
        self.assertEqual(1, self.service.run_pending(), "free again once the work ended")

    def test_the_work_never_raises_and_a_failure_leaves_the_step_as_it_was(self) -> None:
        self.verified(self.submit([self.STEP]))
        with patch.object(AssessmentRunService, "advance_task", side_effect=RuntimeError("boom")):
            self.assertEqual(1, self.service.run_pending(background=False))
        self.assertEqual([], self.events())
        with patch.object(AssessmentRunService, "pending", side_effect=RuntimeError("boom")):
            self.assertEqual(0, self.service.run_pending(background=False))
        with patch.object(assessment_client.AssessmentClient, "submit_run", side_effect=RuntimeError("boom")):
            self.assertEqual(1, self.service.run_pending(background=False))
        self.assertEqual(["SUBMITTING"], self.event_names(), "the request was written down first: the next cycle sends it with the same key")
        self.service._inflight.clear()
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1])

    def test_no_database_write_lock_is_held_while_the_service_is_asked(self) -> None:
        self.verified(self.submit([self.STEP]))
        proved: list[bool] = []
        real = assessment_client.AssessmentClient.submit_run

        def probing(client, *args, **kwargs):
            with self.db.transaction() as connection:         # a write transaction would block here (and fail after the busy timeout) if the service still held one
                connection.execute("SELECT 1")
            proved.append(True)
            return real(client, *args, **kwargs)
        with patch.object(assessment_client.AssessmentClient, "submit_run", probing):
            self.service.advance_task(self.task_id)
        self.assertEqual([True], proved)
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())

    def test_a_real_background_thread_does_the_work_and_the_caller_does_not_wait(self) -> None:
        self.verified(self.submit([self.STEP]))
        service = AssessmentRunService(lambda: self.controller, poll_seconds=0.0, client_seams={"resolver": lambda host, port, timeout: ["127.0.0.1"]})      # (the default thread starter)
        self.controller._assessment_runs = service
        started = time.monotonic()
        self.assertEqual(1, service.run_pending())
        deadline = time.monotonic() + 20
        while "SUBMITTED" not in self.event_names() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertIn("SUBMITTED", self.event_names())
        self.assertLess(time.monotonic() - started, 20)
        while service._inflight and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(set(), service._inflight)


class AttentionTests(PhaseWorld):
    def hold(self) -> None:
        policy_with_gate(self.controller, {"enabled": True, "block_at_severity": "high"})
        self.server.keys[KEY] = ["targets:read"]
        self.verified(self.submit([self.STEP]))
        self.run_to_end()

    def test_the_listing_binds_each_choice_to_a_precondition_digest(self) -> None:
        self.hold()
        items = [item for item in attention.list_items(self.controller) if item.kind == attention.ASSESSMENT]
        (item,) = items
        self.assertTrue(item.precondition_digest)
        by_key = {choice.key: choice for choice in item.choices}
        self.assertTrue(by_key["r"].precondition_digest and by_key["w"].precondition_digest)
        self.assertNotEqual(by_key["r"].precondition_digest, by_key["w"].precondition_digest)
        listing = attention.listing([item])
        self.assertEqual(1, listing["count"])
        self.assertEqual(attention.ASSESSMENT, listing["items"][0]["kind"])

    def test_the_item_goes_when_the_step_is_set_aside_or_retried(self) -> None:
        self.hold()
        count = lambda: len([item for item in attention.list_items(self.controller) if item.kind == attention.ASSESSMENT])      # noqa: E731
        self.assertEqual(1, count())
        self.server.keys[KEY] = list(ALL_SCOPES)
        assessment_runs.retry_step(self.controller, self.task_id, 0, actor="local:uid:1000")
        self.assertEqual(0, count(), "the step is running again, so nobody is waited for")

    def test_the_item_is_in_the_count_the_status_command_uses(self) -> None:
        self.hold()
        with self.db.transaction(immediate=False) as connection:
            self.assertGreaterEqual(attention.count_items(connection, self.settings), 1)

    def test_the_item_is_urgent_enough_to_come_before_a_stopped_task(self) -> None:
        self.assertLess(attention.URGENCY[attention.ASSESSMENT], attention.URGENCY[attention.REWORK_DECISION])
        self.assertIn(attention.ASSESSMENT, attention.KINDS)


class CardTests(PhaseWorld):
    def waiting(self):
        with self.db.transaction(immediate=False) as connection:
            return RequestFlow._waiting(connection, self.task_id, "READY_FOR_INTEGRATION", "implementation", None, None)

    def test_the_request_card_says_in_words_why_a_change_is_waiting_and_only_where_the_gate_is_on(self) -> None:
        self.verified(self.submit([self.STEP]))
        self.assertIsNone(self.waiting(), "with the gate off, nothing waits")
        policy_with_gate(self.controller, {"enabled": True, "block_at_severity": "high"})
        held = self.waiting()
        self.assertEqual("ASSESSMENT_PENDING", held["code"])
        self.assertIn("Waiting for its security assessment to finish before it is integrated", held["words"])
        self.server.keys[KEY] = ["targets:read"]
        self.run_to_end()
        held = self.waiting()
        self.assertEqual("ASSESSMENT_ERROR", held["code"])
        self.assertIn("ended without a result", held["words"])
        self.assertIn("Attention list", held["words"])
        self.assertNotIn(KEY, str(held))

    def test_a_task_without_steps_waits_for_nothing(self) -> None:
        plain = self.submit(None, task_id="plain", path="plain.txt")
        self.verified(plain, path="plain.txt")
        policy_with_gate(self.controller, {"enabled": True, "block_at_severity": "high"})
        with self.db.transaction(immediate=False) as connection:
            self.assertIsNone(RequestFlow._waiting(connection, plain["task_id"], "READY_FOR_INTEGRATION", "implementation", None, None))


if __name__ == "__main__":
    unittest.main()
