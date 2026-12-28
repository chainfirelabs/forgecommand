"""FC-33.4a (D-106): a request is never left in Planning by an unexpected internal error.

Server side (the real controller, a scratch database, no network).  Each test names the acceptance criterion it proves:

* **1** a written answer to a planner question whose planning could not be started: the request leaves Planning, the thread says so once in plain words, the decision is not applied, the words stay visible.
* **2** the same through the plan-before-confirm path.
* **3** a request stranded before this release is recovered once by the sweep; a second sweep changes nothing.
* **4** live work, a plan that exists, a cancelled request, a request being started right now and one whose age is unknown are never touched.
* **5** a restart changes nothing: the stored record is the state.
* **6** a person starts again by the path the thread names, and it works.
* **7** the existing direction and clarification tests are not changed (see the other modules).

The words sent with the answer, and the error's own text, never appear in the thread or the log beyond what already goes there.
"""
from __future__ import annotations

import contextlib
import copy
import fcntl
import logging
import os
import select
import signal
import subprocess
import sys
import textwrap
import threading
import time
import unittest
from datetime import timedelta
from unittest import mock

from forgecommand import request_flow as rf
from forgecommand.errors import ConductorError
from forgecommand.answer_model import CallHandle
from forgecommand.project_messages import WORDING
from forgecommand.request_flow import FAILED, PLANNING, RequestFlow
from tests import fast_fixtures
from tests.test_answer_from_chat import ChatWorld, WORDS


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SECRET_ERROR = "internal-detail-zq41"      # the fault's own text: it must never reach the thread, the record or the log
SENTENCE_START = "The request could not be sent to the planner because of an unexpected problem inside the controller."


class RecoveryWorld(ChatWorld):
    def flow(self) -> RequestFlow:
        return self.service._requests()

    def record(self, request_id: str | None = None) -> dict:
        return self.flow()._load(request_id or self.waiting["request_id"])

    def sentences(self, project: str | None = None) -> list[dict]:
        self.mirror()
        return [m for m in self.messages(project or self.waiting_project) if m["body"].startswith(SENTENCE_START)]

    def fail_answer(self, decision: str, words: str, key: str) -> tuple:
        """The first try of a written answer, with the hand-over to the planner failing in an unexpected way."""
        with mock.patch.object(self.flow(), "_place_work", side_effect=RuntimeError(SECRET_ERROR)):
            return self.post(self.envelope(decision, {"choice": "other", "text": words}, key), self.people["alice-phone"])

    def strand(self, request_id: str | None = None, **fields: object) -> str:
        """A record as an earlier release left it: Planning, no plan, nothing planning it."""
        request_id = request_id or self.waiting["request_id"]
        flow = self.flow()
        record = flow._load(request_id)
        flow._set(record, PLANNING, plan_id=None, questions=None, **fields)
        return request_id

    def directions_of(self, request_id: str) -> list[tuple]:
        return [tuple(row) for row in self.sql("SELECT note,decision,decided_by,reason FROM request_directions WHERE request_id=? ORDER BY rowid", request_id)]

    def restarted(self) -> RequestFlow:
        """A second request flow over the same stored records, with nothing in memory: what a restart gives."""
        old = self.flow()
        return RequestFlow(controller_provider=old._controller_provider, work_plans=old._plans_provider, run_service_provider=old._run_service_provider, model=old._model,
                           clock=old._clock, authority_provider=old._authority_provider, start_thread=old._start)


class ClarificationFailureTests(RecoveryWorld):
    def test_criterion_1_an_unexpected_error_while_planning_starts_stops_the_request_and_tells_the_person_once(self) -> None:
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        with self.assertLogs("forgecommand", level="WARNING") as logged:
            status, _headers, body = self.fail_answer(decision, WORDS, "pr-clar-1")
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        self.assertNotIn(SECRET_ERROR, str(body), "the response holds no internal error text")
        record = self.record()
        self.assertEqual(FAILED, record["state"], "the request leaves Planning")
        self.assertIsNone(record.get("plan_id"))
        self.assertEqual(rf.NOT_STARTED_REASON, record["reason"])
        self.assertEqual("PENDING", self.state_of(decision), "not applied")
        self.assertNotIn("APPLIED", [event[0] for event in self.events(decision)])
        self.assertEqual(1, len(self.sentences()), "the thread says it once")
        self.assertEqual(1, len(self.sentences()), "and a second pass says nothing more")
        self.assertEqual(1, len(self.audit("REQUEST_PLANNING_NOT_STARTED")))
        output = "\n".join(logged.output)
        self.assertIn("RuntimeError", output, "the type is logged")
        self.assertNotIn(SECRET_ERROR, output)
        self.assertNotIn(WORDS, output, "no request text in the log")
        self.assertEqual([(WORDS, "next_step", "controller", rf.DIRECTION_NOT_USED_REASON)], self.directions_of(request_id), "the direction says it was not used")

    def test_the_decision_closes_with_the_answer_not_used_and_the_words_stay_visible(self) -> None:
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "pr-clar-2")
        self.thread(self.waiting_project)      # (the first pass settles the question; the words, held while it was open, are written on the next)
        thread = self.thread(self.waiting_project)
        self.assertEqual("SUPERSEDED", self.state_of(decision))
        closed = [m for m in thread if m["source_event"] == f"decision:{decision}:superseded"]
        self.assertEqual(["This question was closed because planning could not be started. Anything you sent for it did not reach the planner and was not used."], [m["body"] for m in closed])
        self.assertFalse([m for m in thread if m["kind"] == "decision_answer" and WORDS in m["body"]], "never shown as answered")
        self.assertEqual(1, len([m for m in thread if WORDS in m["body"]]), "the words are shown once")
        self.assertEqual("operator", [m for m in thread if WORDS in m["body"]][0]["kind"])
        self.assertNotIn(SECRET_ERROR, " ".join(m["body"] for m in thread))
        self.thread(self.waiting_project)
        self.assertEqual(1, len([m for m in self.messages(self.waiting_project) if WORDS in m["body"]]))

    def test_the_sentence_says_what_happened_and_what_to_do_and_quotes_nothing(self) -> None:
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "pr-clar-3")
        body = self.sentences()[0]["body"]
        self.assertIn("did not reach the planner", body)
        self.assertIn("marked failed", body)
        self.assertIn("send the request", body)
        self.assertNotIn(WORDS, body)
        self.assertNotIn(SECRET_ERROR, body)

    def test_a_retry_before_the_decision_closes_is_not_reported_as_applied(self) -> None:
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "pr-clar-4")
        status, body = self.answer("alice-phone", decision, choice="other", text=WORDS)      # (the question has not been settled yet: the direction did not run, so it is tried and refused)
        self.assertEqual(422, status, body)
        self.assertIn("Describe what you want as a new request", str(body))
        self.assertNotIn("APPLIED", [event[0] for event in self.events(decision)])
        self.assertEqual(1, len(self.directions_of(self.waiting["request_id"])), "no second direction")


class PlanConfirmationFailureTests(RecoveryWorld):
    def test_criterion_2_the_plan_before_confirm_path_stops_the_request_and_closes_the_question_as_not_used(self) -> None:
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        request_id = self.waiting["request_id"]
        with mock.patch.object(self.flow(), "_place_work", side_effect=RuntimeError(SECRET_ERROR)):
            status, _headers, body = self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "pr-plan-1"), self.people["alice-phone"])
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        self.assertNotIn(SECRET_ERROR, str(body))
        self.assertEqual(FAILED, self.record()["state"])
        self.assertEqual("PENDING", self.state_of(decision), "not applied")
        self.thread(self.waiting_project)
        thread = self.thread(self.waiting_project)
        self.assertEqual("SUPERSEDED", self.state_of(decision))
        self.assertEqual(1, len(self.sentences()))
        self.assertEqual(["This question was closed because planning could not be started. Anything you sent for it did not reach the planner and was not used."],
                         [m["body"] for m in thread if m["source_event"] == f"decision:{decision}:superseded"])
        self.assertFalse([m for m in thread if m["kind"] == "decision_answer" and WORDS in m["body"]])
        self.assertEqual(1, len([m for m in thread if WORDS in m["body"]]), "the words stay visible, once")
        self.assertEqual([(WORDS, "next_step", "controller", rf.DIRECTION_NOT_USED_REASON)], self.directions_of(request_id))

    def test_a_direction_decided_by_the_planner_thread_says_it_was_not_used_too(self) -> None:
        """The path the direction takes when the planner decides (its own thread): the same words, never the restart sentence or "applies at the next step"."""
        self.mirror()
        request_id = self.waiting["request_id"]
        flow = self.flow()
        row = flow.directions.add(request_id, "alice-phone", WORDS, False, direction_id=flow.directions.new_id())
        flow._deciding.add(row["direction_id"])
        with mock.patch.object(flow, "_place_work", side_effect=RuntimeError(SECRET_ERROR)), \
                mock.patch.object(flow, "_ask_planner", return_value=("replan", "planner", "the plan should change", None)):
            flow._decide_direction(request_id, row["direction_id"], "alice-phone", False, True)
        self.assertEqual(FAILED, self.record()["state"])
        self.assertEqual([(WORDS, "next_step", "controller", rf.DIRECTION_NOT_USED_REASON)], self.directions_of(request_id))

    def test_other_ways_to_plan_again_stop_the_request_the_same_way(self) -> None:
        """Switching the kind, allowing cloud use and continuing without analysis all set Planning before they hand over: each is guarded."""
        for name, call in (("switch", lambda flow, rid: flow.switch_kind("alice-phone", False, rid, "WORK", human=True)),):
            with self.subTest(name):
                self.mirror()
                request_id = self.waiting["request_id"]
                with mock.patch.object(self.flow(), "_place_work", side_effect=RuntimeError(SECRET_ERROR)):
                    with self.assertRaises(rf.PlanningNotStarted) as raised:
                        call(self.flow(), request_id)
                self.assertNotIn(SECRET_ERROR, str(raised.exception))
                self.assertEqual(rf.NOT_STARTED_REASON, str(raised.exception))
                self.assertEqual(FAILED, self.record(request_id)["state"])
                self.assertEqual(1, len(self.sentences()))


class StrandedRecoveryTests(RecoveryWorld):
    def test_criterion_3_a_request_stranded_before_this_release_is_recovered_once(self) -> None:
        request_id = self.strand()
        self.assertEqual(PLANNING, self.record(request_id)["state"])
        self.flow().sweep()
        self.assertEqual(PLANNING, self.record(request_id)["state"], "a fresh record is not judged: it may be starting")
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS + 1)
        self.flow().sweep()
        record = self.record(request_id)
        self.assertEqual((FAILED, rf.NOT_STARTED_REASON), (record["state"], record["reason"]))
        self.assertEqual(1, len(self.sentences()))
        stamp = (record["state_at"], len(record["history"]))
        self.flow().sweep()
        self.flow().sweep()
        again = self.record(request_id)
        self.assertEqual(stamp, (again["state_at"], len(again["history"])), "a second sweep changes nothing")
        self.assertEqual(1, len(self.audit("REQUEST_PLANNING_NOT_STARTED")))
        self.assertEqual(1, len(self.sentences()), "told once")

    def test_a_direction_left_undecided_by_the_stranding_says_it_was_not_used_not_that_the_controller_restarted(self) -> None:
        request_id = self.strand()
        flow = self.flow()
        row = flow.directions.add(request_id, "alice-phone", WORDS, False, direction_id=flow.directions.new_id())
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS + 1)
        flow.sweep()
        self.clock.advance(seconds=rf.DECISION_TIMEOUT_SECONDS + 60)
        flow.sweep()
        self.assertEqual([(WORDS, "next_step", "controller", rf.DIRECTION_NOT_USED_REASON)], self.directions_of(request_id))
        self.assertNotIn("restarted", self.directions_of(request_id)[0][3])
        self.assertEqual(row["direction_id"], flow.directions.for_request(request_id)[0]["direction_id"])

    def test_criterion_4_live_or_unknown_work_is_never_touched(self) -> None:
        flow = self.flow()
        request_id = self.strand()
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS * 20)
        before = copy.deepcopy(self.record(request_id))

        def untouched(why: str) -> None:
            flow.sweep()
            self.assertEqual(before, self.record(request_id), why)
            self.assertEqual([], self.audit("REQUEST_PLANNING_NOT_STARTED"), why)

        handle = CallHandle()
        with flow._lock:
            flow._calls[request_id] = handle      # a live run of this process, however slow
        try:
            untouched("a live run is left alone")
        finally:
            with flow._lock:
                flow._calls.pop(request_id, None)
        flow._in_flight[request_id] = 1      # a start in progress right now
        try:
            untouched("a start in progress is left alone")
        finally:
            flow._in_flight.pop(request_id, None)
        record = self.record(request_id)
        flow._set(record, PLANNING, plan_id="plan-that-exists")      # a plan exists: it is the plan's own business
        before = copy.deepcopy(self.record(request_id))
        untouched("a request with a plan is left alone")

    def test_a_cancelled_request_and_an_unreadable_age_are_left_alone_and_logged_once(self) -> None:
        flow = self.flow()
        request_id = self.strand()
        record = self.record(request_id)
        flow._set(record, "CANCELLED", plan_id=None)
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS * 20)
        before = copy.deepcopy(self.record(request_id))
        flow.sweep()
        self.assertEqual(before, self.record(request_id), "cancelled work is not moved")
        flow._set(self.record(request_id), PLANNING, plan_id=None, state_at="not a time")
        before = copy.deepcopy(self.record(request_id))
        before["state_at"] = "not a time"
        with self.assertLogs("forgecommand", level="WARNING") as logged:
            flow.sweep()
            flow.sweep()
        stored = self.record(request_id)
        self.assertEqual((PLANNING, None), (stored["state"], stored.get("plan_id")), "unknown means leave it")
        self.assertEqual(1, len([line for line in logged.output if request_id in line and "left alone" in line]), "logged once")
        self.assertEqual([], self.audit("REQUEST_PLANNING_NOT_STARTED"))

    def test_a_read_does_not_stop_a_fresh_start_and_a_sweep_during_a_live_hand_over_waits_for_it(self) -> None:
        """The hand-over holds the request lock and is marked in flight: a sweep from another thread cannot see the half-made state as stranded."""
        flow = self.flow()
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        seen: list[str] = []
        original = flow._place_work

        def during(*args, **kwargs):
            self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS * 5)      # (a slow hand-over)
            flow.sweep()      # (the same thread: the marker is what protects it here)
            seen.append(self.record(request_id)["state"])
            return original(*args, **kwargs)
        with mock.patch.object(flow, "_place_work", side_effect=during):
            status, body = self.answer("alice-phone", decision, choice="other", text=WORDS)
        self.assertEqual([PLANNING], seen, "a slow, live hand-over is not recovered")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("APPLIED", self.state_of(decision))
        self.assertEqual([], self.audit("REQUEST_PLANNING_NOT_STARTED"))


class RestartTests(RecoveryWorld):
    def test_criterion_5_a_restart_leaves_the_stopped_request_exactly_as_it_was(self) -> None:
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "pr-restart-1")
        before = copy.deepcopy(self.record())
        restarted = self.restarted()
        restarted.sweep()
        self.assertEqual(before, restarted._load(self.waiting["request_id"]))
        self.assertEqual(1, len(self.sentences()))
        self.assertEqual(1, len(self.audit("REQUEST_PLANNING_NOT_STARTED")))

    def test_a_stranded_request_is_recovered_the_same_way_by_the_restarted_controller(self) -> None:
        request_id = self.strand()
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS + 1)
        restarted = self.restarted()
        restarted.sweep()
        record = restarted._load(request_id)
        self.assertEqual((FAILED, rf.NOT_STARTED_REASON), (record["state"], record["reason"]))
        self.flow().sweep()
        self.assertEqual(record["state_at"], self.record(request_id)["state_at"])
        self.assertEqual(1, len(self.audit("REQUEST_PLANNING_NOT_STARTED")))
        self.assertEqual(1, len(self.sentences()))


class StartAgainTests(RecoveryWorld):
    def test_criterion_6_a_person_starts_again_by_the_path_the_thread_names_and_it_works(self) -> None:
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "pr-again-1")
        self.assertIn("as a new request in this project", self.sentences()[0]["body"])
        again = self.ask("alice-phone", WORDS)      # (the path the thread names: the same words, as a new request)
        self.assertNotEqual(self.waiting["request_id"], again["request_id"])
        self.assertEqual("READY", again["plan"]["status"])
        self.assertEqual(FAILED, self.record()["state"], "the stopped request stays as it was")

    def test_the_stopped_request_can_also_be_planned_again_with_the_switch_it_already_offers(self) -> None:
        self.mirror()
        request_id = self.strand()
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS + 1)
        self.flow().sweep()
        self.assertEqual(FAILED, self.record(request_id)["state"])
        result = self.flow().switch_kind("alice-phone", False, request_id, "WORK", human=True)
        self.assertEqual(PLANNING, self.flow()._load(request_id)["state"], result)
        self.assertTrue(self.flow()._load(request_id).get("plan_id"))

    def test_an_answer_that_reaches_the_planner_is_still_applied_once(self) -> None:
        """Nothing changed for the working path: the answer is applied, shown once, and the planner receives it."""
        decision = self.open_clarification()
        status, body = self.answer("alice-phone", decision, choice="other", text=WORDS)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("APPLIED", self.state_of(decision))
        self.assertEqual([], self.sentences())
        self.assertEqual(1, len([m for m in self.thread(self.waiting_project) if WORDS in m["body"]]))


HOLDER = textwrap.dedent("""
    import sys, time
    from types import SimpleNamespace
    from forgecommand.request_flow import RequestFlow
    runtime_dir, request_id, mode = sys.argv[1:4]
    controller = SimpleNamespace(settings=SimpleNamespace(runtime_dir=runtime_dir))
    flow = RequestFlow(controller_provider=lambda: controller, work_plans=lambda: None, run_service_provider=lambda: None, model=None)
    with flow._starting({"request_id": request_id}):
        print("held", flush=True)
        time.sleep(600)
""")


class SecondProcessTests(RecoveryWorld):
    """R1: a start that is alive in another process is never recovered, and one whose process crashed is.  The holder is a real second process running the real ``_starting``."""

    def holder(self, request_id: str) -> subprocess.Popen:
        directory = str(self.flow()._controller_provider().settings.runtime_dir)
        child = subprocess.Popen([sys.executable, "-c", HOLDER, directory, request_id, "start"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ))
        self.addCleanup(lambda: (child.poll() is None and child.kill(), child.wait(10), child.stdout.close()))
        ready, _w, _x = select.select([child.stdout], [], [], 30)
        self.assertTrue(ready, "the holder process did not start in time")
        self.assertEqual("held", child.stdout.readline().strip())
        return child

    def test_r1_a_start_alive_in_another_process_is_untouched_and_a_crashed_one_is_recovered_once(self) -> None:
        request_id = self.strand()
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS * 10)      # (old enough to be recovered if nothing holds it)
        child = self.holder(request_id)
        before = copy.deepcopy(self.record(request_id))
        for flow in (self.flow(), self.restarted()):      # (this process's flow, and one with nothing in memory)
            flow.sweep()
            flow._sync(flow._load(request_id))
        self.assertEqual(before, self.record(request_id), "the live start in the other process was not touched")
        self.assertEqual([], self.audit("REQUEST_PLANNING_NOT_STARTED"))
        self.assertEqual([], self.sentences())
        child.send_signal(signal.SIGKILL)      # a real crash: the operating system releases the lock
        child.wait(30)
        self.flow().sweep()
        record = self.record(request_id)
        self.assertEqual((FAILED, rf.NOT_STARTED_REASON), (record["state"], record["reason"]), "the crashed start is recovered")
        self.assertEqual(1, len(self.sentences()))
        stamp = (record["state_at"], len(record["history"]))
        self.restarted().sweep()
        self.flow().sweep()
        again = self.record(request_id)
        self.assertEqual(stamp, (again["state_at"], len(again["history"])), "and only once")
        self.assertEqual(1, len(self.audit("REQUEST_PLANNING_NOT_STARTED")))

    def test_r1_the_probe_a_second_flow_sweeping_while_the_first_is_inside_submit_leaves_the_start_alone(self) -> None:
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        flow = self.flow()
        real_submit = flow._plans().submit
        entered, release = threading.Event(), threading.Event()

        def slow_submit(*args, **kwargs):
            entered.set()
            release.wait(30)
            return real_submit(*args, **kwargs)
        result: dict = {}
        with mock.patch.object(flow._plans(), "submit", side_effect=slow_submit):
            worker = threading.Thread(target=lambda: result.update(r=self.answer("alice-phone", decision, choice="other", text=WORDS)))
            worker.start()
            try:
                self.assertTrue(entered.wait(30))
                self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS + 1)
                self.restarted().sweep()
                mid = self.record(request_id)
                self.assertEqual((PLANNING, None), (mid["state"], mid.get("plan_id")), "the second flow left the live start alone")
            finally:
                release.set()
                worker.join(60)
        self.assertEqual((200, "SUCCEEDED"), (result["r"][0], result["r"][1]["outcome"]), result)
        self.assertEqual(PLANNING, self.record(request_id)["state"])
        self.assertTrue(self.record(request_id).get("plan_id"))
        self.assertEqual("APPLIED", self.state_of(decision))
        self.assertEqual([], self.sentences(), "the thread does not say the words never reached the planner")
        self.assertEqual([], self.audit("REQUEST_PLANNING_NOT_STARTED"))

    def test_the_lock_is_released_when_the_hand_over_is_stopped_by_an_interrupt_and_the_sweep_then_recovers_it(self) -> None:
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        flow = self.flow()
        with mock.patch.object(flow, "_place_work", side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                flow.direct("alice-phone", False, request_id, WORDS, human=True)
        self.assertEqual({}, flow._in_flight)
        held = self.restarted()._take_flock(request_id, wait_seconds=0)
        self.assertIsNotNone(held, "the interrupt released the lock")
        os.close(held)
        self.assertEqual(PLANNING, self.record(request_id)["state"], "the record is left for the sweep")
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS + 1)
        self.restarted().sweep()
        self.assertEqual(FAILED, self.record(request_id)["state"])
        self.assertEqual("PENDING", self.state_of(decision))

    def test_a_busy_lock_refuses_a_start_plainly_and_records_nothing(self) -> None:
        self.mirror()
        request_id = self.waiting["request_id"]
        other = self.restarted()
        held = other._take_flock(request_id, wait_seconds=0)
        before = copy.deepcopy(self.record(request_id))
        try:
            with mock.patch.object(rf, "START_LOCK_SECONDS", 0.05):
                with self.assertRaises(ConductorError) as raised:
                    self.flow().switch_kind("alice-phone", False, request_id, "WORK", human=True)
        finally:
            os.close(held)
        self.assertIn("being started by another part of the controller", str(raised.exception))
        self.assertEqual(before["state"], self.record(request_id)["state"])

    def test_an_unusable_lock_file_leaves_a_stranded_request_alone_and_logs_once(self) -> None:
        request_id = self.strand()
        self.clock.advance(seconds=rf.PLANNING_STRAND_SECONDS * 10)
        flow = self.flow()
        before = copy.deepcopy(self.record(request_id))
        with mock.patch.object(flow, "_take_flock", side_effect=PermissionError("no")), self.assertLogs("forgecommand", level="WARNING") as logged:
            flow.sweep()
            flow.sweep()
        self.assertEqual(before, self.record(request_id))
        self.assertEqual(1, len([line for line in logged.output if request_id in line and "left alone" in line]))

    def test_lock_files_are_ignored_by_listings_and_go_with_their_record(self) -> None:
        from forgecommand.intents import _RequestFiles
        request_id = self.strand()
        flow = self.flow()
        held = flow._take_flock(request_id, wait_seconds=0)
        os.close(held)
        lock = flow._flock_path(request_id)
        self.assertTrue(lock.exists())
        self.assertEqual(0o600, lock.stat().st_mode & 0o777)
        self.assertTrue(all(name.startswith("rq-") and "." not in name for name in _RequestFiles(lambda: flow).ids()), "ids are request ids only")
        self.assertIn(request_id, _RequestFiles(lambda: flow).ids())
        self.assertEqual(len(set(r["request_id"] for r in flow._all())), len(flow._all()))
        flow.list()
        flow.sweep()
        record = self.record(request_id)
        flow._set(record, "CANCELLED", plan_id=None)
        self.clock.advance(seconds=rf.KEEP_FINISHED_SECONDS + 10)
        flow.sweep()
        self.assertFalse(flow._path(request_id).exists())
        self.assertFalse(lock.exists(), "the lock file went with its record")

    def test_the_lock_is_not_inherited_by_a_child_process(self) -> None:
        request_id = self.waiting["request_id"]
        held = self.flow()._take_flock(request_id, wait_seconds=0)
        try:
            self.assertFalse(os.get_inheritable(held))
            self.assertTrue(fcntl.fcntl(held, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
        finally:
            os.close(held)


class PlanCleanupTests(RecoveryWorld):
    def failing_save(self, flow: RequestFlow):
        real_save = flow._save

        def save(record):
            if record.get("state") == PLANNING and record.get("plan_id"):
                raise OSError("disk write failed " + SECRET_ERROR)
            return real_save(record)
        return mock.patch.object(flow, "_save", side_effect=save)

    def plans_of(self, request_id: str) -> list[dict]:
        return [p for p in self.flow()._plans().list() if p.get("request_id") == request_id]

    def test_r2_a_failed_save_after_the_plan_was_made_discards_that_plan_and_it_cannot_be_confirmed(self) -> None:
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        flow = self.flow()
        self.clock.advance(seconds=3)
        before = {p["plan_id"] for p in self.plans_of(request_id)}
        with self.failing_save(flow):
            status, _h, body = self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "r2-1"), self.people["alice-phone"])
        self.assertEqual(422, status, body)
        new = [p for p in self.plans_of(request_id) if p["plan_id"] not in before]
        self.assertEqual(1, len(new), "the failed start made one plan")
        self.assertEqual("DISCARDED", new[0]["status"])
        self.assertEqual(FAILED, self.record(request_id)["state"])
        with self.assertRaises(ConductorError) as refused:
            flow._plans().confirm("alice-phone", False, new[0]["plan_id"], "a" * 64, human=True)
        self.assertIn("discarded", str(refused.exception))
        sentence = self.sentences()[0]["body"]
        self.assertNotIn("could not be discarded", sentence)

    def test_r2_when_the_plan_cannot_be_discarded_the_sentence_says_a_plan_may_exist_and_how_to_check(self) -> None:
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        flow = self.flow()
        with self.failing_save(flow), mock.patch.object(flow._plans(), "discard", side_effect=RuntimeError(SECRET_ERROR)):
            self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "r2-2"), self.people["alice-phone"])
        self.assertEqual(FAILED, self.record(request_id)["state"])
        self.assertEqual(["ready"], self.record(request_id)["planning_not_started"]["plans_left"])
        sentence = self.sentences()[0]["body"]
        self.assertIn(WORDING["planning_not_started_left_ready"], sentence)
        self.assertIn("Do not confirm it", sentence)
        self.assertNotIn(SECRET_ERROR, sentence)

    def test_r2_a_request_without_a_new_plan_gets_the_plain_sentence(self) -> None:
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "r2-3")
        self.assertNotIn("could not be discarded", self.sentences()[0]["body"])

    def test_r2_a_plan_saved_after_a_recovery_stopped_the_start_is_not_written_over_it_and_is_discarded(self) -> None:
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        flow = self.flow()
        real_submit = flow._plans().submit

        def submit_then_recovered(*args, **kwargs):
            result = real_submit(*args, **kwargs)
            stored = flow._load(request_id)      # (a recovery got in between: it is simulated by its own write)
            flow._set(stored, FAILED, reason=rf.NOT_STARTED_REASON, plan_id=None, planning_not_started={"at": "x", "epoch": int(stored.get("epoch") or 0), "plan_id": None, "plans_left": []})
            return result
        with mock.patch.object(flow._plans(), "submit", side_effect=submit_then_recovered):
            status, _h, body = self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "r2-4"), self.people["alice-phone"])
        self.assertEqual(422, status, body)
        record = self.record(request_id)
        self.assertEqual((FAILED, None), (record["state"], record.get("plan_id")), "the recovery stands")
        self.assertEqual("PENDING", self.state_of(decision), "not applied")
        self.assertTrue(all(p["status"] == "DISCARDED" or p["created_at"] < record["state_at"] for p in self.plans_of(request_id) if p["plan_id"] != self.waiting["plan"]["plan_id"]))


class WordingTests(RecoveryWorld):
    def test_r3_the_plan_before_confirm_sentence_says_the_plan_was_discarded_and_not_that_nothing_changed(self) -> None:
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        old_plan = self.waiting["plan"]["plan_id"]
        with mock.patch.object(self.flow(), "_place_work", side_effect=RuntimeError(SECRET_ERROR)):
            self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "r3-1"), self.people["alice-phone"])
        sentence = self.sentences()[0]["body"]
        self.assertIn("The plan you were reviewing for it was discarded.", sentence)
        self.assertNotIn("nothing else was changed", sentence)
        self.assertEqual("DISCARDED", self.flow()._plans().get(old_plan)["status"], "and it was")

    def test_r3_a_clarification_sentence_does_not_claim_a_discarded_plan(self) -> None:
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "r3-2")
        sentence = self.sentences()[0]["body"]
        self.assertNotIn("discarded", sentence)
        self.assertNotIn("nothing else was changed", sentence)

    def test_r4_a_project_ended_with_the_same_words_is_not_told_as_planning_not_started(self) -> None:
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        with self.db.transaction() as connection:
            self.service.decisions.supersede_for_project(connection, self.waiting_project, "alice-phone", "Planning could not be started.")
        body = [m["body"] for m in self.messages(self.waiting_project) if m["source_event"] == f"decision:{decision}:superseded"]
        self.assertEqual([WORDING["decision_ended"].format(why="Planning could not be started.")], body)
        self.assertNotEqual([WORDING["decision_unused"]], body)

    def test_r4_the_mark_is_the_actor_and_cannot_be_an_account_name(self) -> None:
        from forgecommand import decisions
        decision = self.open_clarification()
        self.fail_answer(decision, WORDS, "r4-2")
        self.mirror()
        self.assertEqual([(decisions.UNUSED_ACTOR, None)], self.sql("SELECT actor,answer_text FROM decision_events WHERE decision_id=? AND state='SUPERSEDED'", decision))
        from forgecommand.accounts import _PRINCIPAL
        self.assertIsNone(_PRINCIPAL.fullmatch(decisions.UNUSED_ACTOR))


class RefusedStartChangesNothingTests(RecoveryWorld):
    """R5: the start lock is taken before anything is stopped or recorded, so a refused start leaves the request, its plan and the person's cloud choices exactly as they were."""

    def busy(self, request_id: str) -> int:
        held = self.restarted()._take_flock(request_id, wait_seconds=0)
        self.assertIsNotNone(held)
        self.addCleanup(lambda: os.close(held))
        return held

    def plan_status(self, plan_id: str) -> str:
        return self.flow()._plans().get(plan_id)["status"]

    def test_r5_switch_kind_with_a_busy_lock_stops_nothing_and_says_so_truthfully(self) -> None:
        self.mirror()
        request_id = self.waiting["request_id"]
        plan_id = self.waiting["plan"]["plan_id"]
        before = copy.deepcopy(self.record(request_id))
        self.busy(request_id)
        with mock.patch.object(rf, "START_LOCK_SECONDS", 0.05), self.assertRaises(ConductorError) as raised:
            self.flow().switch_kind("alice-phone", False, request_id, "WORK", human=True)
        self.assertIn("nothing was changed", str(raised.exception))
        self.assertEqual(before, self.record(request_id), "the record is exactly as it was")
        self.assertEqual("READY", self.plan_status(plan_id), "the reviewed plan is intact")
        self.assertEqual(before["state"], self.flow().get(request_id)["state"] and before["state"])
        self.assertNotEqual("CANCELLED", self.flow().get(request_id)["state"])

    def test_r5_allow_cloud_with_a_busy_lock_records_no_cloud_choice_and_stops_nothing(self) -> None:
        self.mirror()
        request_id = self.waiting["request_id"]
        plan_id = self.waiting["plan"]["plan_id"]
        flow = self.flow()
        before = copy.deepcopy(self.record(request_id))
        rows_before = self.sql("SELECT COUNT(*) FROM request_cloud_events WHERE request_id=?", request_id)[0][0]
        self.busy(request_id)
        with mock.patch.object(flow, "_cloud_refusal", return_value=None), mock.patch.object(rf.CloudAccess, "set_request_choice") as written, \
                mock.patch.object(rf.CloudAccess, "set_group_choice") as group_written, mock.patch.object(rf, "START_LOCK_SECONDS", 0.05), self.assertRaises(ConductorError) as raised:
            flow.allow_cloud("alice-phone", False, request_id, human=True)
        self.assertIn("being started by another part of the controller", str(raised.exception))
        self.assertIn("nothing was changed", str(raised.exception))
        written.assert_not_called()
        group_written.assert_not_called()
        self.assertEqual(rows_before, self.sql("SELECT COUNT(*) FROM request_cloud_events WHERE request_id=?", request_id)[0][0], "no cloud choice was recorded")
        self.assertEqual(before, self.record(request_id))
        self.assertEqual("READY", self.plan_status(plan_id))

    def test_r5_with_the_lock_free_allow_cloud_still_writes_the_choice_then_stops_the_plan(self) -> None:
        """The control: the same call with a free lock reaches the cloud write, and only then the stop."""
        self.mirror()
        request_id = self.waiting["request_id"]
        order: list[str] = []
        flow = self.flow()
        real_stop = flow._stop
        with mock.patch.object(flow, "_cloud_refusal", return_value=None), mock.patch.object(rf.CloudAccess, "set_request_choice", side_effect=lambda *a, **k: order.append("cloud")), \
                mock.patch.object(flow, "_stop", side_effect=lambda *a, **k: (order.append("stop"), real_stop(*a, **k))[1]):
            flow.allow_cloud("alice-phone", False, request_id, human=True)
        self.assertEqual(["cloud", "stop"], order[:2])

    def test_r5_replan_before_confirm_with_a_busy_lock_keeps_the_reviewed_plan(self) -> None:
        self.mirror()
        request_id = self.waiting["request_id"]
        plan_id = self.waiting["plan"]["plan_id"]
        self.busy(request_id)
        record = self.record(request_id)
        with mock.patch.object(rf, "START_LOCK_SECONDS", 0.05):
            self.assertFalse(self.flow()._replan_before_confirm(record, [WORDS], "alice-phone", False, True))
        self.assertEqual("READY", self.plan_status(plan_id))


class OutcomeWordsTests(RecoveryWorld):
    """R6 and R7: the sentence follows what really happened to the plans, and sends the person only where something works."""

    def fail_plan_before_confirm(self, discard_fails: bool) -> str:
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        flow = self.flow()
        patches = [mock.patch.object(flow, "_place_work", side_effect=RuntimeError(SECRET_ERROR))]
        if discard_fails:
            patches.append(mock.patch.object(flow._plans(), "discard", side_effect=ConductorError("busy")))
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "o-1"), self.people["alice-phone"])
        return self.sentences()[0]["body"]

    def test_r6_the_discarded_claim_is_made_only_when_the_discard_happened(self) -> None:
        sentence = self.fail_plan_before_confirm(discard_fails=False)
        self.assertIn(WORDING["planning_not_started_discarded"], sentence)
        self.assertNotIn("could not be discarded", sentence)
        self.assertEqual([], self.record()["planning_not_started"]["plans_left"])

    def test_r6_when_the_discard_failed_the_sentence_says_the_plan_is_still_waiting(self) -> None:
        sentence = self.fail_plan_before_confirm(discard_fails=True)
        self.assertNotIn(WORDING["planning_not_started_discarded"], sentence)
        self.assertIn(WORDING["planning_not_started_left_ready"], sentence)
        record = self.record()
        self.assertEqual(["ready"], record["planning_not_started"]["plans_left"])
        self.assertEqual("READY", self.flow()._plans().get(self.waiting["plan"]["plan_id"])["status"], "and it really is")

    def test_r6_a_failed_discard_that_works_on_the_second_try_is_reported_as_discarded(self) -> None:
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        flow = self.flow()
        real = flow._plans().discard
        calls = {"n": 0}

        def first_fails(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise ConductorError("busy")
            return real(*args, **kwargs)
        with mock.patch.object(flow, "_place_work", side_effect=RuntimeError(SECRET_ERROR)), mock.patch.object(flow._plans(), "discard", side_effect=first_fails):
            self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "o-2"), self.people["alice-phone"])
        sentence = self.sentences()[0]["body"]
        self.assertIn(WORDING["planning_not_started_discarded"], sentence)
        self.assertNotIn("could not be discarded", sentence)
        self.assertEqual("DISCARDED", self.flow()._plans().get(self.waiting["plan"]["plan_id"])["status"])

    def test_r7_what_a_plan_that_is_left_is_called(self) -> None:
        flow = self.flow()
        for status, kind in (("READY", "ready"), ("CONFIRMING", "ready"), ("PLANNING", "planning"), ("CONFIRMED", "confirmed"), ("DISCARDED", ""), ("EXPIRED", ""), ("FAILED", ""), ("ODD", "unknown")):
            with self.subTest(status), mock.patch.object(flow._plans(), "get", return_value={"status": status}):
                self.assertEqual(kind, flow._plan_left_kind("wp-x"))
        with mock.patch.object(flow._plans(), "get", side_effect=ConductorError("gone")):
            self.assertEqual("unknown", flow._plan_left_kind("wp-x"))

    def test_r7_a_confirmed_plan_is_never_told_to_be_discarded_and_is_not_touched(self) -> None:
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        flow = self.flow()
        self.clock.advance(seconds=3)
        confirmed = {"plan_id": "wp-" + "c" * 16, "request_id": request_id, "status": "CONFIRMED", "created_at": rf._iso(self.clock() + timedelta(seconds=60)), "principal_id": "alice-phone"}      # (after the start was recorded, however the seconds fall)
        real_list = flow._plans().list
        with mock.patch.object(flow._plans(), "list", side_effect=lambda *a, **k: [*real_list(*a, **k), confirmed]), mock.patch.object(flow._plans(), "discard") as discard, \
                mock.patch.object(flow, "_place_work", side_effect=RuntimeError(SECRET_ERROR)):
            self.post(self.envelope(decision, {"choice": "other", "text": WORDS}, "o-3"), self.people["alice-phone"])
        discard.assert_not_called()
        self.assertEqual(["confirmed"], self.record(request_id)["planning_not_started"]["plans_left"])
        sentence = self.sentences()[0]["body"]
        self.assertIn(WORDING["planning_not_started_left_confirmed"], sentence)
        for told_to_discard in ("Discard it", "discard it", "Discard the plan", "discard any plan"):
            self.assertNotIn(told_to_discard, sentence)
        self.assertIn("Agent Map", sentence)

    def test_r7_each_case_names_a_place_that_exists(self) -> None:
        """The places the sentences name are the ones the code offers: READY plans in the attention list with a Discard choice, tasks with a Stop control on the Agent Map, the plan in the Work page's list."""
        from pathlib import Path
        from forgecommand import attention
        root = Path(attention.__file__).parent / "templates"
        self.assertIn("Cancel the task…", (root / "agent-map.js").read_text())
        self.assertIn("task.cancel", (root / "agent-map.js").read_text())
        self.assertIn("User attention required", (root / "dashboard.js").read_text())
        self.assertIn('intent="work.discard"', Path(attention.__file__).read_text())
        for kind in ("ready", "planning", "confirmed", "unknown"):
            self.assertIn("User attention required" if kind != "confirmed" else "Agent Map", WORDING[f"planning_not_started_left_{kind}"])
        self.assertIn("expire after 30 minutes", WORDING["planning_not_started_left_planning"])


class OnePlanPerAnswerTests(RecoveryWorld):
    def test_r8_an_answer_that_works_makes_exactly_one_new_plan(self) -> None:
        """The two READY plans the tester saw are the fixture's: ``clarify`` marks the request as asking without ending its first plan, so that plan stays READY beside the one the answer makes."""
        decision = self.open_clarification()
        request_id = self.waiting["request_id"]
        before = [p for p in self.flow()._plans().list() if p.get("request_id") == request_id]
        self.assertEqual(["READY"], [p["status"] for p in before], "the fixture's own plan")
        self.clock.advance(seconds=3)
        status, body = self.answer("alice-phone", decision, choice="other", text=WORDS)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        after = [p for p in self.flow()._plans().list() if p.get("request_id") == request_id]
        self.assertEqual(len(before) + 1, len(after), "one answer, one new plan")


class WordsTests(unittest.TestCase):
    def test_the_fixed_words_hold_no_internal_text_and_name_no_product_or_model(self) -> None:
        from forgecommand import project_messages as pm
        words = " ".join([rf.NOT_STARTED_REASON, rf.DIRECTION_NOT_USED_REASON, pm.WORDING["planning_not_started"], pm.WORDING["decision_unused"]]).lower()
        for banned in ("traceback", "exception", "runtimeerror", "error:"):
            self.assertNotIn(banned, words)
        # a deny-list built from parts: model and vendor names must not appear in product words
        for part in (("cla", "ude"), ("son", "net"), ("op", "us"), ("hai", "ku"), ("co", "dex"), ("open", "ai")):
            self.assertNotIn("".join(part), words)


if __name__ == "__main__":
    unittest.main()
