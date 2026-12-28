"""FC-22.4 (D-067): the Agent Map state rules.

Every node shows a ``condition`` that the controller derived from its own records, with the words for it.  The first half of this module is the pure matrix: ``agent_map.build`` is given
written-out records, one row of the state table at a time (acceptance 1), the stop deadline (2), who stopped a task (3) and the corrected plans that wait for a person (4).  The second half runs the
same rules over a real controller: a person's stop through the intent pipeline, a corrected plan that is prepared, confirmed and replaces a held task (5), and the files that cannot be read.
Fakes only: no model, no network, no real worker.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing, nullcontext
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

from forgecommand import agent_map, stopped_work, task_holds, visibility
from forgecommand.database import CURRENT_INTENT_ID
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests.group_world import GroupWorld
from tests.intent_world import REPOSITORY
from tests.test_agent_map import NOW, PROJECT, REQUEST, SET, attempt, by_id, hours, made, reader, records, task
from tests.test_repair_sets import RepairWorld
from tests.test_stopped_work import StoppedWorld

PLAN = "wp-0123456789abcdef"
EXPIRES = (NOW + timedelta(minutes=20)).isoformat(timespec="seconds")
HOLD = {"mode": "FINISH_STEP", "reason": "", "actor": "person", "since": hours(1), "event_id": 1}
WAIT_WORDS = "Review required: a corrected plan is waiting for confirmation"
SEES_ALL = visibility.FULL                                  # an administrator or the workstation
READS = visibility.Reading(False, False, lambda task_id, repository_id: True, lambda repository_id: True, lambda request_id: True)      # a reader who may read the work, but not see everyone


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def only(*tasks: dict, **extra: Any) -> dict:
    """Records with just these tasks (and the configured agents of the standard fixture): the smallest input that shows one rule."""
    data = records()
    data.update(tasks=list(tasks), plan_nodes=[], plan_requests=[], sets=[], dependencies=[], attempts=[], reviews=[], causes={}, needs_human=[], holds={}, plans=[])
    data.update(extra)
    return data


def shown(state: str, *, reading: visibility.Reading | None = SEES_ALL, filter: str = "current", **extra: Any) -> dict:     # noqa: A002
    """The node of task ``T-x`` in ``state``, from records that hold nothing else."""
    answer = made(only(task("T-x", state), **extra), reading, filter=filter)
    return next(node for node in answer["nodes"] if node.get("task_id") == "T-x" or node.get("anonymous"))


def pending(status: str, **more: Any) -> dict:
    return {"pending_replans": [{"task_id": "T-x", "plan_id": PLAN, "request_id": REQUEST, "status": status, "expires_at": EXPIRES, **more}]}


def requested(seconds_ago: float) -> dict:
    return {"stop_audit": {"T-x": {"requested_at": (NOW - timedelta(seconds=seconds_ago)).isoformat(timespec="seconds"), "requested_actor": "human", "requested_intent_id": None}}}


def cancelled(kind: str | None, principal: str = "example-person", intent_type: str = "task.cancel", **more: Any) -> dict:
    """The records of a completed stop: the audit rows of a request and its completion, the intent they name (when ``kind`` is given) and nothing else."""
    out: dict[str, Any] = {"stop_audit": {"T-x": {"requested_at": hours(0.5), "requested_actor": "human", "requested_intent_id": "intent-1" if kind else None,
                                                  "completed_actor": "controller", "completed_intent_id": None}}}
    if kind:
        out["stop_intents"] = {"intent-1": {"principal_id": principal, "principal_kind": kind, "intent_type": intent_type}}
    out.update(more)
    return out


# ============================================================================================ acceptance 1: the state matrix
class OneRowOfTheTable(unittest.TestCase):
    def test_running(self) -> None:
        node = shown("RUNNING")
        self.assertEqual(("RUNNING", "Being worked on"), (node["condition"], node["condition_words"]))
        self.assertNotIn("badge", node)
        for state in ("LEASED", "RESULT_PENDING", "VERIFYING_CODE", "INTEGRATING"):
            self.assertEqual("RUNNING", shown(state)["condition"], state)

    def test_hold_requested_is_a_held_task_that_is_running(self) -> None:
        for state in ("LEASED", "RUNNING"):
            node = shown(state, holds={"T-x": HOLD})
            self.assertEqual(("HOLD_REQUESTED", "Hold requested: the running step finishes, nothing further starts"), (node["condition"], node["condition_words"]), state)
            self.assertTrue(node["held"])

    def test_held_is_a_held_task_that_is_not_running(self) -> None:
        for state in ("QUEUED", "READY", "VERIFYING_CODE"):
            node = shown(state, holds={"T-x": HOLD})
            self.assertEqual(("HELD", "Waiting: held by a person"), (node["condition"], node["condition_words"]), state)

    def test_blocked_names_the_cause_and_an_unknown_cause_is_reason_unknown(self) -> None:
        known = shown("BLOCKED", causes={"T-x": stopped_work.WORKER_OUTCOME}, needs_human=["T-x"])
        self.assertEqual(("BLOCKED", "Blocked: The worker's result was not accepted"), (known["condition"], known["condition_words"]))
        for state in ("STALLED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "REWORK", "POLICY_BLOCKED", "REMOTE_DIVERGENCE"):
            node = shown(state, causes={"T-x": stopped_work.UNKNOWN})
            self.assertEqual(("BLOCKED", "Blocked: reason unknown"), (node["condition"], node["condition_words"]), state)
        absent = shown("STALLED")                                                           # (no cause record at all is also "reason unknown", never a guess)
        self.assertEqual("Blocked: reason unknown", absent["condition_words"])
        failed_with_cause = shown("FAILED", filter="completed", causes={"T-x": stopped_work.PLAN_DEFECT})
        self.assertEqual(("BLOCKED", "Blocked: The plan cannot run"), (failed_with_cause["condition"], failed_with_cause["condition_words"]))

    def test_stop_requested_is_younger_than_the_deadline(self) -> None:
        node = shown("CANCEL_REQUESTED", **requested(30))
        self.assertEqual(("STOP_REQUESTED", "Stop requested"), (node["condition"], node["condition_words"]))

    def test_stop_unconfirmed_is_at_or_past_the_deadline(self) -> None:
        for seconds in (120, 121, 3600):
            node = shown("CANCEL_REQUESTED", **requested(seconds))
            self.assertEqual(("STOP_UNCONFIRMED", "Unable to confirm the stop: the worker has not been proven stopped"), (node["condition"], node["condition_words"]), seconds)

    def test_stopped_is_a_completed_cancellation(self) -> None:
        node = shown("CANCELED", filter="completed", reading=READS, **cancelled("human"))
        self.assertEqual(("STOPPED", "Stopped by a person"), (node["condition"], node["condition_words"]))

    def test_review_required_is_a_ready_corrected_plan_on_a_task_that_is_not_red(self) -> None:
        node = shown("QUEUED", **pending("READY"))
        self.assertEqual(("REVIEW_REQUIRED", WAIT_WORDS), (node["condition"], node["condition_words"]))
        self.assertNotIn("badge", node)                                                     # (the condition itself says it: no second label)
        self.assertEqual({"status": "READY", "expires_at": EXPIRES, "plan_id": PLAN, "request_id": REQUEST}, node["pending_plan"])

    def test_needs_person_is_a_decision_that_is_due(self) -> None:
        for state in ("HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"):
            self.assertEqual("NEEDS_PERSON", shown(state)["condition"], state)
        node = shown("RUNNING", needs_human=["T-x"])
        self.assertEqual("NEEDS_PERSON", node["condition"])
        self.assertEqual("Ready for your review", shown("HUMAN_APPROVAL_REQUIRED")["condition_words"])

    def test_a_recorded_approval_is_approved_not_published_and_not_needs_person(self) -> None:      # row 11e F19
        for state in ("HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"):
            node = shown(state, approved=["T-x"])
            self.assertEqual("APPROVED_NOT_PUBLISHED", node["condition"], state)
            self.assertNotIn("needs_human", node)
            self.assertEqual(agent_map.APPROVED_NOT_PUBLISHED_WORDS, node["condition_words"])
        self.assertEqual("NEEDS_PERSON", shown("HUMAN_APPROVAL_REQUIRED", approved=[])["condition"])      # no approval on record: still a person's decision
        self.assertEqual("QUEUED", shown("QUEUED", approved=["T-x"])["state"])      # an approval only means something in a decision state
        self.assertEqual("WAITING", shown("QUEUED", approved=["T-x"])["condition"])

    def test_waiting_is_queued_or_ready_and_not_held(self) -> None:
        for state in ("QUEUED", "READY"):
            node = shown(state)
            self.assertEqual("WAITING", node["condition"], state)
        self.assertEqual("Queued: waiting for its turn", shown("QUEUED")["condition_words"])

    def test_done_is_accepted_or_ready_for_manual_publication(self) -> None:
        for state in ("ACCEPTED", "READY_FOR_MANUAL_PUBLICATION"):
            node = shown(state, filter="completed")
            self.assertEqual("DONE", node["condition"], state)
        self.assertEqual("Done: accepted", shown("ACCEPTED", filter="completed")["condition_words"])

    def test_failed_is_a_failure_with_no_recorded_cause(self) -> None:
        for causes in ({}, {"T-x": stopped_work.UNKNOWN}):
            node = shown("FAILED", filter="completed", causes=causes)
            self.assertEqual(("FAILED", "Failed a controller check"), (node["condition"], node["condition_words"]), causes)

    def test_a_configured_agent_is_idle_in_use_or_unavailable(self) -> None:
        idle = by_id(made(only(task("T-x", "QUEUED")), SEES_ALL))
        self.assertEqual(("IDLE", "Ready for work"), (idle["capability:cap-1"]["condition"], idle["capability:cap-1"]["condition_words"]))
        self.assertEqual("IDLE", idle["machine:machine-1"]["condition"])
        self.assertEqual(("IDLE", "IDLE"), (idle["connection:planner"]["condition"], "IDLE"))
        self.assertEqual(("UNAVAILABLE", "No connection is assigned"), (idle["connection:answerer"]["condition"], idle["connection:answerer"]["condition_words"]))
        busy = by_id(made(only(task("T-x", "RUNNING"), attempts=[attempt("att-1", "T-x")]), SEES_ALL))
        self.assertEqual(("ACTIVE_AGENT", "Ready for work, in use now"), (busy["capability:cap-1"]["condition"], busy["capability:cap-1"]["condition_words"]))
        self.assertEqual("ACTIVE_AGENT", busy["machine:machine-1"]["condition"])
        self.assertEqual("IDLE", busy["connection:planner"]["condition"])                   # (a job connection has no attempt of its own in the records)
        ended = by_id(made(only(task("T-x", "RUNNING"), attempts=[attempt("att-1", "T-x", status="CANCELED", lease_state="RELEASED")]), SEES_ALL))
        self.assertEqual("IDLE", ended["capability:cap-1"]["condition"])                    # (no live attempt: idle)

    def test_an_agent_that_is_unavailable_stale_or_not_known_is_unavailable(self) -> None:
        for change in ({"availability": "UNAVAILABLE"}, {"stale_after": hours(2)}, {"observed_at": "garbage"}):
            data = only(task("T-x", "QUEUED"))
            data["capabilities"] = [{**data["capabilities"][0], **change}]
            node = by_id(made(data, SEES_ALL))["capability:cap-1"]
            self.assertEqual("UNAVAILABLE", node["condition"], change)
        unknown_roles = only(task("T-x", "QUEUED"), roles_readable=False)
        self.assertEqual("UNAVAILABLE", by_id(made(unknown_roles, SEES_ALL))["connection:planner"]["condition"])

    def test_anything_else_is_unknown_and_says_so(self) -> None:
        node = shown("SOMETHING_NEW")
        self.assertEqual(("UNKNOWN", "State not recognized"), (node["condition"], node["condition_words"]))

    def test_every_condition_of_the_closed_set_is_reachable_and_nothing_outside_it_is_sent(self) -> None:
        seen: set[str] = set()
        cases = [shown("RUNNING"), shown("RUNNING", holds={"T-x": HOLD}), shown("QUEUED", holds={"T-x": HOLD}), shown("BLOCKED"), shown("CANCEL_REQUESTED", **requested(5)),
                 shown("CANCEL_REQUESTED"), shown("CANCELED", filter="completed"), shown("QUEUED", **pending("READY")), shown("HUMAN_APPROVAL_REQUIRED"), shown("HUMAN_APPROVAL_REQUIRED", approved=["T-x"]), shown("QUEUED"),
                 shown("ACCEPTED", filter="completed"), shown("FAILED", filter="completed"), shown("SOMETHING_NEW")]
        seen.update(node["condition"] for node in cases)
        everything = made(only(task("T-x", "RUNNING"), attempts=[attempt("att-1", "T-x")]), SEES_ALL)
        seen.update(node["condition"] for node in everything["nodes"] if "condition" in node)
        self.assertEqual(set(agent_map.CONDITIONS), seen)
        self.assertEqual(17, len(agent_map.CONDITIONS))

    def test_the_full_fixture_gives_every_task_attempt_and_agent_a_condition_and_the_others_none(self) -> None:
        for node in made().get("nodes"):
            if node["kind"] in {"request", "plan", "work_set"}:
                self.assertNotIn("condition", node, node["id"])
            else:
                self.assertIn(node["condition"], agent_map.CONDITIONS, node["id"])


class AStopRequestAloneIsNeverStopped(unittest.TestCase):
    def test_no_age_of_a_stop_request_gives_stopped(self) -> None:
        for seconds in (0, 1, 119, 120, 600, 86_400, 10_000_000):
            node = shown("CANCEL_REQUESTED", **requested(seconds))
            self.assertNotEqual("STOPPED", node["condition"], seconds)
            self.assertNotIn("stopped_by_kind", node)
            self.assertNotIn("Stopped", node["condition_words"].replace("Unable to confirm the stop: the worker has not been proven stopped", ""))
        self.assertNotEqual("STOPPED", shown("CANCEL_REQUESTED")["condition"])               # (and with no evidence at all)
        self.assertNotEqual("STOPPED", shown("CANCEL_REQUESTED", **cancelled("human"))["condition"])      # (even when records of a person's intent are there: the task is not CANCELED)

    def test_only_the_completed_cancellation_gives_stopped(self) -> None:
        self.assertEqual("STOPPED", shown("CANCELED", filter="completed")["condition"])


class AStoppedOrBlockedConditionKeepsItsLookWhenACorrectedPlanIsReady(unittest.TestCase):
    def test_every_blocked_or_stopped_condition_gets_the_badge_beside_it_with_both_texts(self) -> None:
        cases = {"BLOCKED": ({"causes": {"T-x": stopped_work.WORKER_OUTCOME}}, "Blocked: The worker's result was not accepted", "current"),
                 "STOP_REQUESTED": (requested(5), "Stop requested", "current"), "STOP_UNCONFIRMED": (requested(500), "Unable to confirm the stop: the worker has not been proven stopped", "current"),
                 "STOPPED": (cancelled("human"), "Stopped by example-person (a person)", "completed"), "FAILED": ({}, "Failed a controller check", "completed")}
        states = {"BLOCKED": "BLOCKED", "STOP_REQUESTED": "CANCEL_REQUESTED", "STOP_UNCONFIRMED": "CANCEL_REQUESTED", "STOPPED": "CANCELED", "FAILED": "FAILED"}
        for condition, (extra, words, filter_name) in cases.items():
            node = shown(states[condition], filter=filter_name, **extra, **pending("READY"))
            with self.subTest(condition=condition):
                self.assertEqual(condition, node["condition"])
                self.assertEqual("REVIEW_REQUIRED", node["badge"])
                self.assertEqual(f"{words}. {WAIT_WORDS}", node["condition_words"])
                self.assertEqual("READY", node["pending_plan"]["status"])

    def test_a_held_task_with_a_ready_corrected_plan_says_it_is_held_too(self) -> None:
        node = shown("QUEUED", holds={"T-x": HOLD}, **pending("READY"))
        self.assertEqual(("REVIEW_REQUIRED", f"{WAIT_WORDS}. Held by a person"), (node["condition"], node["condition_words"]))

    def test_a_task_that_is_held_and_stopped_is_red_and_says_it_is_held_too(self) -> None:
        node = shown("BLOCKED", holds={"T-x": HOLD}, causes={"T-x": stopped_work.TEMPORARY})
        self.assertEqual(("BLOCKED", "Blocked: A temporary problem. Held by a person"), (node["condition"], node["condition_words"]))
        self.assertTrue(node["held"])


# ============================================================================================ hidden tasks: shapes only
class ATaskTheReaderMayNotReadIsOnlyAShape(unittest.TestCase):
    NOTHING = reader("nowhere/else")

    def hidden(self, state: str, **extra: Any) -> dict:
        data = only(task("T-x", state, "secret/hidden-project"), **extra)
        answer = made(data, self.NOTHING, filter="completed" if state in {"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION", "CANCELED", "FAILED"} else "current")
        (node,) = [node for node in answer["nodes"] if node.get("anonymous")]
        return node

    def test_the_condition_comes_from_the_state_alone_and_is_one_of_six(self) -> None:
        expected = {"RUNNING": "RUNNING", "VERIFYING_CODE": "RUNNING", "QUEUED": "WAITING", "READY": "WAITING", "ACCEPTED": "DONE", "READY_FOR_MANUAL_PUBLICATION": "DONE", "BLOCKED": "BLOCKED",
                    "STALLED": "BLOCKED", "CANCEL_REQUESTED": "BLOCKED", "CANCELED": "STOPPED", "FAILED": "FAILED", "SOMETHING_NEW": "WAITING", "HUMAN_APPROVAL_REQUIRED": "WAITING"}
        for state, condition in expected.items():
            self.assertEqual(condition, self.hidden(state)["condition"], state)               # (never UNKNOWN)

    def test_it_gets_no_words_no_cause_no_who_no_hold_no_badge_and_no_plan(self) -> None:
        extra = {"holds": {"T-x": HOLD}, "causes": {"T-x": stopped_work.WORKER_OUTCOME}, "needs_human": ["T-x"], **pending("READY"), **cancelled("human")}
        for state in ("RUNNING", "BLOCKED", "CANCELED"):
            node = self.hidden(state, **extra)
            self.assertEqual({"id", "kind", "label", "anonymous", "state", "words", "condition"}, set(node), state)
            self.assertNotIn("example-person", json.dumps(node))

    def test_a_corrected_plan_for_it_is_never_attached_anywhere_in_the_answer(self) -> None:
        data = only(task("T-x", "BLOCKED", "secret/hidden-project"), **pending("READY"))
        text = json.dumps(made(data, self.NOTHING))
        for word in (PLAN, REQUEST, "pending_plan", "badge", "REVIEW_REQUIRED", "stopped_by"):
            self.assertNotIn(word, text, word)


class AnAttemptTakesItsConditionFromItsStatus(unittest.TestCase):
    def test_each_status(self) -> None:
        expected = {"CREATED": "WAITING", "DISPATCHING": "RUNNING", "LEASED": "RUNNING", "RUNNING": "RUNNING", "SUCCEEDED": "DONE", "CANCELED": "STOPPED", "DISPATCH_FAILED": "FAILED",
                    "RESULT_REJECTED": "FAILED", "MACHINE_ABANDONED": "BLOCKED", "SOMETHING_NEW": "UNKNOWN"}
        for status, condition in expected.items():
            answer = made(only(task("T-x", "RUNNING"), attempts=[attempt("att-1", "T-x", status=status)]), SEES_ALL)
            node = by_id(answer)["attempt:att-1"]
            self.assertEqual(condition, node["condition"], status)
            self.assertEqual(node["words"], node["condition_words"], status)


# ============================================================================================ acceptance 2: the deadline
class TheDeadline(unittest.TestCase):
    def test_the_default_is_two_minutes_and_a_setting_in_the_records_moves_it(self) -> None:
        self.assertEqual("STOP_REQUESTED", shown("CANCEL_REQUESTED", **requested(119))["condition"])
        self.assertEqual("STOP_UNCONFIRMED", shown("CANCEL_REQUESTED", **requested(120))["condition"])
        self.assertEqual("STOP_REQUESTED", shown("CANCEL_REQUESTED", stop_after_seconds=300, **requested(299))["condition"])
        self.assertEqual("STOP_UNCONFIRMED", shown("CANCEL_REQUESTED", stop_after_seconds=300, **requested(300))["condition"])
        self.assertEqual("STOP_UNCONFIRMED", shown("CANCEL_REQUESTED", stop_after_seconds=30, **requested(31))["condition"])
        for broken in (True, "300", 0, -5, None):                                            # (a value that is not a deadline is the default, never "no deadline")
            self.assertEqual("STOP_REQUESTED", shown("CANCEL_REQUESTED", stop_after_seconds=broken, **requested(100))["condition"], broken)
            self.assertEqual("STOP_UNCONFIRMED", shown("CANCEL_REQUESTED", stop_after_seconds=broken, **requested(130))["condition"], broken)

    def test_no_evidence_of_when_the_stop_was_asked_for_counts_as_no_confirmation(self) -> None:
        for audit in ({}, {"T-x": {}}, {"T-x": {"requested_at": None}}, {"T-x": {"requested_at": "not a time"}}, {"other": {"requested_at": hours(0.001)}}):
            node = shown("CANCEL_REQUESTED", stop_audit=audit)
            self.assertEqual("STOP_UNCONFIRMED", node["condition"], audit)
        self.assertEqual("STOP_UNCONFIRMED", shown("CANCEL_REQUESTED")["condition"])        # (no stop evidence in the records at all)

    def test_the_deadline_changes_what_is_shown_and_nothing_in_the_records_it_was_given(self) -> None:
        data = only(task("T-x", "CANCEL_REQUESTED"), **requested(500))
        before = json.dumps(data, sort_keys=True, default=str)
        made(data, SEES_ALL)
        self.assertEqual(before, json.dumps(data, sort_keys=True, default=str))             # (build is pure: it never writes back)
        self.assertEqual("CANCEL_REQUESTED", by_id(made(data, SEES_ALL))["task:T-x"]["state"])      # (the raw state is still the controller's)


# ============================================================================================ acceptance 3: who
class WhoStoppedTheTask(unittest.TestCase):
    def test_the_controllers_word_with_a_request_on_record_is_not_the_controller(self) -> None:
        """R24-TASK-LINKS: a device may carry the controller's word (named before R27).  A person's request row, or an intent the audit row names, means somebody asked."""
        for row in ({"requested_actor": "controller", "requested_intent_id": None, "completed_actor": "controller", "cancel_requested": True},
                    {"requested_actor": "controller", "requested_intent_id": "intent-not-loaded", "completed_actor": "controller"},
                    {"completed_actor": "controller", "completed_intent_id": "intent-not-loaded"}):
            node = shown("CANCELED", filter="completed", stop_audit={"T-x": row})
            self.assertEqual(("unknown", "Stopped (who is not recorded)"), (node["stopped_by_kind"], node["condition_words"]), row)
            self.assertNotIn("stopped_by", node)

    def test_a_person_is_named_to_a_reader_who_sees_everyone_and_not_to_anyone_else(self) -> None:
        data = cancelled("human", "example-person")
        admin = shown("CANCELED", filter="completed", **data)
        self.assertEqual(("person", "example-person", "Stopped by example-person (a person)"), (admin["stopped_by_kind"], admin["stopped_by"], admin["condition_words"]))
        other = shown("CANCELED", filter="completed", reading=READS, **data)
        self.assertEqual(("person", "Stopped by a person"), (other["stopped_by_kind"], other["condition_words"]))
        self.assertNotIn("stopped_by", other)

    def test_an_automation_principal_is_named_the_same_way(self) -> None:
        data = cancelled("automation", "example-robot", intent_type="job.cancel")
        self.assertEqual("Stopped by example-robot (an automation principal)", shown("CANCELED", filter="completed", **data)["condition_words"])
        other = shown("CANCELED", filter="completed", reading=READS, **data)
        self.assertEqual(("automation", "Stopped by an automation principal"), (other["stopped_by_kind"], other["condition_words"]))

    def test_a_stop_through_the_set_or_the_job_is_attributed_through_its_target(self) -> None:
        for intent_type in ("changeset.stop", "job.cancel"):
            data = {"stop_target_intents": {"T-x": {"principal_id": "example-person", "principal_kind": "human", "intent_type": intent_type}}}
            node = shown("CANCELED", filter="completed", reading=READS, **data)
            self.assertEqual(("person", "Stopped by a person"), (node["stopped_by_kind"], node["condition_words"]), intent_type)

    def test_the_intent_the_audit_row_names_comes_before_a_target(self) -> None:
        data = cancelled("human", "example-person")
        data["stop_target_intents"] = {"T-x": {"principal_id": "example-robot", "principal_kind": "automation", "intent_type": "changeset.stop"}}
        self.assertEqual("person", shown("CANCELED", filter="completed", **data)["stopped_by_kind"])

    def test_a_stop_by_confirming_a_corrected_plan_reads_replaced(self) -> None:
        data = cancelled("human", "example-person", intent_type="work.confirm")
        for reading in (SEES_ALL, READS):
            node = shown("CANCELED", filter="completed", reading=reading, **data)
            self.assertEqual(("replaced", "Stopped: replaced by a corrected plan"), (node["stopped_by_kind"], node["condition_words"]))
            self.assertNotIn("stopped_by", node)                                            # (the confirming person is not who stopped the work)

    def test_a_stop_the_controller_made_itself_reads_by_the_controller(self) -> None:
        data = {"stop_audit": {"T-x": {"completed_actor": "controller", "completed_intent_id": None}}}
        node = shown("CANCELED", filter="completed", reading=READS, **data)
        self.assertEqual(("controller", "Stopped by the controller"), (node["stopped_by_kind"], node["condition_words"]))
        data = {"stop_audit": {"T-x": {"requested_actor": "controller", "requested_intent_id": None, "completed_actor": "controller"}}}
        self.assertEqual("controller", shown("CANCELED", filter="completed", **data)["stopped_by_kind"])

    def test_with_no_intent_the_words_say_who_is_not_recorded(self) -> None:
        for data in ({}, cancelled(None), {"stop_audit": {"T-x": {"requested_actor": "human", "requested_intent_id": "missing", "completed_actor": "controller"}}},
                     {"stop_audit": {"T-x": {"requested_actor": "human", "completed_actor": "controller"}}}):
            node = shown("CANCELED", filter="completed", **data)
            self.assertEqual(("unknown", "Stopped (who is not recorded)"), (node["stopped_by_kind"], node["condition_words"]), data)
            self.assertNotIn("stopped_by", node)

    def test_a_person_asked_and_the_controller_finished_is_the_person(self) -> None:
        self.assertEqual("person", shown("CANCELED", filter="completed", **cancelled("human"))["stopped_by_kind"])      # (cancelled() has a controller completion row)

    def test_no_name_reaches_a_reader_who_does_not_see_everyone(self) -> None:
        names = ("example-person", "example-robot", "example-admin-name")
        data = made(only(task("T-a", "CANCELED"), task("T-b", "CANCELED"), task("T-c", "CANCELED"),
                         stop_audit={"T-a": {"requested_actor": "human", "requested_intent_id": "i-1"}, "T-b": {"requested_actor": "human", "requested_intent_id": "i-2"},
                                     "T-c": {"requested_actor": "human", "requested_intent_id": "i-3"}},
                         stop_intents={"i-1": {"principal_id": "example-person", "principal_kind": "human", "intent_type": "task.cancel"},
                                       "i-2": {"principal_id": "example-robot", "principal_kind": "automation", "intent_type": "job.cancel"},
                                       "i-3": {"principal_id": "example-admin-name", "principal_kind": "human", "intent_type": "work.confirm"}},
                         stop_target_intents={"T-c": {"principal_id": "example-admin-name", "principal_kind": "human", "intent_type": "changeset.stop"}}),
                    READS, filter="completed")
        text = json.dumps(data)
        for name in names:
            self.assertNotIn(name, text, name)
        self.assertNotIn("stopped_by\"", text)
        for node in data["nodes"]:
            self.assertNotIn("stopped_by", node)
        everyone = json.dumps(made(only(task("T-a", "CANCELED"), stop_audit={"T-a": {"requested_actor": "human", "requested_intent_id": "i-1"}},
                                       stop_intents={"i-1": {"principal_id": "example-person", "principal_kind": "human", "intent_type": "task.cancel"}}), SEES_ALL, filter="completed"))
        self.assertIn("example-person", everyone)                                           # (the same records do name the person to a reader who sees everyone)

    def test_a_reader_whose_access_cannot_be_decided_is_not_given_a_name(self) -> None:
        data = made(only(task("T-a", "CANCELED"), **{"stop_audit": {"T-a": {"requested_actor": "human", "requested_intent_id": "i-1"}},
                                                      "stop_intents": {"i-1": {"principal_id": "example-person", "principal_kind": "human", "intent_type": "task.cancel"}}}), None, filter="completed")
        self.assertNotIn("example-person", json.dumps(data))
        self.assertTrue(all(node.get("anonymous") for node in data["nodes"] if node["kind"] == "task"))


# ============================================================================================ acceptance 4: corrected plans that wait for a person (pure)
class CorrectedPlans(unittest.TestCase):
    def test_a_stopped_task_with_a_ready_plan_is_red_with_the_badge_and_the_plan_goes_to_a_reader_who_may_open_the_request(self) -> None:
        node = shown("BLOCKED", **pending("READY"))
        self.assertEqual(("BLOCKED", "REVIEW_REQUIRED"), (node["condition"], node["badge"]))
        no_request = visibility.Reading(True, True, lambda task_id, repository_id: True, lambda repository_id: True, lambda request_id: False)
        less = shown("BLOCKED", reading=no_request, **pending("READY"))
        self.assertEqual({"status": "READY", "expires_at": EXPIRES}, less["pending_plan"])           # (the ids of the plan and the request only for a reader who may open it)
        self.assertNotIn(PLAN, json.dumps(less))
        self.assertNotIn(REQUEST, json.dumps(less))

    def test_a_plan_that_is_being_prepared_is_the_replanning_badge(self) -> None:
        node = shown("BLOCKED", **pending("PLANNING", expires_at=None))
        self.assertEqual("REPLANNING", node["badge"])
        self.assertEqual("Blocked: reason unknown. A corrected plan is being prepared", node["condition_words"])
        self.assertEqual({"status": "PLANNING", "plan_id": PLAN, "request_id": REQUEST}, node["pending_plan"])
        running = shown("RUNNING", **pending("PLANNING"))                                      # (the badge is beside any condition, not only a red one)
        self.assertEqual(("RUNNING", "REPLANNING"), (running["condition"], running["badge"]))

    def test_an_expired_plan_is_the_plan_expired_badge_in_words(self) -> None:
        node = shown("BLOCKED", **pending("EXPIRED"))
        self.assertEqual("PLAN_EXPIRED", node["badge"])
        self.assertTrue(node["condition_words"].endswith("The corrected plan expired before it was confirmed (plans last 30 minutes)"))

    def test_a_status_the_model_does_not_know_and_a_plan_for_another_task_attach_nothing(self) -> None:
        for extra in (pending("CONFIRMED"), pending("DISCARDED"), {"pending_replans": [{"task_id": "T-other", "plan_id": PLAN, "request_id": REQUEST, "status": "READY"}]}, {"pending_replans": ["x", None, 3]}):
            node = shown("BLOCKED", **extra)
            self.assertNotIn("badge", node, extra)
            self.assertNotIn("pending_plan", node, extra)
            self.assertEqual("BLOCKED", node["condition"])

    def test_files_unreadable_is_counted_and_never_a_badge(self) -> None:
        answer = made(only(task("T-x", "BLOCKED"), files_unreadable=2), SEES_ALL)
        self.assertEqual(2, answer["counts"]["files_unreadable"])
        self.assertNotIn("badge", by_id(answer)["task:T-x"])
        self.assertEqual(0, made(only(task("T-x", "BLOCKED")), SEES_ALL)["counts"]["files_unreadable"])

    def test_the_member_of_a_set_that_was_planned_again_is_the_one_that_shows_it(self) -> None:
        data = only(task("T-x", "BLOCKED"), task("T-y", "BLOCKED"), **{"pending_replans": [{"task_id": "T-y", "plan_id": PLAN, "request_id": REQUEST, "status": "READY", "expires_at": EXPIRES}]})
        nodes = by_id(made(data, SEES_ALL))
        self.assertEqual("REVIEW_REQUIRED", nodes["task:T-y"]["badge"])
        self.assertNotIn("badge", nodes["task:T-x"])


# ============================================================================================ over a real controller
def ledger(db: Any, task_id: str) -> list[tuple[str, str | None, str]]:
    return [(str(row["kind"]), row["intent_id"], str(row["actor"])) for row in db.query("SELECT kind,intent_id,actor FROM task_hold_events WHERE task_id=? ORDER BY event_id", (task_id,))]


class OverARealController(StoppedWorld):
    def map_now(self) -> datetime:
        return datetime.now(UTC)

    def snapshot(self, reading: visibility.Reading = SEES_ALL, *, now: datetime | None = None, ended: bool = False) -> dict:
        moment = now or self.map_now()
        options: dict[str, Any] = {"filter": "completed", "since": moment - timedelta(days=1)} if ended else {}
        found = agent_map.load(self.db, self.controller.settings, now=moment, replans=self.service.requests.pending_replans, **options)
        answer = agent_map.build(found, reading, now=moment, **options)
        return {node["task_id"]: node for node in answer["nodes"] if node["kind"] == "task" and "task_id" in node} | {"_answer": answer}

    def hold(self, task_id: str, mode: str = "FINISH_STEP") -> None:
        task_holds.hold(self.controller, task_id, mode=mode, reason="check the plan first", actor="person")

    def replanned(self, task_id: str, request_id: str) -> dict:
        """The earlier task stopped for a plan defect and a person asked for a corrected plan; it waits for a person to confirm."""
        self.stop(task_id, "plan")
        self.script = [["python3 -m py_compile x.py"]]
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "check with python3 -m py_compile"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"])
        return view

    def confirm(self, view: dict) -> dict:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, confirmed = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, confirmed["outcome"]), confirmed)
        return confirmed

    # ---- 4. pending plans, with the real files
    def test_a_stopped_task_that_is_planned_again_shows_the_review_badge_until_it_is_confirmed(self) -> None:
        request_id, task_id, _view = self.confirmed()
        view = self.replanned(task_id, request_id)
        node = self.snapshot()[task_id]
        self.assertEqual(("BLOCKED", "REVIEW_REQUIRED", "READY"), (node["condition"], node["badge"], node["pending_plan"]["status"]))
        self.assertEqual((view["plan_id"], request_id), (node["pending_plan"]["plan_id"], node["pending_plan"]["request_id"]))
        self.assertIn(WAIT_WORDS, node["condition_words"])
        self.assertEqual(0, self.snapshot()["_answer"]["counts"]["files_unreadable"])
        self.confirm(view)
        after = self.snapshot()
        self.assertNotIn("badge", after.get(task_id, {}))                                   # (confirmed: nothing waits any more)

    def test_the_plan_expires_after_thirty_minutes_on_a_frozen_clock(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.replanned(task_id, request_id)
        now = self.map_now()
        self.assertEqual("REVIEW_REQUIRED", self.snapshot(now=now + timedelta(minutes=29))[task_id]["badge"])
        late = self.snapshot(now=now + timedelta(minutes=31))[task_id]
        self.assertEqual(("PLAN_EXPIRED", "EXPIRED", "BLOCKED"), (late["badge"], late["pending_plan"]["status"], late["condition"]))

    def test_a_plan_that_is_still_being_prepared_shows_the_replanning_badge(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.script = [["python3 -m py_compile x.py"]]
        with patch.object(type(self.service.work_plans), "_plan", lambda *args, **kwargs: None):
            self.post_intent("task.retry_with_directions", task_id, {"directions": "check with python3 -m py_compile"})
        node = self.snapshot()[task_id]
        self.assertEqual(("REPLANNING", "PLANNING"), (node["badge"], node["pending_plan"]["status"]))

    def test_a_file_that_cannot_be_read_is_counted_and_never_guessed(self) -> None:
        request_id, task_id, _view = self.confirmed()
        view = self.replanned(task_id, request_id)
        plan_file = self.service.work_plans._path(view["plan_id"])
        plan_file.write_text("this is not a plan")
        found = self.snapshot()
        self.assertNotIn("badge", found[task_id])
        self.assertEqual(1, found["_answer"]["counts"]["files_unreadable"])
        request_file = self.service.requests._path(request_id)
        request_file.write_text("{ not json")
        again = self.snapshot()
        self.assertNotIn("badge", again.get(task_id, {}))
        self.assertGreaterEqual(again["_answer"]["counts"]["files_unreadable"], 1)

    def test_the_route_carries_the_same_answer(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.replanned(task_id, request_id)
        status, _headers, body = self.get("/api/v1/agent-map")
        self.assertEqual(200, status, body)
        node = next(item for item in body["nodes"] if item.get("task_id") == task_id)
        self.assertEqual(("BLOCKED", "REVIEW_REQUIRED"), (node["condition"], node["badge"]))

    # ---- 3. who, with the real intent pipeline
    def test_a_stop_by_a_person_names_them_to_a_reader_who_sees_everyone_only(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        status, body = self.post_intent("task.cancel", task_id, {"reason": "Canceled in the test"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        principal = self.db.query("SELECT principal_id FROM controller_intents WHERE intent_id=?", (body["intent_id"],))[0]["principal_id"]
        everyone = self.snapshot(SEES_ALL, ended=True)[task_id]
        self.assertEqual(("STOPPED", "person", principal), (everyone["condition"], everyone["stopped_by_kind"], everyone["stopped_by"]))
        limited = self.snapshot(READS, ended=True)
        node = limited[task_id]
        self.assertEqual(("STOPPED", "person", "Stopped by a person"), (node["condition"], node["stopped_by_kind"], node["condition_words"]))
        self.assertNotIn(principal, json.dumps(limited["_answer"]))                          # (grep: the name is nowhere in what this reader is sent)

    def test_the_stop_that_confirming_a_corrected_plan_makes_reads_replaced(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.confirm(self.replanned(task_id, request_id))
        node = self.snapshot(SEES_ALL, now=self.map_now() + timedelta(seconds=1))
        self.assertEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        found = agent_map.build(agent_map.load(self.db, self.controller.settings, now=self.map_now(), filter="completed", since=self.map_now() - timedelta(days=1)), SEES_ALL, filter="completed",
                                since=self.map_now() - timedelta(days=1), now=self.map_now())
        stopped = next(item for item in found["nodes"] if item.get("task_id") == task_id)
        self.assertEqual(("STOPPED", "replaced", "Stopped: replaced by a corrected plan"), (stopped["condition"], stopped["stopped_by_kind"], stopped["condition_words"]))
        self.assertNotIn("stopped_by", stopped)
        del node

    def test_the_stop_that_confirming_a_corrected_plan_makes_reads_replaced_in_one_snapshot_of_the_ended_work(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.confirm(self.replanned(task_id, request_id))
        self.assertEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        stopped = self.snapshot(SEES_ALL, ended=True)[task_id]
        self.assertEqual(("STOPPED", "replaced", "Stopped: replaced by a corrected plan"), (stopped["condition"], stopped["stopped_by_kind"], stopped["condition_words"]))
        self.assertNotIn("stopped_by", stopped)                                             # (the confirming person is not who stopped the work)

    def test_a_stop_the_controller_made_itself_reads_by_the_controller(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.controller.transition(task_id, TaskState.CANCEL_REQUESTED, actor="controller", reason="the machine was declared lost")      # (no intent in flight: nobody asked)
        with self.db.transaction() as connection:
            self.controller._record_direct_task_transition(connection, task_id=task_id, repository_id=REPOSITORY, attempt_id=None, source=TaskState.CANCEL_REQUESTED,
                                                           target=TaskState.CANCELED, reason="the requested cancellation is complete")
        node = self.snapshot(READS, ended=True)[task_id]
        self.assertEqual(("STOPPED", "controller", "Stopped by the controller"), (node["condition"], node["stopped_by_kind"], node["condition_words"]))

    def canceled_by(self, actor: str, *, system: bool = False, intent_id: str | None = None) -> str:
        """A task canceled through ``cancel_task`` by ``actor`` (with ``intent_id`` in flight when given); the controller completes the cancel."""
        _request_id, task_id, _view = self.confirmed()
        with CURRENT_INTENT_ID_SET(intent_id) if intent_id else nullcontext():
            self.controller.cancel_task(task_id, actor=actor, reason="not needed", actor_kind="person", system=system)
        self.assertEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])      # (nothing ran, so the controller completed the cancel)
        return task_id

    def test_a_persons_device_with_the_controllers_word_is_never_shown_as_the_controller(self) -> None:
        """R24-TASK-LINKS: a device named with the controller's word before R27 cancels.  Its request row (and any intent in flight) says a person asked, so the map does not
        name the controller; with no intent it can resolve, it says who is not recorded."""
        for intent_id in (None, "intent-for-the-test-2"):
            with self.subTest(intent_id=intent_id):
                task_id = self.canceled_by("controller", intent_id=intent_id)
                self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED' AND task_id=?", (task_id,))))
                node = self.snapshot(READS, ended=True)[task_id]
                self.assertEqual(("STOPPED", "unknown", "Stopped (who is not recorded)"), (node["condition"], node["stopped_by_kind"], node["condition_words"]))

    def test_the_controllers_own_cancel_through_cancel_task_is_still_the_controller(self) -> None:
        task_id = self.canceled_by("controller", system=True)
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED' AND task_id=?", (task_id,)))
        node = self.snapshot(READS, ended=True)[task_id]
        self.assertEqual(("STOPPED", "controller", "Stopped by the controller"), (node["condition"], node["stopped_by_kind"], node["condition_words"]))

    # ---- 2. the deadline over a real task whose runtime never confirms
    def test_a_stop_that_is_never_confirmed_is_requested_then_unconfirmed_and_completing_it_is_stopped(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", state="RUNNING")
        with CURRENT_INTENT_ID_SET("intent-for-the-test-1"):
            self.controller.transition(task_id, TaskState.CANCEL_REQUESTED, actor="human", reason="operator requested cancellation")
        asked = self.db.query("SELECT occurred_at FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND details_json LIKE '%CANCEL_REQUESTED%' ORDER BY audit_id DESC LIMIT 1", (task_id,))
        when = datetime.fromisoformat(asked[0]["occurred_at"])
        self.assertEqual("STOP_REQUESTED", self.snapshot(now=when + timedelta(seconds=60))[task_id]["condition"])
        self.assertEqual("STOP_UNCONFIRMED", self.snapshot(now=when + timedelta(seconds=120))[task_id]["condition"])
        self.assertEqual("STOP_UNCONFIRMED", self.snapshot(now=when + timedelta(days=2))[task_id]["condition"])
        self.assertEqual("CANCEL_REQUESTED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])        # (showing "unable to confirm" changed nothing)
        with self.db.transaction() as connection:
            self.controller._record_direct_task_transition(connection, task_id=task_id, repository_id=REPOSITORY, attempt_id=None, source=TaskState.CANCEL_REQUESTED,
                                                           target=TaskState.CANCELED, reason="the runner exited")
        after = datetime.now(UTC) + timedelta(seconds=2)      # (the map is read after the completion landed: a task updated after `now` is not in the picture, so `now` must not be the time of the request)
        found = agent_map.build(agent_map.load(self.db, self.controller.settings, now=after, filter="completed", since=after - timedelta(days=1)), SEES_ALL, filter="completed",
                                since=after - timedelta(days=1), now=after)
        self.assertEqual("STOPPED", next(item for item in found["nodes"] if item.get("task_id") == task_id)["condition"])

    def test_the_deadline_the_loader_reads_is_the_setting(self) -> None:
        from forgecommand.settings_store import STOP_UNCONFIRMED, SettingsStore
        store = SettingsStore(self.db)
        self.assertEqual(120, agent_map.load(self.db, None, now=NOW)["stop_after_seconds"])
        store.change({STOP_UNCONFIRMED: 600}, based_on=store.current().version, actor="admin", reason="slow machines", may_remove_lock=False)
        self.assertEqual(600, agent_map.load(self.db, None, now=NOW)["stop_after_seconds"])

    # ---- 5. confirming a corrected plan lifts the hold
    def test_confirming_lifts_the_hold_before_the_old_task_is_stopped_and_the_new_tasks_start_unheld(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.hold(task_id)
        view = self.replanned(task_id, request_id)
        self.assertTrue(task_holds.is_held(self._connection(), task_id))
        self.assertIn('Confirming also lifts the hold on step "Update the docs" and stops what remains of it; partial work is kept.', view["plan"]["view"]["dispatch"])      # (what the person confirms says so)
        self.assertEqual({"task_id": task_id, "words": 'Confirming also lifts the hold on step "Update the docs" and stops what remains of it; partial work is kept.'}, view["plan"]["view"]["replaces"])
        self.assertIn("is held by a person; confirming this plan also lifts that hold", view["replacing"]["words"])
        node = self.snapshot()[task_id]
        self.assertEqual(("BLOCKED", True), (node["condition"], node["held"]))
        confirmed = self.confirm(view)
        events = ledger(self.db, task_id)
        self.assertEqual(["HOLD", "RELEASE"], [kind for kind, _intent, _actor in events])
        self.assertEqual(confirmed["intent_id"], events[-1][1])                              # (under the confirming intent)
        released = [row for row in self.audit("TASK_HOLD_RELEASED") if row["task_id"] == task_id]
        self.assertEqual(1, len(released))
        details = json.loads(released[0]["details_json"])
        self.assertEqual(("plan_confirmation", view["plan_id"], "A corrected plan that continues this work was confirmed"), (details["released_by"], details["plan_id"], details["reason"]))
        cancel = [row for row in self.audit("TASK_STATE_CHANGED") if row["task_id"] == task_id and "CANCEL_REQUESTED" in row["details_json"]]
        self.assertTrue(cancel and released[0]["audit_id"] < cancel[0]["audit_id"], "the hold was lifted before the old task was stopped")
        self.assertEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        after = self.view(request_id)
        self.assertTrue(after["tasks"])
        for fresh in after["tasks"]:
            self.assertFalse(task_holds.is_held(self._connection(), fresh["task_id"]), fresh["task_id"])
            self.assertEqual([], ledger(self.db, fresh["task_id"]))                           # (no hold is carried over, and no link between old and new tasks was invented)

    def test_with_no_hold_nothing_is_appended_and_the_plan_says_what_would_happen(self) -> None:
        request_id, task_id, _view = self.confirmed()
        view = self.replanned(task_id, request_id)
        self.assertIn('If a person holds step "Update the docs" before you confirm, confirming also lifts that hold', view["plan"]["view"]["replaces"]["words"])
        self.assertEqual(task_id, view["plan"]["view"]["replaces"]["task_id"])
        self.assertNotIn("is held by a person", view["replacing"]["words"])
        self.confirm(view)
        self.assertEqual([], ledger(self.db, task_id))
        self.assertEqual([], [row for row in self.audit("TASK_HOLD_RELEASED") if row["task_id"] == task_id])

    def test_a_hold_put_on_after_the_plan_was_made_is_still_lifted_and_a_plan_without_a_task_is_unchanged(self) -> None:
        request_id, task_id, _view = self.confirmed()
        view = self.replanned(task_id, request_id)
        self.hold(task_id)
        self.confirm(view)
        self.assertEqual(["HOLD", "RELEASE"], [kind for kind, _i, _a in ledger(self.db, task_id)])

    def test_a_hold_that_is_already_released_by_hand_is_not_released_twice(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.hold(task_id)
        view = self.replanned(task_id, request_id)
        task_holds.release(self.controller, task_id, reason="by hand", actor="person")
        self.confirm(view)
        self.assertEqual(["HOLD", "RELEASE"], [kind for kind, _i, _a in ledger(self.db, task_id)])

    def test_a_release_that_fails_never_fails_the_confirmation_and_the_old_task_is_still_stopped(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.hold(task_id)
        view = self.replanned(task_id, request_id)
        with patch("forgecommand.task_holds.release_for_plan", side_effect=RuntimeError("injected")), self.assertLogs("forgecommand", level="WARNING") as logged:
            self.confirm(view)
        self.assertTrue(any("could not be lifted" in line for line in logged.output), logged.output)
        self.assertEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])      # (_cancel_replaced still ran)
        self.assertEqual(["HOLD"], [kind for kind, _i, _a in ledger(self.db, task_id)])      # (the hold stands, for its own button)
        self.assertTrue(self.view(request_id)["tasks"])

    def test_plan_expired_goes_once_the_request_is_looked_at_again(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.replanned(task_id, request_id)
        late = self.map_now() + timedelta(minutes=31)
        self.assertEqual("PLAN_EXPIRED", self.snapshot(now=late)[task_id]["badge"])
        for service in (self.service.work_plans, self.service.requests):
            service._clock = lambda: late                                                  # (a frozen clock for the plan and the request flow)
        self.view(request_id)                                                              # (the request is read again: the earlier plan is restored)
        self.assertNotIn("badge", self.snapshot(now=late)[task_id])

    def _connection(self) -> Any:
        return _Reader(self.db)


class _Reader:
    """A read connection as the hold helpers want it (``is_held`` takes a connection)."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def execute(self, sql: str, parameters: tuple = ()) -> Any:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            return _Rows(connection.execute(sql, parameters).fetchall())


class _Rows:
    def __init__(self, rows: list) -> None:
        self.rows = rows

    def fetchone(self) -> Any:
        return self.rows[0] if self.rows else None

    def fetchall(self) -> list:
        return self.rows


class CURRENT_INTENT_ID_SET:       # noqa: N801 - a context manager that sets the intent in flight, as the intent pipeline does around a controller call
    def __init__(self, value: str) -> None:
        self.value = value
        self.token = None

    def __enter__(self) -> None:
        self.token = CURRENT_INTENT_ID.set(self.value)

    def __exit__(self, *exc: object) -> None:
        CURRENT_INTENT_ID.reset(self.token)


# ============================================================================================ 4 and 5 for a member of a set of work
class ForAMemberOfASet(RepairWorld):
    def test_the_member_that_was_planned_again_shows_the_badge_and_confirming_lifts_its_hold(self) -> None:
        made_set = self.ready_set()
        member = next(item for item in made_set["tasks"] if item["repository_id"] == REPOSITORY)
        other = next(item for item in made_set["tasks"] if item["repository_id"] != REPOSITORY)
        self.stop(member["task_id"])
        task_holds.hold(self.controller, member["task_id"], mode="FINISH_STEP", reason="look first", actor="person")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.attempt("bob-phone", "task.retry_with_directions", member["task_id"], {"directions": "Use `python3 -m py_compile` as the check."})
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
            plan = self.plan(body["result"]["plan_id"], self.people["dana-phone"])
            self.assertEqual("READY", plan["status"], plan)
            self.assertIn('lifts the hold on step "Update the first service"', plan["view"]["replaces"]["words"])
            self.assertEqual(member["task_id"], plan["view"]["replaces"]["task_id"])
            now = datetime.now(UTC)
            found = agent_map.load(self.db, self.controller.settings, now=now, replans=self.service.requests.pending_replans)
            nodes = {node["task_id"]: node for node in agent_map.build(found, SEES_ALL, now=now)["nodes"] if node["kind"] == "task"}
            self.assertEqual(("BLOCKED", "REVIEW_REQUIRED"), (nodes[member["task_id"]]["condition"], nodes[member["task_id"]]["badge"]))
            self.assertNotIn("badge", nodes[other["task_id"]])                              # (the badge is on the member that was planned again, not on the others)
            self.confirm_group("dana-phone", {"plan": plan})
        self.assertEqual(["HOLD", "RELEASE"], [kind for kind, _i, _a in ledger(self.db, member["task_id"])])
        released = [row for row in self.audit("TASK_HOLD_RELEASED") if row["task_id"] == member["task_id"]]
        self.assertEqual("plan_confirmation", json.loads(released[0]["details_json"])["released_by"])


# ============================================================================================ stops attributed through a set and a job, over a real database
class AttributionThroughTargets(GroupWorld):
    def intent_row(self, intent_id: str, intent_type: str, target: str, principal: str, kind: str, created: str, outcome: str = "SUCCEEDED") -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(
                "INSERT INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,idempotency_key,issued_at,expires_at,created_at,outcome,result_json,completed_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'{}',?)",
                (intent_id, principal, kind, "token", intent_type, target, "a" * 64, f"key-{intent_id}", created, created, created, outcome, created))
            connection.commit()

    def stopped_map(self, *task_ids: str) -> tuple[dict, dict]:
        with self.db.transaction() as connection:
            for task_id in task_ids:
                connection.execute("UPDATE tasks SET state='CANCELED' WHERE task_id=?", (task_id,))      # (cancelled with no audit row: only the intents can say who)
        now = datetime.now(UTC)
        since = now - timedelta(days=1)
        found = agent_map.load(self.db, self.controller.settings, now=now, filter="completed", since=since)
        full = agent_map.build(found, SEES_ALL, filter="completed", since=since, now=now)
        limited = agent_map.build(found, READS, filter="completed", since=since, now=now)
        return {node["task_id"]: node for node in full["nodes"] if node["kind"] == "task"}, limited

    def test_a_set_stop_and_a_task_cancel_are_found_through_their_targets_the_newest_wins_and_a_failed_intent_says_nothing(self) -> None:
        made_set = self.confirmed_set()
        first, second = (task["task_id"] for task in made_set["tasks"][:2])
        self.intent_row("intent-set-1", "changeset.stop", made_set["set_id"], "example-person", "human", "2026-10-20T10:00:00+00:00")
        self.intent_row("intent-task-1", "task.cancel", second, "example-robot", "automation", "2026-10-20T11:00:00+00:00")
        self.intent_row("intent-failed", "task.cancel", first, "example-failed", "human", "2026-10-20T13:00:00+00:00", outcome="FAILED")
        nodes, limited = self.stopped_map(first, second)
        self.assertEqual(("person", "example-person"), (nodes[first]["stopped_by_kind"], nodes[first]["stopped_by"]))      # (through its set: the failed intent was not a stop)
        self.assertEqual(("automation", "example-robot"), (nodes[second]["stopped_by_kind"], nodes[second]["stopped_by"]))      # (the task's own intent is newer than the set's)
        text = json.dumps(limited)
        for name in ("example-person", "example-robot", "example-failed"):
            self.assertNotIn(name, text)

    def test_a_job_stop_is_found_through_the_request_the_job_owns(self) -> None:
        made_set = self.confirmed_set()
        task_id = made_set["tasks"][0]["task_id"]
        with closing(sqlite3.connect(self.db.path)) as connection:      # (a job ledger row, as job.submit writes one; foreign keys are not enforced on this plain connection)
            connection.execute("INSERT INTO external_jobs(job_id,principal_id,template_id,template_version,target_kind,target_id,risk,objective,correlation_id,document_ids_json,request_id,intent_id,"
                               "created_at) VALUES('job-0123456789abcdef','example-robot','tmpl',1,'group','example-group','LOW','an objective',NULL,'[]',?,'intent-submit','2026-10-20T09:00:00+00:00')",
                               (made_set["request_id"],))
            connection.commit()
        self.intent_row("intent-job-1", "job.cancel", "job-0123456789abcdef", "example-robot", "automation", "2026-10-20T11:00:00+00:00")
        nodes, limited = self.stopped_map(task_id)
        self.assertEqual(("automation", "example-robot"), (nodes[task_id]["stopped_by_kind"], nodes[task_id]["stopped_by"]))
        self.assertNotIn("example-robot", json.dumps(limited))


if __name__ == "__main__":
    unittest.main()
