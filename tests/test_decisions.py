"""FC-30 (D-085): decisions: the three sources are mirrored, settled when answered elsewhere, answered exactly once through ``decision.answer`` with the authority of the action they run, and no model is called.

* A decision is a view of a plan waiting for confirmation, the planner's clarification questions, or a live agent's question.  It is created once (idempotent on its source), shown as a `decision`
  message, and ends SUPERSEDED or EXPIRED when the source was settled somewhere else.
* `decision.answer` needs a role in the project (collaborator) AND the authority the chosen action needs today (confirming a plan needs the approve level on its repository).  It runs the existing action
  and writes ANSWERED then APPLIED only when that succeeded; a second answer, a stale digest, or an answer to a settled item changes nothing.
"""
from __future__ import annotations

import json
import os
import sqlite3
import unittest
from contextlib import closing

from forgecommand.request_flow import FAILED
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_project_messages import ProjectorWorld

NOW = "2026-10-26T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DecisionWorld(ProjectorWorld):
    """Alice's request is planned and confirmed (one task); a second request of hers waits with a ready plan."""

    def setUp(self) -> None:
        super().setUp()
        self.clock.advance(seconds=5)
        self.waiting = self.ask("alice-phone", "Plan that waits for a decision")
        self.waiting_project = self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", self.waiting["request_id"])[0][0]

    def mirror(self) -> dict:
        return self.service.project_projector.run_once()

    def decisions(self, state: str | None = None) -> list[dict]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("SELECT d.*,(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1) AS state FROM decisions d ORDER BY d.created_at,d.decision_id").fetchall()
        return [dict(row) for row in rows if state is None or row["state"] == state]

    def events(self, decision_id: str) -> list[tuple]:
        return self.sql("SELECT state,choice,answer_text FROM decision_events WHERE decision_id=? ORDER BY event_id", decision_id)

    def plan_decision(self) -> dict:
        found = [item for item in self.decisions() if item["source"] == "plan_confirmation" and item["source_ref"] == self.waiting["plan"]["plan_id"]]
        self.assertEqual(1, len(found), self.decisions())
        return found[0]

    def agent_question(self, tag: str = "a") -> str:
        """A live question of the confirmed request's task, made the way the runtime makes one (a real run, so the audit rows it writes are real)."""
        from forgecommand.runtime.acp import RuntimeRunStore
        from forgecommand.runtime_questions import RuntimeQuestions
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING',current_attempt=1 WHERE task_id=?", (self.task,))
            connection.execute("INSERT OR IGNORE INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES(?,?,1,?,?,'/tmp/result','{}','v','p','t','RUNNING')", (f"{tag}-attempt", self.task, f"{tag}-dispatch", "a" * 40))
        store = RuntimeRunStore(self.db)
        store.prepare(runner_id=f"{tag}-runner", task_id=self.task, attempt_id=f"{tag}-attempt", dispatch_id=f"{tag}-dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        store.transition(f"{tag}-runner", "PREPARED", "STARTING")
        store.transition(f"{tag}-runner", "STARTING", "READY", session_id=f"{tag}-session")
        store.transition(f"{tag}-runner", "READY", "RUNNING")
        return str(RuntimeQuestions(self.db).create(runner_id=f"{tag}-runner", task_id=self.task, attempt_id=f"{tag}-attempt", dispatch_id=f"{tag}-dispatch", session_id=f"{tag}-session",
                                                    callback_id="write-q", question="Which file should I change?")["question_id"])

    def clarify(self, request_id: str, questions: list[str]) -> None:
        flow = self.service._requests()
        record = flow._load(request_id)
        flow._set(record, FAILED, kind="WORK", questions=questions, reason="The planner needs more information.")

    def answer(self, device: str, decision_id: str, **params: object) -> tuple[int, dict]:
        return self.try_intent(device, "decision.answer", decision_id, params)

    def planner_calls(self) -> int:
        return self.codex.complete.call_count + self.local_planner.complete.call_count


class MirrorTests(DecisionWorld):
    def test_a_ready_plan_becomes_one_pending_decision_with_the_two_fixed_options(self) -> None:
        self.assertEqual(1, self.mirror()["decisions_created"])
        decision = self.plan_decision()
        self.assertEqual(("PENDING", self.waiting_project, 1, "[]"), (decision["state"], decision["work_project_id"], decision["allows_text"], decision["blocks_json"]))
        self.assertEqual({"label": "Confirm the plan", "action": "work.confirm", "description": "Starts the work as planned."}, json.loads(decision["recommended_json"]))      # (FC-31.7a)
        self.assertEqual({"label": "Discard the plan", "action": "work.discard", "description": "Discards the plan. Nothing is started."}, json.loads(decision["alternative_json"]))
        self.assertEqual([("PENDING", None, None)], self.events(decision["decision_id"]))
        message = self.sql("SELECT kind,author,model_text,body FROM project_messages WHERE source_event=?", f"decision:{decision['decision_id']}:pending")[0]
        self.assertEqual(("decision", "controller", 0), message[:3])
        self.assertIn("The plan for this request is ready.", message[3])
        self.assertIn("Recommended: Confirm the plan", message[3])
        self.assertIn("Alternative: Discard the plan", message[3])
        self.assertEqual(0, self.mirror()["decisions_created"], "running again adds nothing")
        self.assertEqual(1, len(self.decisions()))

    def test_the_planners_questions_become_a_text_only_decision_once_per_round(self) -> None:
        self.clarify(self.waiting["request_id"], ["Which file?", f"Use {'AKIAABCDEFGHIJKLMNOP'}?"])
        self.mirror()
        found = [item for item in self.decisions() if item["source"] == "clarification"]
        self.assertEqual(1, len(found))
        decision = found[0]
        self.assertEqual((None, None, 1, "PENDING"), (decision["recommended_json"], decision["alternative_json"], decision["allows_text"], decision["state"]))
        self.assertIn("- Which file?", decision["prompt"])
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", decision["prompt"])
        message = self.sql("SELECT kind,model_text FROM project_messages WHERE source_event=?", f"decision:{decision['decision_id']}:pending")[0]
        self.assertEqual(("decision", 1), message, "the planner's words are labelled as model text")
        self.mirror()
        self.assertEqual(1, len([item for item in self.decisions() if item["source"] == "clarification"]))
        self.clarify(self.waiting["request_id"], ["A different question this time?"])      # (a new round is a new decision)
        self.mirror()
        states = sorted((item["state"] for item in self.decisions() if item["source"] == "clarification"))
        self.assertEqual(["PENDING", "SUPERSEDED"], states)

    def test_a_live_agent_question_becomes_a_decision_that_blocks_its_task(self) -> None:
        question = self.agent_question()
        self.mirror()
        found = [item for item in self.decisions() if item["source"] == "agent_question"]
        self.assertEqual(1, len(found))
        self.assertEqual((question, json.dumps([self.task]), self.project, 1), (found[0]["source_ref"], found[0]["blocks_json"], found[0]["work_project_id"], found[0]["allows_text"]))
        message = self.sql("SELECT kind,author,model_text,body FROM project_messages WHERE source_event=?", f"decision:{found[0]['decision_id']}:pending")[0]
        self.assertEqual(("decision", f"agent:{self.task}", 1), message[:3])
        self.assertIn("Which file should I change?", message[3])

    def test_a_request_that_is_not_waiting_makes_no_decision(self) -> None:
        self.mirror()
        self.assertEqual([self.waiting["plan"]["plan_id"]], [item["source_ref"] for item in self.decisions()], "the confirmed request has none; only the waiting plan does")


class SettleTests(DecisionWorld):
    def settled(self) -> str:
        self.mirror()
        return self.plan_decision()["state"]

    def test_a_plan_confirmed_on_the_old_page_supersedes_its_decision(self) -> None:
        self.mirror()
        self.confirm("alice-phone", self.waiting)
        self.assertEqual("SUPERSEDED", self.settled())
        decision = self.plan_decision()
        self.assertEqual(("event", "controller", "This question was closed another way, so it needs no answer."),
                         tuple(self.sql("SELECT kind,author,body FROM project_messages WHERE source_event=?", f"decision:{decision['decision_id']}:superseded")[0]))
        status, body = self.answer("alice-phone", decision["decision_id"], choice="recommended")
        self.assertNotEqual(200, status, "a settled decision cannot be answered")

    def test_a_discarded_plan_supersedes_and_an_expired_one_expires(self) -> None:
        self.mirror()
        status, _h, body = self.act("work.discard", self.waiting["plan"]["plan_id"], {}, self.people["alice-phone"])
        self.assertEqual(200, status, body)
        self.assertEqual("SUPERSEDED", self.settled())

    def test_an_expired_plan_expires_its_decision(self) -> None:
        self.mirror()
        self.clock.advance(minutes=40)
        self.assertEqual("EXPIRED", self.settled())
        self.assertEqual(1, len(self.sql("SELECT 1 FROM project_messages WHERE source_event LIKE '%:expired'")))

    def settle_question(self, sql: str) -> str:
        question = self.agent_question("a")
        self.mirror()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(sql, (question,))
            connection.commit()
        self.mirror()
        return [item for item in self.decisions() if item["source_ref"] == question][0]["state"]

    def test_an_agent_question_answered_elsewhere_supersedes(self) -> None:
        self.assertEqual("SUPERSEDED", self.settle_question("UPDATE runtime_questions SET state='ANSWERED',answer='x' WHERE question_id=?"))

    def test_an_agent_question_that_expired_expires_its_decision(self) -> None:
        self.assertEqual("EXPIRED", self.settle_question("UPDATE runtime_questions SET state='EXPIRED' WHERE question_id=?"))

    def test_a_clarification_answered_elsewhere_supersedes(self) -> None:
        self.clarify(self.waiting["request_id"], ["Which file?"])
        self.mirror()
        flow = self.service._requests()
        record = flow._load(self.waiting["request_id"])
        flow._set(record, "PLANNING", questions=None)
        self.mirror()
        self.assertEqual(["SUPERSEDED"], [item["state"] for item in self.decisions() if item["source"] == "clarification"])


class AnswerTests(DecisionWorld):
    def setUp(self) -> None:
        super().setUp()
        self.mirror()
        self.decision = self.plan_decision()["decision_id"]

    def test_the_recommended_answer_confirms_the_plan_and_is_recorded_once(self) -> None:
        calls = self.planner_calls()
        status, body = self.intent("alice-phone", "decision.answer", self.decision, choice="recommended")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual({"decision_id": self.decision, "state": "APPLIED", "choice": "recommended", "applied": "work.confirm"}, body["result"])
        self.assertEqual("CONFIRMED", self.service._work().facts(self.waiting["plan"]["plan_id"])["status"])
        self.assertEqual([("PENDING", None, None), ("ANSWERED", "recommended", None), ("APPLIED", "recommended", None)], self.events(self.decision))
        answer = self.sql("SELECT kind,author,body FROM project_messages WHERE source_event=?", f"decision:{self.decision}:applied")[0]
        self.assertEqual(("decision_answer", f"person:{self.account_ids['Alice']}", "Answered: Confirm the plan"), tuple(answer))
        self.assertEqual(calls, self.planner_calls(), "confirming a plan calls no model")
        self.assertEqual(1, len(self.audit("DECISION_APPLIED")))
        # exactly once: another answer, with a fresh key and a fresh digest, changes nothing
        status, body = self.answer("alice-phone", self.decision, choice="recommended")
        self.assertNotEqual(200, status, body)
        self.assertEqual(3, len(self.events(self.decision)))

    def test_the_alternative_discards_the_plan(self) -> None:
        status, body = self.intent("alice-phone", "decision.answer", self.decision, choice="alternative")
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual("DISCARDED", self.service._work().facts(self.waiting["plan"]["plan_id"])["status"])
        self.assertEqual("Answered: Discard the plan", self.sql("SELECT body FROM project_messages WHERE source_event=?", f"decision:{self.decision}:applied")[0][0])

    def test_a_duplicate_with_the_same_key_replays_and_a_stale_digest_is_a_412(self) -> None:
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=decision.answer&target={self.decision}", self.people["alice-phone"])
        envelope = self.service.new_envelope("decision.answer", self.decision, {"choice": "recommended"}, idempotency_key="decide-1", precondition_digest=reading["precondition_digest"])
        first, second = self.post(envelope, self.people["alice-phone"]), self.post(envelope, self.people["alice-phone"])
        self.assertEqual((200, 200, True), (first[0], second[0], second[2]["idempotent_replay"]))
        self.assertEqual(3, len(self.events(self.decision)))
        stale = self.service.new_envelope("decision.answer", self.decision, {"choice": "alternative"}, idempotency_key="decide-2", precondition_digest=reading["precondition_digest"])
        self.assertEqual(412, self.post(stale, self.people["alice-phone"])[0])
        self.assertEqual(3, len(self.events(self.decision)))

    def test_a_plan_that_changed_after_the_person_looked_is_a_412(self) -> None:
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=decision.answer&target={self.decision}", self.people["alice-phone"])
        self.confirm("alice-phone", self.waiting)      # settled on the old page meanwhile
        envelope = self.service.new_envelope("decision.answer", self.decision, {"choice": "recommended"}, idempotency_key="late-1", precondition_digest=reading["precondition_digest"])
        self.assertEqual(412, self.post(envelope, self.people["alice-phone"])[0])
        self.assertEqual([("PENDING", None, None)], self.events(self.decision))

    def test_the_role_and_the_authority_of_the_action_are_both_needed(self) -> None:
        self.share(self.waiting_project, "Bob", "viewer")
        status, body = self.answer("bob-phone", self.decision, choice="alternative")
        self.assertEqual(403, status, body)
        self.assertIn("does not allow that", json.dumps(body))
        # Bob is a collaborator and holds edit on the repository: he may discard (edit) but not confirm (approve)
        self.share(self.waiting_project, "Bob", "collaborator")
        status, body = self.answer("bob-phone", self.decision, choice="recommended")
        self.assertEqual(403, status, body)
        self.assertEqual("PENDING", self.plan_decision()["state"])
        self.assertEqual("WAITING", "WAITING" if self.service._work().facts(self.waiting["plan"]["plan_id"])["status"] == "READY" else "CHANGED", "the plan was not confirmed")
        status, body = self.intent("bob-phone", "decision.answer", self.decision, choice="alternative")
        self.assertEqual("SUCCEEDED", body["outcome"], body)

    def test_a_collaborator_without_the_right_on_the_repository_cannot_answer_at_all(self) -> None:
        self.share(self.waiting_project, "Dana", "collaborator")
        for choice in ("recommended", "alternative"):
            status, body = self.answer("dana-phone", self.decision, choice=choice)
            self.assertEqual(403, status, (choice, body))
        self.assertEqual("PENDING", self.plan_decision()["state"])

    def test_a_non_member_is_told_it_is_not_known_and_an_administrator_may_answer(self) -> None:
        status, body = self.answer("dana-phone", self.decision, choice="alternative")
        missing = self.answer("dana-phone", "dc-" + "0" * 16, choice="alternative")
        self.assertEqual((404, 404), (status, missing[0]))
        self.assertEqual(body["error"], missing[1]["error"])
        status, body = self.try_intent("root-phone", "decision.answer", self.decision, {"choice": "alternative"})
        self.assertEqual(200, status, body)

    def test_bad_answers_are_refused_before_anything_runs(self) -> None:
        for params in ({"choice": "maybe"}, {"choice": "other"}, {"choice": "recommended", "text": "and also"}, {"choice": "other", "text": "password AKIAABCDEFGHIJKLMNOP"}):
            status, body = self.answer("alice-phone", self.decision, **params)
            self.assertEqual(400, status, params)
        self.assertEqual("PENDING", self.plan_decision()["state"])

    def test_a_failing_action_writes_nothing(self) -> None:
        from unittest import mock
        from forgecommand.errors import ConductorError
        with mock.patch.object(self.service._work(), "confirm", side_effect=ConductorError("The plan could not be confirmed.")):
            status, body = self.intent("alice-phone", "decision.answer", self.decision, choice="recommended")
        self.assertEqual("FAILED", body["outcome"])
        self.assertEqual([("PENDING", None, None)], self.events(self.decision))


class TextAnswerTests(DecisionWorld):
    def test_an_agent_question_is_answered_in_words_through_the_existing_action(self) -> None:
        question = self.agent_question()
        self.mirror()
        decision = [item for item in self.decisions() if item["source"] == "agent_question"][0]["decision_id"]
        self.share(self.project, "Bob", "collaborator")
        status, body = self.intent("alice-phone", "decision.answer", decision, choice="other", text="Change docs/index.md")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        row = self.sql("SELECT state,answer,replied_by FROM runtime_questions WHERE question_id=?", question)[0]
        self.assertEqual(("ANSWERED", "Change docs/index.md"), row[:2])
        self.assertEqual([("PENDING", None, None), ("ANSWERED", "other", "Change docs/index.md"), ("APPLIED", "other", "Change docs/index.md")], self.events(decision))
        self.assertEqual("Answered: Change docs/index.md", self.sql("SELECT body FROM project_messages WHERE source_event=?", f"decision:{decision}:applied")[0][0])

    def test_a_clarification_is_answered_in_words_as_a_direction_and_the_options_are_refused(self) -> None:
        self.clarify(self.waiting["request_id"], ["Which file?"])
        self.mirror()
        decision = [item for item in self.decisions() if item["source"] == "clarification"][0]["decision_id"]
        status, body = self.answer("alice-phone", decision, choice="recommended")
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        self.assertEqual(1, len(self.events(decision)))
        status, body = self.intent("alice-phone", "decision.answer", decision, choice="other", text="Change docs/index.md")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("request.direction", body["result"]["applied"])
        self.assertEqual("APPLIED", self.events(decision)[-1][0])
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM request_directions WHERE request_id=?", self.waiting["request_id"])[0][0])

    def test_a_viewer_cannot_answer_in_words(self) -> None:
        self.agent_question()
        self.mirror()
        decision = [item for item in self.decisions() if item["source"] == "agent_question"][0]["decision_id"]
        self.share(self.project, "Bob", "viewer")
        self.assertEqual(403, self.answer("bob-phone", decision, choice="other", text="hello")[0])


class RaceTests(DecisionWorld):
    def test_a_settle_attempted_between_the_action_and_the_record_waits_and_the_answer_ends_applied(self) -> None:
        import threading
        import time
        from unittest import mock
        self.service._lock = threading.RLock()      # (the serving loop gives the service one lock, which the intent pipeline and the maintenance tick share; this world has none)
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        work = self.service._work()
        original = work.confirm
        attempts: list[threading.Thread] = []

        def confirm_then_mirror(*args, **kwargs):
            result = original(*args, **kwargs)      # the plan is confirmed now; the mirror would settle this decision as SUPERSEDED if it could
            thread = threading.Thread(target=self.mirror)
            thread.start()
            attempts.append(thread)
            time.sleep(0.4)      # (long enough for the mirror to reach its write)
            return result
        with mock.patch.object(work, "confirm", side_effect=confirm_then_mirror):
            status, body = self.intent("alice-phone", "decision.answer", decision, choice="recommended")
        for thread in attempts:
            thread.join(timeout=20)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(["PENDING", "ANSWERED", "APPLIED"], [event[0] for event in self.events(decision)])
        self.mirror()
        self.assertEqual("APPLIED", self.plan_decision()["state"])


class ConfirmedClarificationTests(DecisionWorld):
    def test_questions_on_a_confirmed_request_are_a_clarification_and_settle_like_one(self) -> None:
        self.clarify_confirmed(["Which file should the next step change?"])
        self.mirror()
        found = [item for item in self.decisions() if item["source"] == "clarification" and item["source_ref"].startswith(self.request_id)]
        self.assertEqual(1, len(found))
        self.assertEqual(("PENDING", self.project), (found[0]["state"], found[0]["work_project_id"]))
        self.mirror()
        self.assertEqual(1, len([item for item in self.decisions() if item["source"] == "clarification" and item["source_ref"].startswith(self.request_id)]))
        flow = self.service._requests()
        flow._set(flow._load(self.request_id), "CONFIRMED", questions=None)      # (answered somewhere else)
        self.mirror()
        self.assertEqual("SUPERSEDED", [item for item in self.decisions() if item["source"] == "clarification" and item["source_ref"].startswith(self.request_id)][0]["state"])

    def clarify_confirmed(self, questions: list[str]) -> None:
        flow = self.service._requests()
        record = flow._load(self.request_id)
        self.assertEqual("CONFIRMED", record["state"])
        flow._set(record, "CONFIRMED", questions=questions)


class DoubleApplyTests(DecisionWorld):
    """The guard that makes an answer count once: the executor refuses a decision that is not pending, and the record refuses to be written twice."""

    def test_a_second_plan_answer_with_a_new_key_and_a_fresh_digest_runs_nothing(self) -> None:
        from unittest import mock
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        work = self.service._work()
        with mock.patch.object(work, "confirm", wraps=work.confirm) as confirm, mock.patch.object(work, "discard", wraps=work.discard) as discard:
            status, body = self.intent("alice-phone", "decision.answer", decision, choice="recommended")
            self.assertEqual("SUCCEEDED", body["outcome"], body)
            self.assertEqual(1, confirm.call_count)
            for choice in ("recommended", "alternative"):
                status, body = self.try_intent("alice-phone", "decision.answer", decision, {"choice": choice})      # (a new key, and the digest read just now)
                self.assertNotEqual(200, status, body)
            self.assertEqual((1, 0), (confirm.call_count, discard.call_count), "the underlying actions were not run again")
        self.assertEqual(3, len(self.events(decision)))

    def test_a_second_answer_in_words_adds_no_second_direction(self) -> None:
        self.clarify(self.waiting["request_id"], ["Which file?"])
        self.mirror()
        decision = [item for item in self.decisions() if item["source"] == "clarification"][0]["decision_id"]
        self.assertEqual("SUCCEEDED", self.intent("alice-phone", "decision.answer", decision, choice="other", text="Change docs/index.md")[1]["outcome"])
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM request_directions WHERE request_id=?", self.waiting["request_id"])[0][0])
        status, body = self.try_intent("alice-phone", "decision.answer", decision, {"choice": "other", "text": "Change docs/other.md"})
        self.assertNotEqual(200, status, body)
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM request_directions WHERE request_id=?", self.waiting["request_id"])[0][0], "no second direction was recorded")
        self.assertEqual(3, len(self.events(decision)))

    def test_apply_on_a_decision_that_is_not_pending_raises_and_writes_nothing(self) -> None:
        from forgecommand.decisions import DecisionError
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        self.assertEqual("SUCCEEDED", self.intent("alice-phone", "decision.answer", decision, choice="alternative")[1]["outcome"])
        before = (self.events(decision), self.sql("SELECT COUNT(*) FROM project_messages")[0][0], self.sql("SELECT COUNT(*) FROM audit_events")[0][0])
        with self.assertRaises(DecisionError):
            self.service.decisions.apply(decision, "recommended", None, "someone")
        self.assertEqual(before, (self.events(decision), self.sql("SELECT COUNT(*) FROM project_messages")[0][0], self.sql("SELECT COUNT(*) FROM audit_events")[0][0]))

    def test_apply_on_a_superseded_decision_raises_and_writes_nothing(self) -> None:
        from forgecommand.decisions import DecisionError
        self.mirror()
        decision = self.plan_decision()["decision_id"]
        self.confirm("alice-phone", self.waiting)
        self.mirror()
        self.assertEqual("SUPERSEDED", self.plan_decision()["state"])
        before = self.events(decision)
        with self.assertRaises(DecisionError):
            self.service.decisions.apply(decision, "recommended", None, "someone")
        self.assertEqual(before, self.events(decision))


class ReadTests(DecisionWorld):
    def test_the_central_list_shows_each_reader_their_projects_decisions_and_filters(self) -> None:
        self.agent_question()
        self.mirror()
        status, _h, body = self.get("/api/v1/decisions", self.people["alice-phone"])
        self.assertEqual(200, status, body)
        self.assertEqual({"plan_confirmation", "agent_question"}, {item["source"] for item in body["decisions"]})
        item = [x for x in body["decisions"] if x["source"] == "plan_confirmation"][0]
        self.assertEqual(("PENDING", self.waiting_project, True), (item["state"], item["work_project_id"], item["allows_text"]))
        self.assertRegex(item["message_id"], r"^m-[0-9a-f]{16}$")
        self.assertEqual({"label": "Confirm the plan", "action": "work.confirm", "description": "Starts the work as planned."}, item["recommended"])
        self.assertEqual([self.waiting_project], [x["work_project_id"] for x in self.get(f"/api/v1/decisions?work_project_id={self.waiting_project}&state=PENDING", self.people["alice-phone"])[2]["decisions"]])
        self.assertEqual([], self.get("/api/v1/decisions?state=APPLIED", self.people["alice-phone"])[2]["decisions"])
        self.assertEqual([], self.get("/api/v1/decisions", self.people["dana-phone"])[2]["decisions"], "a non-member sees none")
        self.assertEqual(2, len(self.get("/api/v1/decisions", self.people["root-phone"])[2]["decisions"]))
        self.assertEqual(1, len(self.get("/api/v1/decisions?limit=1", self.people["alice-phone"])[2]["decisions"]))
        for bad in ("?state=DONE", "?limit=0", "?work_project_id=nope", "?bogus=1"):
            self.assertEqual(400, self.get("/api/v1/decisions" + bad, self.people["alice-phone"])[0], bad)

    def test_pending_decisions_are_counted_in_the_project_list_and_read(self) -> None:
        self.mirror()
        shown = {p["work_project_id"]: p for p in self.get("/api/v1/work-projects", self.people["alice-phone"])[2]["work_projects"]}
        self.assertEqual(1, shown[self.waiting_project]["pending_decisions"])
        self.assertEqual(0, shown[self.project]["pending_decisions"])
        self.assertEqual(1, self.get(f"/api/v1/work-projects/{self.waiting_project}", self.people["alice-phone"])[2]["work_project"]["pending_decisions"])


class OptionDescriptionTests(DecisionWorld):
    """FC-31.7a (contract C1): new plan and cloud decisions carry a plain ``description`` on each option; a row stored without one reads and answers the same way."""
    PLAN_WORDS = ("Starts the work as planned.", "Discards the plan. Nothing is started.")

    def cloud_options(self) -> tuple[dict, dict]:
        from forgecommand.decisions import Decisions
        record = {"request_id": "rq-0123456789abcdef", "analysis_hold": {"pictures": 1, "unread": 0}}
        offered = Decisions._analysis_candidate(record, "pj-0123456789abcdef", lambda: {"cloud": "on", "route": True})
        return offered["recommended"], offered["alternative"]

    def test_new_plan_and_cloud_decisions_return_a_description_through_the_api(self) -> None:
        self.mirror()
        _s, _h, body = self.get("/api/v1/decisions", self.people["alice-phone"])
        item = [x for x in body["decisions"] if x["source"] == "plan_confirmation"][0]
        self.assertEqual(self.PLAN_WORDS, (item["recommended"]["description"], item["alternative"]["description"]))
        recommended, alternative = self.cloud_options()
        self.assertEqual("request.allow_cloud", recommended["action"])
        self.assertEqual("Allows cloud access for this request only: the request and its pictures may be sent to a cloud route, with secrets removed from text first.", recommended["description"])
        self.assertEqual("Planning goes on with the text that could be read here. Nothing is sent to the cloud.", alternative["description"])
        from forgecommand.request_flow import NEEDS_ANALYSIS
        flow = self.service._requests()
        flow._set(flow._load(self.waiting["request_id"]), NEEDS_ANALYSIS, analysis_hold={"pictures": 1, "unread": 0}, plan_id=None)
        self.mirror()
        _s, _h, body = self.get("/api/v1/decisions", self.people["alice-phone"])
        cloud = [x for x in body["decisions"] if x["source"] == "cloud_analysis"][0]
        self.assertEqual("Allows cloud access for this request only: the request and its pictures may be sent to a cloud route, with secrets removed from text first.", cloud["recommended"]["description"])
        self.assertEqual("Planning goes on with the text that could be read here. Nothing is sent to the cloud.", cloud["alternative"]["description"])

    def test_every_built_option_is_small_and_its_description_short(self) -> None:
        from forgecommand import decisions as decisions_module, project_messages as pm
        options = [decisions_module.ANALYSIS_RECOMMENDED, decisions_module.ANALYSIS_ALTERNATIVE, *self.cloud_options(),
                   {"label": pm.WORDING["recommended_label"], "action": "work.confirm", "description": pm.WORDING["recommended_description"]},
                   {"label": pm.WORDING["alternative_label"], "action": "work.discard", "description": pm.WORDING["alternative_description"]}]
        for option in options:
            self.assertLessEqual(len(json.dumps(option).encode("utf-8")), 1024, option)
            self.assertLessEqual(len(option["description"]), 240, option)
        self.mirror()
        for row in self.decisions():
            for key in ("recommended_json", "alternative_json"):
                if row[key]:
                    self.assertLessEqual(len(row[key].encode("utf-8")), 1024)
                    self.assertLessEqual(len(json.loads(row[key]).get("description", "")), 240)

    def test_a_row_stored_without_a_description_still_reads_and_answers_the_same_way(self) -> None:
        plan = self.waiting["plan"]["plan_id"]
        old = "dc-" + "0" * 16
        with self.db.transaction() as connection:      # (an old row: written before FC-31.7a, so no description; rows are never rewritten)
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (old, self.waiting_project, "plan_confirmation", plan, "[]", "The plan for this request is ready. Confirm it to start the work, or discard it.",
                                json.dumps({"label": "Confirm the plan", "action": "work.confirm"}), json.dumps({"label": "Discard the plan", "action": "work.discard"}), 1, NOW))
            self.service.decisions._event(connection, old, "PENDING", "controller")
        self.assertEqual(0, self.mirror()["decisions_created"], "the old row is the plan's decision: no second one")
        _s, _h, body = self.get("/api/v1/decisions", self.people["alice-phone"])
        item = [x for x in body["decisions"] if x["decision_id"] == old][0]
        self.assertEqual({"label": "Confirm the plan", "action": "work.confirm"}, item["recommended"], "rendered as stored: no key added")
        self.assertEqual({"label": "Discard the plan", "action": "work.discard"}, item["alternative"])
        pending = self.sql("SELECT body FROM project_messages WHERE source_event=?", f"decision:{old}:pending")[0][0]
        self.assertIn("Recommended: Confirm the plan", pending)
        self.assertIn("Alternative: Discard the plan", pending)
        self.assertNotIn("Starts the work", pending)
        facts = json.dumps(self.service._f_decision(old, {}), sort_keys=True)
        for words in self.PLAN_WORDS:
            self.assertNotIn(words, facts, "the precondition facts hold no description")
        status, body = self.answer("alice-phone", old, choice="recommended")
        self.assertEqual(200, status, body)
        self.assertEqual([("PENDING", None, None), ("ANSWERED", "recommended", None), ("APPLIED", "recommended", None)], self.events(old))
        answer = self.sql("SELECT kind,body FROM project_messages WHERE source_event=?", f"decision:{old}:applied")[0]
        self.assertEqual(("decision_answer", "Answered: Confirm the plan"), tuple(answer))

    def test_a_new_row_answers_with_the_same_thread_message_and_events(self) -> None:
        self.mirror()
        decision = self.plan_decision()
        pending = self.sql("SELECT body FROM project_messages WHERE source_event=?", f"decision:{decision['decision_id']}:pending")[0][0]
        self.assertIn("Recommended: Confirm the plan", pending)
        self.assertNotIn("Starts the work", pending, "the thread line names the label only")
        facts = json.dumps(self.service._f_decision(decision["decision_id"], {}), sort_keys=True)
        for words in self.PLAN_WORDS:
            self.assertNotIn(words, facts)
        status, body = self.answer("alice-phone", decision["decision_id"], choice="recommended")
        self.assertEqual(200, status, body)
        self.assertEqual([("PENDING", None, None), ("ANSWERED", "recommended", None), ("APPLIED", "recommended", None)], self.events(decision["decision_id"]))
        answer = self.sql("SELECT kind,body FROM project_messages WHERE source_event=?", f"decision:{decision['decision_id']}:applied")[0]
        self.assertEqual(("decision_answer", "Answered: Confirm the plan"), tuple(answer))


class NoModelTests(DecisionWorld):
    def test_submit_projection_mirroring_and_answering_call_the_planner_only_for_planning(self) -> None:
        before = self.planner_calls()
        asked = self.ask("alice-phone", "One more piece of work")
        planning = self.planner_calls() - before
        self.assertGreaterEqual(planning, 1, "a submit plans the request, as it always did")
        after_submit = self.planner_calls()
        self.mirror()
        self.mirror()
        decision = [item for item in self.decisions() if item["source_ref"] == asked["plan"]["plan_id"]][0]["decision_id"]
        status, body = self.intent("alice-phone", "decision.answer", decision, choice="recommended")
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual(after_submit, self.planner_calls(), "mirroring and answering a plan decision call no model")


if __name__ == "__main__":
    unittest.main()
