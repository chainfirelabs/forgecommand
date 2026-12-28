"""FC-30 (D-085): queued instructions: queue, order, the idle rule, starting through the submit path, refusals that end WITHDRAWN with a reason and a message, withdraw, and APPLIED.

* An instruction is a request for later and holds no authority: it starts only when its project is idle and nothing earlier is waiting, and it is judged again at that moment (the role in the project
  and the repository rules), exactly as a `work.submit` is.
* A start that is refused on purpose ends the instruction as WITHDRAWN with a closed reason code and a plain controller message; a passing error (P12-04) defers it instead: it stays QUEUED, with a back-off and a limit of 6 tries.
* Queuing, withdrawing and an idle sweep call no model; a start calls the planner once, exactly as the request it becomes would.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
import unittest.mock
from contextlib import closing

from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.assessment_world import Clock
from tests.intent_world import REPOSITORY
from tests.test_work_projects import ProjectWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class InstructionWorld(ProjectWorld):
    """Alice owns a project whose first request is finished (canceled), with the first repository linked, so the project is idle."""

    def setUp(self) -> None:
        super().setUp()
        started = self.begin()
        self.project = started["work_project_id"]
        self.first = started["request_id"]
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_link", self.project, repository_id=REPOSITORY)[0])
        self.finish(self.first)

    def finish(self, request_id: str) -> None:
        status, _h, body = self.act("request.cancel", request_id, {"reason": "test"}, self.people["alice-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def queue(self, text: str = "Next thing", device: str = "alice-phone") -> str:
        status, body = self.intent(device, "project.instruction.queue", self.project, text=text)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body["result"]["instruction_id"]

    def states(self) -> list[tuple]:
        return self.sql("SELECT i.position,(SELECT e.state FROM project_instruction_events e WHERE e.instruction_id=i.instruction_id ORDER BY e.event_id DESC LIMIT 1),"
                        "(SELECT e.reason_code FROM project_instruction_events e WHERE e.instruction_id=i.instruction_id ORDER BY e.event_id DESC LIMIT 1) FROM project_instructions i ORDER BY i.position")

    def sweep(self) -> dict:
        return self.service.project_projector.run_once()

    def planner_calls(self) -> int:
        return self.codex.complete.call_count + self.local_planner.complete.call_count

    def last_message(self) -> dict:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            return dict(connection.execute("SELECT * FROM project_messages WHERE work_project_id=? ORDER BY seq DESC LIMIT 1", (self.project,)).fetchone())


class QueueTests(InstructionWorld):
    def test_a_collaborator_queues_in_order_and_the_thread_shows_it(self) -> None:
        self.share(self.project, "Bob", "collaborator")
        first, second = self.queue("Tidy the docs", "bob-phone"), self.queue("Then the tests")
        self.assertEqual([(1, "QUEUED", None), (2, "QUEUED", None)], self.states())
        message = self.sql("SELECT kind,author,body,source_event FROM project_messages WHERE source_event=?", f"instruction:{first}:queued")[0]
        self.assertEqual(("operator", f"person:{self.account_ids['Bob']}", "Tidy the docs", f"instruction:{first}:queued"), message)
        self.assertEqual(second, self.sql("SELECT instruction_id FROM project_instructions WHERE position=2")[0][0])
        self.assertEqual(1, len(self.audit("PROJECT_INSTRUCTION_QUEUED")) - 1, "one audit row for each")
        status, _h, body = self.get(f"/api/v1/work-projects/{self.project}/instructions", self.people["bob-phone"])
        self.assertEqual([("QUEUED", 1, "Tidy the docs"), ("QUEUED", 2, "Then the tests")], [(i["state"], i["position"], i["text"]) for i in body["instructions"]])
        self.assertEqual(2, self.get(f"/api/v1/work-projects/{self.project}", self.people["alice-phone"])[2]["work_project"]["queued_instructions"])

    def test_a_viewer_cannot_queue_and_a_non_member_is_told_the_project_is_not_known(self) -> None:
        self.share(self.project, "Bob", "viewer")
        status, body = self.try_intent("bob-phone", "project.instruction.queue", self.project, {"text": "x"})
        self.assertEqual(403, status, body)
        status, body = self.try_intent("dana-phone", "project.instruction.queue", self.project, {"text": "x"})
        missing = self.try_intent("dana-phone", "project.instruction.queue", "pj-" + "0" * 16, {"text": "x"})
        self.assertEqual((404, 404), (status, missing[0]))
        self.assertEqual(body["error"], missing[1]["error"])
        self.assertEqual([], self.states())
        self.assertEqual(404, self.get(f"/api/v1/work-projects/{self.project}/instructions", self.people["dana-phone"])[0])

    def test_the_text_is_checked_and_a_project_holds_at_most_50(self) -> None:
        for bad in ("", "   ", "x" * 20_001, "password: AKIAABCDEFGHIJKLMNOP"):
            status, body = self.try_intent("alice-phone", "project.instruction.queue", self.project, {"text": bad})
            self.assertIn(status, (400, 413, 422), bad[:20])
        self.assertEqual([], self.states())
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            for number in range(1, 51):
                connection.execute("INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES(?,?,'x','x',0,'t',?,'2026-10-26T00:00:00')",
                                   (f"in-{number:016x}", self.project, number))
                connection.execute("INSERT INTO project_instruction_events(instruction_id,state,actor,created_at) VALUES(?,'QUEUED','x','2026-10-26T00:00:00')", (f"in-{number:016x}",))
            connection.commit()
        status, body = self.intent("alice-phone", "project.instruction.queue", self.project, text="one too many")
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("50", json.dumps(body))

    def test_a_project_that_is_not_active_takes_no_instruction(self) -> None:
        self.raw("UPDATE work_projects SET state='ENDED' WHERE work_project_id=?", self.project)
        status, body = self.intent("alice-phone", "project.instruction.queue", self.project, text="later")
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("not active", json.dumps(body))

    def raw(self, statement: str, *args: object) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(statement, args)
            connection.commit()


class WithdrawTests(InstructionWorld):
    def test_the_author_and_the_owner_may_withdraw_but_another_collaborator_may_not(self) -> None:
        self.share(self.project, "Bob", "collaborator")
        self.share(self.project, "Dana", "collaborator")
        mine, theirs, third = self.queue("Bob's", "bob-phone"), self.queue("Bob's other", "bob-phone"), self.queue("Bob's third", "bob-phone")
        status, body = self.try_intent("dana-phone", "project.instruction.withdraw", mine, {})
        self.assertEqual(403, status, body)
        self.assertIn("Only the person who queued", json.dumps(body))
        self.assertEqual(200, self.try_intent("bob-phone", "project.instruction.withdraw", mine, {})[0])
        self.assertEqual(200, self.try_intent("alice-phone", "project.instruction.withdraw", theirs, {})[0])
        self.assertEqual([(1, "WITHDRAWN", "withdrawn"), (2, "WITHDRAWN", "withdrawn"), (3, "QUEUED", None)], self.states())
        self.assertEqual(("controller", "A queued instruction was withdrawn."), tuple(self.sql("SELECT kind,body FROM project_messages WHERE source_event=?", f"instruction:{mine}:withdrawn")[0]))
        self.assertEqual(third, self.sql("SELECT instruction_id FROM project_instructions WHERE position=3")[0][0])

    def test_a_non_member_gets_not_found_and_a_started_or_ended_instruction_cannot_be_withdrawn(self) -> None:
        instruction = self.queue("Go")
        self.assertEqual(404, self.try_intent("dana-phone", "project.instruction.withdraw", instruction, {})[0])
        self.assertEqual(404, self.try_intent("dana-phone", "project.instruction.withdraw", "in-" + "0" * 16, {})[0])
        self.assertEqual(200, self.try_intent("alice-phone", "project.instruction.withdraw", instruction, {})[0])
        status, body = self.intent("alice-phone", "project.instruction.withdraw", instruction)
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("already started or ended", json.dumps(body))

    def test_a_stale_digest_is_a_412(self) -> None:
        instruction = self.queue("Go")
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=project.instruction.withdraw&target={instruction}", self.people["alice-phone"])
        self.assertEqual(200, self.try_intent("alice-phone", "project.instruction.withdraw", instruction, {})[0])
        envelope = self.service.new_envelope("project.instruction.withdraw", instruction, {}, idempotency_key="again-1", precondition_digest=reading["precondition_digest"])
        self.assertEqual(412, self.post(envelope, self.people["alice-phone"])[0])


class RunTests(InstructionWorld):
    def test_an_idle_project_starts_its_first_instruction_as_a_new_request_through_the_submit_path(self) -> None:
        instruction = self.queue("Update the changelog")
        calls = self.planner_calls()
        counts = self.sweep()
        self.assertEqual(1, counts["instructions_started"])
        self.assertEqual(calls + 1, self.planner_calls(), "starting plans the new request once, exactly as work.submit does")
        state, request_id = self.sql("SELECT e.state,e.request_id FROM project_instruction_events e WHERE e.instruction_id=? ORDER BY e.event_id DESC LIMIT 1", instruction)[0]
        self.assertEqual("STARTED", state)
        self.assertEqual((self.project, "submit"), self.sql("SELECT work_project_id,source FROM work_project_requests WHERE request_id=?", request_id)[0])
        record = self.service._requests()._load(request_id)
        self.assertEqual((self.project, "Update the changelog", REPOSITORY, self.principal("alice-phone").principal_id), (record["work_project_id"], record["text"], record["repository_id"], record["principal_id"]))
        self.assertEqual("The next queued instruction started as a new request.", self.sql("SELECT body FROM project_messages WHERE source_event=?", f"instruction:{instruction}:started")[0][0])
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_projects")[0][0], "no project was created")

    def test_instructions_run_in_order_one_at_a_time_and_only_when_the_project_is_idle(self) -> None:
        first, second, third = self.queue("One"), self.queue("Two"), self.queue("Three")
        self.assertEqual(1, self.sweep()["instructions_started"])
        self.assertEqual([(1, "STARTED", None), (2, "QUEUED", None), (3, "QUEUED", None)], self.states())
        for _ in range(3):
            self.assertEqual(0, self.sweep()["instructions_started"], "the first one's request is still going")
        request_id = self.sql("SELECT request_id FROM project_instruction_events WHERE instruction_id=? AND state='STARTED'", first)[0][0]
        self.finish(request_id)
        done = self.sweep()
        self.assertEqual((1, 1), (done["instructions_applied"], done["instructions_started"]))
        self.assertEqual([(1, "APPLIED", "cancelled"), (2, "STARTED", None), (3, "QUEUED", None)], self.states())
        self.assertEqual("A queued instruction is done: its request ended as canceled.", self.sql("SELECT body FROM project_messages WHERE source_event=?", f"instruction:{first}:applied")[0][0])
        self.assertTrue(second and third)

    def test_a_project_with_a_request_still_going_does_not_start_it(self) -> None:
        self.begin(text="Something else", work_project_id=self.project)      # a plan waiting for confirmation: not an end state
        self.queue("Later")
        calls = self.planner_calls()
        self.assertEqual(0, self.sweep()["instructions_started"])
        self.assertEqual([(1, "QUEUED", None)], self.states())
        self.assertEqual(calls, self.planner_calls())

    def test_the_second_pass_does_not_start_it_twice(self) -> None:
        self.queue("Once")
        self.sweep()
        self.sweep()
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM project_instruction_events WHERE state='STARTED'")[0][0])
        self.assertEqual(2, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0])

    def test_queuing_withdrawing_and_an_idle_sweep_call_no_model(self) -> None:
        calls = self.planner_calls()
        instruction = self.queue("Never started")
        self.try_intent("alice-phone", "project.instruction.withdraw", instruction, {})
        self.sweep()
        self.assertEqual(calls, self.planner_calls())


class RefusalTests(InstructionWorld):
    def withdrawn(self, instruction: str) -> tuple:
        return self.sql("SELECT e.state,e.reason_code FROM project_instruction_events e WHERE e.instruction_id=? ORDER BY e.event_id DESC LIMIT 1", instruction)[0]

    def test_a_person_who_lost_their_role_has_the_instruction_withdrawn_with_access_lost(self) -> None:
        self.share(self.project, "Bob", "collaborator")
        instruction = self.queue("Bob's idea", "bob-phone")
        self.assertEqual(200, self.intent("alice-phone", "work_project.member_remove", self.project, member_id=self.account_ids["Bob"])[0])
        calls = self.planner_calls()
        self.assertEqual(1, self.sweep()["instructions_withdrawn"])
        self.assertEqual(("WITHDRAWN", "access_lost"), self.withdrawn(instruction))
        self.assertEqual(calls, self.planner_calls(), "nothing was started or planned")
        self.assertEqual(("controller", pm_words("instruction_access_lost")), tuple(self.sql("SELECT kind,body FROM project_messages WHERE source_event=?", f"instruction:{instruction}:withdrawn")[0]))
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0])

    def test_a_collaborator_without_the_right_on_the_repository_is_withdrawn_with_access_lost(self) -> None:
        self.share(self.project, "Dana", "collaborator")
        instruction = self.queue("Dana's idea", "dana-phone")
        self.sweep()
        self.assertEqual(("WITHDRAWN", "access_lost"), self.withdrawn(instruction))
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0], "the project role did not widen the repository rules")

    def test_a_project_that_is_no_longer_active_withdraws_it(self) -> None:
        instruction = self.queue("Too late")
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='ENDED' WHERE work_project_id=?", (self.project,))
            connection.commit()
        self.sweep()
        self.assertEqual(("WITHDRAWN", "project_inactive"), self.withdrawn(instruction))
        self.assertEqual(pm_words("instruction_project_inactive"), self.last_message()["body"])

    def test_a_refused_request_withdraws_it_with_the_plain_reason_and_never_retries(self) -> None:
        instruction = self.queue("Refused")
        flow = self.service._requests()
        with unittest.mock.patch.object(flow, "submit", side_effect=ConductorError("The planner is not available right now.")):
            self.assertEqual(1, self.sweep()["instructions_withdrawn"])
        self.assertEqual(("WITHDRAWN", "refused"), self.withdrawn(instruction))
        self.assertIn("The planner is not available right now.", self.last_message()["body"])
        self.assertEqual(0, self.sweep()["instructions_started"], "a deliberate refusal is final")
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0])
        self.assertIn("Queue it again to retry.", self.last_message()["body"])
        self.assertEqual([], self.audit("PROJECT_INSTRUCTION_START_DEFERRED"))


class DeferralTests(InstructionWorld):
    """P12-04: a passing error (not a ConductorError) keeps the instruction queued; it is tried again after a back-off and withdrawn after 6 tries."""

    def setUp(self) -> None:
        super().setUp()
        self.tick = Clock()      # the instructions' own clock stands still unless a test moves it, so the back-off does not depend on how slow a sweep is
        self.service.instructions._clock = self.tick  # noqa: SLF001 - the test drives the instruction clock

    def failing(self):
        return unittest.mock.patch.object(self.service._requests(), "submit", side_effect=sqlite3.OperationalError("database is locked: /secret/path"))  # noqa: SLF001 - the test forces the request store to fail

    def deferrals(self) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='PROJECT_INSTRUCTION_START_DEFERRED' ORDER BY audit_id")]

    def test_a_passing_error_keeps_it_queued_and_writes_one_audit_row_in_plain_words(self) -> None:
        instruction = self.queue("Try me")
        events = self.sql("SELECT COUNT(*) FROM project_instruction_events")[0][0]
        with self.failing():
            counts = self.sweep()
        self.assertEqual((0, 0), (counts["instructions_started"], counts["instructions_withdrawn"]))
        self.assertEqual([(1, "QUEUED", None)], self.states())
        self.assertEqual(events, self.sql("SELECT COUNT(*) FROM project_instruction_events")[0][0], "no event row")
        found = self.deferrals()
        self.assertEqual(1, len(found))
        self.assertEqual((instruction, 1, "The controller hit a temporary error."), (found[0]["instruction_id"], found[0]["attempt"], found[0]["reason"]))
        self.assertNotIn("secret", json.dumps(found))
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0])

    def test_the_next_try_waits_out_the_back_off_and_then_starts(self) -> None:
        instruction = self.queue("Try me")
        with self.failing():
            self.sweep()
        with unittest.mock.patch.object(self.service, "_start_instruction", wraps=self.service._start_instruction) as spy:  # noqa: SLF001 - the test spies on the start step
            self.tick.advance(seconds=29)
            self.assertEqual(0, self.sweep()["instructions_started"])
            self.assertEqual(0, spy.call_count, "not due yet: the start is not even tried")
            self.tick.advance(seconds=2)
            self.assertEqual(1, self.sweep()["instructions_started"])
            self.assertEqual(1, spy.call_count)
        self.assertEqual([(1, "STARTED", None)], self.states())
        self.assertEqual(1, len(self.deferrals()), instruction)

    def test_the_back_off_doubles_and_caps_at_ten_minutes(self) -> None:
        self.queue("Try me")
        waits = []
        for attempt in range(1, 6):
            with self.failing():
                self.sweep()
            problem = self.service.instructions.list_for(self.project)[-1]["start_problem"]
            self.assertEqual(attempt, problem["attempts"])
            from datetime import datetime
            wait = (datetime.fromisoformat(problem["next_try_at"]) - self.tick()).total_seconds()
            waits.append(round(wait))
            self.tick.advance(seconds=wait + 1)
        self.assertEqual([30, 60, 120, 240, 480], waits)
        from forgecommand import project_instructions as pi
        self.assertEqual(600, min(pi.RETRY_FIRST_SECONDS * 2 ** 5, pi.RETRY_MAX_SECONDS))

    def test_the_sixth_failed_try_withdraws_it_as_refused_with_the_new_words(self) -> None:
        instruction = self.queue("Never works")
        for attempt in range(1, 6):
            with self.failing():
                self.assertEqual(0, self.sweep()["instructions_withdrawn"], attempt)
            self.tick.advance(seconds=601)
        self.assertEqual(5, len(self.deferrals()))
        with self.failing():
            self.assertEqual(1, self.sweep()["instructions_withdrawn"])
        self.assertEqual([(1, "WITHDRAWN", "refused")], self.states())
        body = self.last_message()["body"]
        self.assertIn("The controller could not start it after 6 tries (The controller hit a temporary error).", body)
        self.assertTrue(body.endswith("Nothing was started. Queue it again to retry."), body)
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0], instruction)

    def test_a_later_instruction_waits_behind_a_deferred_one_and_starts_after_it_succeeds(self) -> None:
        first, second = self.queue("First"), self.queue("Second")
        with self.failing():
            self.sweep()
        self.assertEqual([(1, "QUEUED", None), (2, "QUEUED", None)], self.states())
        self.tick.advance(seconds=31)
        with self.failing():
            self.sweep()
        self.assertEqual([(1, "QUEUED", None), (2, "QUEUED", None)], self.states(), "the order is kept: the second does not jump the queue")
        self.assertEqual({first}, {d["instruction_id"] for d in self.deferrals()})
        self.tick.advance(seconds=61)
        self.assertEqual(1, self.sweep()["instructions_started"])
        self.assertEqual([(1, "STARTED", None), (2, "QUEUED", None)], self.states())
        self.assertEqual(second, self.sql("SELECT instruction_id FROM project_instructions WHERE position=2")[0][0])

    def test_a_deliberate_refusal_still_withdraws_at_once(self) -> None:
        instruction = self.queue("Refused")
        with unittest.mock.patch.object(self.service._requests(), "submit", side_effect=ConductorError("No.")):  # noqa: SLF001 - the test forces the request store to refuse
            self.assertEqual(1, self.sweep()["instructions_withdrawn"])
        self.assertEqual([(1, "WITHDRAWN", "refused")], self.states())
        self.assertEqual([], self.deferrals(), instruction)

    def test_list_for_and_the_api_show_start_problem_only_for_a_queued_instruction_that_was_deferred(self) -> None:
        self.queue("Plain")
        status, _h, body = self.get(f"/api/v1/work-projects/{self.project}/instructions", self.people["alice-phone"])
        self.assertNotIn("start_problem", body["instructions"][0])
        with self.failing():
            self.sweep()
        status, _h, body = self.get(f"/api/v1/work-projects/{self.project}/instructions", self.people["alice-phone"])
        problem = body["instructions"][0]["start_problem"]
        self.assertEqual((1, "The controller hit a temporary error."), (problem["attempts"], problem["words"]))
        self.assertTrue(problem["next_try_at"])
        self.tick.advance(seconds=31)
        self.assertEqual(1, self.sweep()["instructions_started"])
        self.assertNotIn("start_problem", self.service.instructions.list_for(self.project)[0], "once it started the problem is gone from the list")


def pm_words(key: str) -> str:
    from forgecommand.project_messages import WORDING
    return WORDING[key]


class HoldTests(InstructionWorld):
    """P12-04 part 2: a final refusal holds the later instructions and asks a person (a pending ``instruction_refused`` decision); Continue lifts the hold, Withdraw withdraws every waiting one."""

    def refuse_first(self, error: Exception | None = None) -> None:
        with unittest.mock.patch.object(self.service._requests(), "submit", side_effect=error or ConductorError("The planner is not available right now.")):  # noqa: SLF001 - the test forces the request store to refuse
            self.sweep()

    def holds(self, state: str = "PENDING") -> list[tuple]:
        return self.sql("SELECT d.decision_id,d.source_ref FROM decisions d WHERE d.source='instruction_refused' AND "
                        "(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1)=?", state)

    def answer(self, device: str, decision: str, choice: str, **more: object) -> tuple[int, dict]:
        return self.try_intent(device, "decision.answer", decision, {"choice": choice, **more})

    def test_a_refusal_with_two_later_instructions_makes_one_decision_and_nothing_later_starts(self) -> None:
        first, _second, _third = self.queue("First"), self.queue("Second"), self.queue("Third")
        calls = self.planner_calls()
        self.refuse_first()
        self.assertEqual([(1, "WITHDRAWN", "refused"), (2, "QUEUED", None), (3, "QUEUED", None)], self.states())
        found = self.holds()
        self.assertEqual([first], [row[1] for row in found])
        decision = self.service.decisions.get(found[0][0])
        self.assertEqual("instruction_refused", decision["source"])
        self.assertEqual("A queued instruction could not be started: The planner is not available right now. The 2 instructions after it are waiting so they do not run without it. "
                         "Continue with them, or withdraw them.", decision["prompt"])
        self.assertEqual(("Continue with the next instructions", "instruction.continue", "The waiting instructions start in order. Each is checked again when it starts."),
                         tuple(decision["recommended"][key] for key in ("label", "action", "description")))
        self.assertEqual(("Withdraw the waiting instructions", "instruction.withdraw_waiting", "Withdraws every instruction still waiting in this project. Nothing is started."),
                         tuple(decision["alternative"][key] for key in ("label", "action", "description")))
        self.assertFalse(decision["typed_answer"])
        self.assertEqual(1, len(self.audit("DECISION_CREATED")))
        for _ in range(4):
            self.assertEqual(0, self.sweep()["instructions_started"])
        self.assertEqual(calls, self.planner_calls())
        self.assertEqual(1, len(self.holds()), "one decision for one refusal")
        status, _h, body = self.get(f"/api/v1/work-projects/{self.project}/instructions", self.people["alice-phone"])
        held = [item for item in body["instructions"] if item["state"] == "QUEUED"]
        self.assertEqual(2, len(held))
        for item in held:
            self.assertEqual({"decision_id": found[0][0], "words": "Waiting: an earlier instruction could not be started. Answer the question in the thread."}, item["held_by"])
        self.assertNotIn("held_by", [item for item in body["instructions"] if item["state"] == "WITHDRAWN"][0])
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM project_messages WHERE source_event=?", f"decision:{found[0][0]}:pending")[0][0])
        later = self.queue("Fourth")      # a new instruction waits behind the held ones
        self.sweep()
        self.assertEqual("QUEUED", [row for row in self.states()][-1][1], later)

    def test_a_refusal_with_one_later_instruction_uses_the_singular_words(self) -> None:
        self.queue("First"), self.queue("Second")
        self.refuse_first()
        prompt = self.service.decisions.get(self.holds()[0][0])["prompt"]
        self.assertIn("The 1 instruction after it is waiting so it does not run without it. Continue with it, or withdraw it.", prompt)

    def test_the_sixth_deferred_try_and_an_access_lost_refusal_hold_the_same_way(self) -> None:
        tick = Clock()
        self.service.instructions._clock = tick  # noqa: SLF001 - the test drives the instruction clock
        self.queue("Never works"), self.queue("After it")
        for _ in range(6):
            self.refuse_first(sqlite3.OperationalError("database is locked"))
            tick.advance(seconds=601)
        self.assertEqual([(1, "WITHDRAWN", "refused"), (2, "QUEUED", None)], self.states())
        self.assertEqual(1, len(self.holds()))
        self.assertIn("could not start it after 6 tries", self.service.decisions.get(self.holds()[0][0])["prompt"])

    def test_an_access_lost_refusal_holds_and_a_refusal_with_nothing_after_it_makes_no_decision(self) -> None:
        self.share(self.project, "Dana", "collaborator")
        dana = self.queue("Dana's idea", "dana-phone")
        self.queue("Alice's follow-up")
        self.sweep()
        self.assertEqual(("WITHDRAWN", "access_lost"), tuple(self.sql("SELECT e.state,e.reason_code FROM project_instruction_events e WHERE e.instruction_id=? ORDER BY e.event_id DESC LIMIT 1", dana)[0]))
        self.assertEqual([dana], [row[1] for row in self.holds()])
        decision = self.holds()[0][0]
        self.assertEqual("APPLIED", self.answer("alice-phone", decision, "alternative")[1]["result"]["state"])
        before = len(self.sql("SELECT * FROM decisions"))
        last = self.queue("Dana again", "dana-phone")      # nothing is queued after it: no question, today's message is enough
        self.sweep()
        self.assertEqual(("WITHDRAWN", "access_lost"), tuple(self.sql("SELECT e.state,e.reason_code FROM project_instruction_events e WHERE e.instruction_id=? ORDER BY e.event_id DESC LIMIT 1", last)[0]))
        self.assertEqual(before, len(self.sql("SELECT * FROM decisions")))

    def test_continue_starts_the_later_instructions_in_order_each_judged_again(self) -> None:
        self.queue("First"), self.queue("Second"), self.queue("Third"), self.queue("Fourth")
        self.refuse_first()
        decision = self.holds()[0][0]
        status, body = self.answer("alice-phone", decision, "recommended")
        self.assertEqual((200, "SUCCEEDED", "instruction.continue"), (status, body["outcome"], body["result"]["applied"]), body)
        self.assertEqual([], self.holds())
        self.refuse_first(ConductorError("Not this one."))      # the second fails too: withdrawn, and the two after it get a new decision
        self.assertEqual([(1, "WITHDRAWN", "refused"), (2, "WITHDRAWN", "refused"), (3, "QUEUED", None), (4, "QUEUED", None)], self.states())
        again = self.holds()
        self.assertEqual(1, len(again))
        self.assertNotEqual(decision, again[0][0])
        self.assertEqual("APPLIED", self.answer("alice-phone", again[0][0], "recommended")[1]["result"]["state"])
        self.assertEqual(1, self.sweep()["instructions_started"])
        self.assertEqual([(1, "WITHDRAWN", "refused"), (2, "WITHDRAWN", "refused"), (3, "STARTED", None), (4, "QUEUED", None)], self.states())

    def test_withdraw_by_the_owner_withdraws_every_waiting_instruction_as_withdrawn_by_the_person(self) -> None:
        self.share(self.project, "Dana", "collaborator")
        self.queue("First"), self.queue("Second"), self.queue("Dana's", "dana-phone")
        self.refuse_first()
        decision = self.holds()[0][0]
        status, body = self.answer("alice-phone", decision, "alternative")
        self.assertEqual((200, "SUCCEEDED", "instruction.withdraw_waiting"), (status, body["outcome"], body["result"]["applied"]), body)
        self.assertEqual([(1, "WITHDRAWN", "refused"), (2, "WITHDRAWN", "withdrawn"), (3, "WITHDRAWN", "withdrawn")], self.states())
        actors = {row[0] for row in self.sql("SELECT e.actor FROM project_instruction_events e WHERE e.state='WITHDRAWN' AND e.reason_code='withdrawn'")}
        self.assertEqual(1, len(actors), actors)
        self.assertNotIn("controller", actors)
        self.assertEqual(0, self.sweep()["instructions_started"])
        self.assertEqual(3, len(self.audit("PROJECT_INSTRUCTION_WITHDRAWN")), "the refusal and the two withdrawn by the person")

    def test_a_collaborator_who_did_not_queue_all_of_them_cannot_withdraw_but_can_continue(self) -> None:
        self.share(self.project, "Dana", "collaborator")
        self.queue("First"), self.queue("Second")
        self.refuse_first()
        decision = self.holds()[0][0]
        before = self.states()
        status, body = self.answer("dana-phone", decision, "alternative")
        self.assertEqual(403, status, body)
        self.assertIn("Only the project owner can withdraw instructions other people queued. Withdraw your own from the list, or ask the owner.", json.dumps(body))
        self.assertEqual(before, self.states())
        self.assertEqual(1, len(self.holds()))
        status, body = self.answer("dana-phone", decision, "recommended")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_a_stale_digest_is_a_412_a_second_answer_changes_nothing_and_a_typed_answer_is_refused(self) -> None:
        self.queue("First"), self.queue("Second")
        self.refuse_first()
        decision = self.holds()[0][0]
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=decision.answer&target={decision}", self.people["alice-phone"])
        self.queue("Third")      # someone queued one after the card was read
        stale = self.service.new_envelope("decision.answer", decision, {"choice": "alternative"}, idempotency_key="stale-hold", precondition_digest=reading["precondition_digest"])
        self.assertEqual(412, self.post(stale, self.people["alice-phone"])[0])
        self.assertEqual(1, len(self.holds()))
        self.assertEqual(422, self.answer("alice-phone", decision, "other", text="go on")[0])
        self.assertEqual(1, len(self.holds()))
        self.assertEqual(200, self.answer("alice-phone", decision, "alternative")[0])
        states = self.states()
        status, body = self.answer("alice-phone", decision, "recommended")
        self.assertIn(status, (409, 412, 422), body)
        self.assertEqual(states, self.states())
        self.assertEqual(1, len(self.sql("SELECT 1 FROM decision_events WHERE decision_id=? AND state='APPLIED'", decision)))

    def test_the_decision_is_superseded_when_the_last_queued_one_is_withdrawn_by_hand(self) -> None:
        self.queue("First"), self.queue("Second")
        self.refuse_first()
        decision = self.holds()[0][0]
        withdraw = self.sql("SELECT instruction_id FROM project_instructions WHERE position=2")[0][0]
        self.assertEqual(200, self.intent("alice-phone", "project.instruction.withdraw", withdraw)[0])
        self.sweep()
        self.assertEqual([(decision, self.holds("SUPERSEDED")[0][1])], self.holds("SUPERSEDED"))
        self.assertEqual([], self.holds())

    def test_ending_the_project_supersedes_the_decision(self) -> None:
        self.queue("First"), self.queue("Second")
        self.refuse_first()
        decision = self.holds()[0][0]
        status, body = self.intent("alice-phone", "work_project.end", self.project, reason="Done")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([decision], [row[0] for row in self.holds("SUPERSEDED")])
        self.assertEqual([], self.holds())


class DuplicateStartTests(InstructionWorld):
    def test_a_stop_between_the_submit_and_the_started_event_does_not_make_a_second_request(self) -> None:
        instruction = self.queue("Only once")
        before = self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0]
        original = self.service.instructions._event
        seen: list[int] = []

        def stop_before_started(connection, instruction_id, state, *args, **kwargs):
            if state == "STARTED" and not seen:
                seen.append(1)
                raise RuntimeError("the process stopped here")
            return original(connection, instruction_id, state, *args, **kwargs)
        with unittest.mock.patch.object(self.service.instructions, "_event", side_effect=stop_before_started):
            self.sweep()
        self.assertEqual([1], seen)
        self.assertEqual([(1, "QUEUED", None)], self.states(), "STARTED was not recorded")
        requests = [row[0] for row in self.sql("SELECT request_id FROM work_project_requests ORDER BY linked_at")]
        self.assertEqual(before + 1, len(requests), "the first start did make its request")
        orphan = [r for r in requests if self.service._requests()._load(r).get("instruction_id") == instruction]
        self.assertEqual(1, len(orphan), "the request file carries the instruction id")
        calls = self.planner_calls()
        self.assertEqual(1, self.sweep()["instructions_started"])
        self.assertEqual(calls, self.planner_calls(), "nothing was planned again")
        self.assertEqual(before + 1, self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0])
        self.assertEqual(orphan[0], self.sql("SELECT request_id FROM project_instruction_events WHERE instruction_id=? AND state='STARTED'", instruction)[0][0])
        self.assertEqual(0, self.sweep()["instructions_started"])

    def test_a_request_that_was_never_linked_is_found_by_its_file(self) -> None:
        instruction = self.queue("Unlinked")
        flow = self.service._requests()
        row = {"instruction_id": instruction, "work_project_id": self.project, "principal_id": "alice-phone", "is_local": 0}
        self.assertIsNone(self.service._find_instruction_request(row))
        result = flow.submit("alice-phone", "Unlinked", REPOSITORY, "MEDIUM", human=True, work_project_id=self.project, instruction_id=instruction)
        self.assertEqual([], self.sql("SELECT 1 FROM work_project_requests WHERE request_id=?", result["request_id"]))
        self.assertEqual(result["request_id"], self.service._find_instruction_request(row))


class RebuildTests(InstructionWorld):
    def test_the_thread_of_an_instruction_is_rebuilt_from_its_events(self) -> None:
        instruction = self.queue("Rebuild me")
        self.sweep()
        before = {row for row in self.sql("SELECT source_event,kind,author,body FROM project_messages WHERE source_event LIKE ?", f"instruction:{instruction}:%")}
        self.assertEqual({f"instruction:{instruction}:queued", f"instruction:{instruction}:started"}, {row[0] for row in before})
        with closing(sqlite3.connect(self.db.path)) as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='project_messages_no_delete'").fetchone()[0]
            connection.execute("DROP TRIGGER project_messages_no_delete")
            connection.execute("DELETE FROM project_messages")
            connection.execute("DELETE FROM project_projector_cursors")
            connection.execute(trigger)
            connection.commit()
        self.sweep()
        self.assertEqual(before, {row for row in self.sql("SELECT source_event,kind,author,body FROM project_messages WHERE source_event LIKE ?", f"instruction:{instruction}:%")})


if __name__ == "__main__":
    unittest.main()
