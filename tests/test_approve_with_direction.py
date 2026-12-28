"""FC-33.2: "Approve with direction": the step is approved as it is, and the person's words steer what is left.

``task.approve`` and ``changeset.approve`` take optional ``directions`` (1 to 1,000 characters).  One intent: the approval as today, then, under the same key, a direction to the step's request when it
has steps left that will run, else an instruction queued for the work project.  The approval is never undone by a failure to steer or queue; the person is told plainly what happened to the words.
The thread shows one message, "Approved with direction: ...", and a SHADOW approval is no longer invisible there.  What steering (or queueing) needs is needed on top of approving: a person who may
approve but not steer is not offered the choice, and a crafted request is refused before anything changes.
"""
from __future__ import annotations

import json
import os
import unittest

from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.group_world import GroupWorld
from tests.test_steering import SteeringWorld

WORDS = "Keep the next step small and leave the public interface alone."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ApprovalWorld(SteeringWorld):
    """A request whose one step waits for the person's decision (a real candidate, so the review data exists)."""

    def awaiting(self, text: str = "Tidy the docs") -> tuple[str, str]:
        self.script = [[self.RUNNABLE_CHECK]]
        request_id, view = self.confirmed_request(text)
        task_id = view["tasks"][0]["task_id"]
        self.make_candidate(task_id)
        self.set_state(task_id, "HUMAN_APPROVAL_REQUIRED")
        return request_id, task_id

    RUNNABLE_CHECK = "python3 -m unittest discover -s tests"

    def second_step(self, request_id: str, name: str = "Second step") -> str:
        """A step of the same plan that has not started (so the request has work left once the first is decided)."""
        plan = self.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=(SELECT task_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id "
                             "WHERE l.request_id=? LIMIT 1)", (request_id,))[0][0]
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,"
                               "created_at,updated_at,display_name) VALUES('T-second',?,'QUEUED','Do the second thing',100,'LOW','none','[\"docs/**\"]','[]',3,'2026-10-29T10:00:00+00:00',"
                               "'2026-10-29T10:00:00+00:00',?)", ("acme/widgets" if False else self.db.query("SELECT repository_id FROM tasks ORDER BY created_at DESC LIMIT 1")[0][0], name))
            connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status,title) VALUES(?,?,?,?,?,?,?,?)",
                               (plan, "second", "T-second", 1, "[]", "{}", "ASSIGNED", name))
        return "T-second"

    def approve(self, task_id: str, directions: str | None = None, token: str | None = None, key: str | None = None) -> tuple[int, dict]:
        params = {"reason": "Reviewed the summary"}
        if directions is not None:
            params["directions"] = directions
        query = f"/api/v1/intents/precondition?type=task.approve&target={task_id}"
        status, _h, reading = self.get(query, token)
        self.assertEqual(200, status, reading)
        envelope = self.service.new_envelope("task.approve", task_id, params, idempotency_key=key or "ui-" + os.urandom(8).hex(), precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, token)
        return status, body

    def project_of(self, request_id: str) -> str:
        return str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))[0][0])

    def thread(self, project: str) -> list[dict]:
        self.service.project_projector.run_once()
        return [dict(row) for row in self.db.query("SELECT kind,author,body,refs_json,source_event FROM project_messages WHERE work_project_id=? ORDER BY seq", (project,))]

    def approvals_logged(self, task_id: str) -> list[dict]:
        return [dict(row) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id=?", (task_id,))]


class WhereTheWordsGoTests(ApprovalWorld):
    def test_with_steps_left_the_words_become_a_direction_and_the_thread_shows_one_message(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        before = self.thread(self.project_of(request_id))
        status, body = self.approve(task_id, WORDS)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertEqual(task_id, result["approve"])
        self.assertEqual((True, "steer"), (result["direction"]["sent"], result["direction"]["route"]))
        self.assertIn("sent to the request", result["message"])
        # the approval is recorded, and the direction reached the request (the next checkpoint sees it)
        (approved,) = self.approvals_logged(task_id)
        self.assertTrue(json.loads(approved["details_json"])["with_direction"])
        (direction,) = self.directions(request_id)
        self.assertEqual(WORDS, direction["note"])
        # one thread message, and the projector's own message for the direction is not written a second time
        thread = self.thread(self.project_of(request_id))[len(before):]
        mentions = [message for message in thread if WORDS in message["body"]]
        self.assertEqual(1, len(mentions), thread)
        self.assertEqual(("operator", f"Approved with direction: {WORDS}"), (mentions[0]["kind"], mentions[0]["body"]))
        refs = json.loads(mentions[0]["refs_json"])
        self.assertEqual((request_id, task_id), (refs["request"], refs["task"]))
        self.assertEqual(f"direction:{direction['direction_id']}", mentions[0]["source_event"])
        self.assertEqual([], [message for message in thread if message["body"].startswith("Approved:")], "a SHADOW approval that carries a direction is told once, by the direction's message")
        self.assertEqual(mentions, [message for message in self.thread(self.project_of(request_id)) if WORDS in message["body"]], "a later pass writes nothing more")

    def test_with_nothing_left_the_words_are_queued_as_the_projects_next_instruction(self) -> None:
        request_id, task_id = self.awaiting()
        project = self.project_of(request_id)
        status, body = self.approve(task_id, WORDS)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual((True, "queue"), (body["result"]["direction"]["sent"], body["result"]["direction"]["route"]))
        self.assertIn("queued as the project's next instruction", body["result"]["message"])
        self.assertEqual([], self.directions(request_id))                               # no direction: nothing is left to steer
        (queued,) = self.db.query("SELECT instruction_id,text FROM project_instructions WHERE work_project_id=?", (project,))
        self.assertEqual(WORDS, queued["text"])
        thread = self.thread(project)
        mentions = [message for message in thread if message["source_event"] == f"instruction:{queued['instruction_id']}:queued"]      # (the queued words then start as a request of their own, which has its own message)
        self.assertEqual([f"Approved with direction: {WORDS}"], [message["body"] for message in mentions])
        self.assertEqual(task_id, json.loads(mentions[0]["refs_json"])["task"])

    def test_an_archived_project_takes_no_instruction_but_the_approval_stands_and_the_person_is_told(self) -> None:
        request_id, task_id = self.awaiting()
        project = self.project_of(request_id)
        with self.db.transaction() as connection:
            connection.execute("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", (project,))
        status, body = self.approve(task_id, WORDS)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        direction = body["result"]["direction"]
        self.assertFalse(direction["sent"])
        self.assertIn("archived", direction["words"])
        self.assertIn("The approval stands", direction["words"])
        self.assertEqual(1, len(self.approvals_logged(task_id)))                       # the approval itself was recorded
        self.assertEqual([], self.db.query("SELECT 1 FROM project_instructions WHERE work_project_id=?", (project,)))
        notes = [message for message in self.thread(project) if message["kind"] == "controller" and "was not delivered" in message["body"]]
        self.assertEqual(1, len(notes), "the thread says the direction was not delivered, once (a SHADOW approval would otherwise be invisible)")
        self.assertIn("archived", notes[0]["body"])

    def test_a_plain_approval_is_unchanged_and_a_shadow_approval_now_shows_in_the_thread(self) -> None:
        request_id, task_id = self.awaiting()
        status, body = self.approve(task_id)
        self.assertEqual((200, "SUCCEEDED", {"approve": task_id}), (status, body["outcome"], body["result"]))
        self.assertEqual([], self.directions(request_id))
        self.assertEqual([], self.db.query("SELECT 1 FROM project_instructions"))
        (approved,) = self.approvals_logged(task_id)
        self.assertNotIn("with_direction", json.loads(approved["details_json"]))
        shown = [message["body"] for message in self.thread(self.project_of(request_id)) if message["body"].startswith("Approved")]
        self.assertEqual(1, len(shown), shown)
        self.assertIn("SHADOW mode", shown[0])
        self.assertIn("Update the docs", shown[0])

    def test_the_directions_follow_the_rules_a_rejections_directions_have(self) -> None:
        _request_id, task_id = self.awaiting()
        for label, value in (("empty", ""), ("blank", "   "), ("too long", "x" * 1001), ("not text", 7), ("control character", "a\x00b")):
            with self.subTest(label):
                status, body = self.approve(task_id, value)                                     # type: ignore[arg-type]
                self.assertEqual(400, status, body)
        self.assertEqual([], self.approvals_logged(task_id))
        status, body = self.approve(task_id, "y" * 1000)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertTrue(body["result"]["direction"]["sent"])

    def test_the_words_are_text_and_never_markup(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        status, body = self.approve(task_id, "<script>alert(1)</script> & <b>bold</b>")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        thread = self.thread(self.project_of(request_id))
        self.assertTrue(any(message["body"] == "Approved with direction: <script>alert(1)</script> & <b>bold</b>" for message in thread))     # stored as the person typed it; every page shows it as text


class TheDecisionAndTheKeyTests(ApprovalWorld):
    def test_a_replay_with_the_same_key_applies_once(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        key = "once-" + os.urandom(6).hex()
        first_status, first = self.approve(task_id, WORDS, key=key)
        again_status, again = self.approve(task_id, WORDS, key=key)
        self.assertEqual((200, 200), (first_status, again_status), (first, again))
        self.assertTrue(again["idempotent_replay"])
        self.assertEqual(first["result"], again["result"])
        self.assertEqual(1, len(self.directions(request_id)))
        self.assertEqual(1, len(self.approvals_logged(task_id)))

    def test_a_stale_digest_is_refused_with_412_and_changes_nothing(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=task.approve&target={task_id}")
        self.assertEqual(200, status)
        self.set_state(task_id, "VERIFYING_CODE")
        self.set_state(task_id, "HUMAN_APPROVAL_REQUIRED")                                      # (the state moved since the digest was read)
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_commit_sha=? WHERE task_id=?", ("0123456789abcdef0123456789abcdef01234567", task_id))      # (a different commit than the one the digest was read for)
        envelope = self.service.new_envelope("task.approve", task_id, {"reason": "ok", "directions": WORDS}, idempotency_key="stale-" + os.urandom(6).hex(),
                                             precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope)
        self.assertEqual(412, status, body)
        self.assertEqual([], self.approvals_logged(task_id))
        self.assertEqual([], self.directions(request_id))

    def test_the_approval_is_never_undone_by_a_direction_that_cannot_be_delivered(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        requests = self.service._requests()
        original = requests.direct

        def refuse(*args: object, **kwargs: object) -> dict:
            from forgecommand.errors import ConductorError
            raise ConductorError("This request has finished, so there is no running work to steer. Nothing was recorded.")
        requests.direct = refuse                                                             # type: ignore[method-assign]
        try:
            status, body = self.approve(task_id, WORDS)
        finally:
            requests.direct = original                                                        # type: ignore[method-assign]
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        direction = body["result"]["direction"]
        self.assertFalse(direction["sent"])
        self.assertIn("no running work to steer", direction["words"])
        self.assertEqual(1, len(self.approvals_logged(task_id)))
        self.assertEqual([], self.directions(request_id))


class WhoMayDoItTests(ApprovalWorld):
    def test_a_token_without_the_submit_scope_may_approve_but_the_choice_is_not_offered_and_a_crafted_request_is_refused_first(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        token, _principal = self.token_principal("approver", "human", "read", "task:review")
        # approving alone works for it
        # the attention list does not offer "Approve with direction" to it, and does to a token that may also steer
        status, _h, listing = self.get("/api/v1/attention", token)
        self.assertEqual(200, status, listing)
        offered = [(choice["key"], choice.get("with_direction", False)) for item in listing["items"] if item["subject"] == task_id for choice in item["choices"]]
        self.assertNotIn(("w", True), offered)
        self.assertIn(("a", False), offered)
        status, _h, full = self.get("/api/v1/attention")
        self.assertIn(("w", True), [(choice["key"], choice.get("with_direction", False)) for item in full["items"] if item["subject"] == task_id for choice in item["choices"]])
        # a crafted request with directions is refused before anything changes
        status, body = self.approve(task_id, WORDS, token)
        self.assertEqual(403, status, body)
        self.assertIn("work:submit", json.dumps(body))
        self.assertEqual([], self.approvals_logged(task_id))
        self.assertEqual([], self.directions(request_id))
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state_of(task_id))
        # approving without directions is still allowed for it
        status, body = self.approve(task_id, None, token)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_a_step_no_request_made_cannot_carry_a_direction_and_nothing_is_approved(self) -> None:
        _request_id, _task = self.awaiting()
        with self.db.transaction() as connection:      # a step added from the command line: no plan, no request
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,"
                               "created_at,updated_at) SELECT 'T-cli',repository_id,'HUMAN_APPROVAL_REQUIRED','By hand',100,'LOW','none','[]','[]',3,created_at,updated_at FROM tasks LIMIT 1")
        status, body = self.approve("T-cli", WORDS)
        self.assertEqual(403, status, body)
        self.assertIn("not made by a Work request", json.dumps(body))
        self.assertEqual([], self.approvals_logged("T-cli"))
        status, body = self.approve("T-cli")                                                  # without words it is approved as ever
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(1, len(self.approvals_logged("T-cli")))

    def test_the_attention_choice_is_one_intent_with_a_preset_reason_and_a_text_box(self) -> None:
        _request_id, task_id = self.awaiting()
        status, _h, listing = self.get("/api/v1/attention")
        (item,) = [item for item in listing["items"] if item["subject"] == task_id]
        by_key = {choice["key"]: choice for choice in item["choices"]}
        self.assertEqual(["a", "w", "r", "c"], [choice["key"] for choice in item["choices"]])
        directed = by_key["w"]
        self.assertEqual(("Approve with direction", "task.approve", task_id), (directed["label"], directed["intent"], directed["target"]))
        self.assertTrue(directed["needs_directions"] and directed["with_direction"] and directed["human_only"])
        self.assertFalse(directed["needs_reason"])
        self.assertEqual("Approved after reviewing the summary, with a direction for the rest of the work", directed["params"]["reason"])
        self.assertEqual(by_key["a"]["precondition_digest"], directed["precondition_digest"])
        self.assertNotIn("with_direction", by_key["a"])
        self.assertEqual(("Approve", "Reject with direction", "Cancel the task"), (by_key["a"]["label"], by_key["r"]["label"], by_key["c"]["label"]))       # the other three are unchanged
        self.assertIn("same action", directed["effect"])


class WholeSetTests(GroupWorld):
    """``changeset.approve`` takes the same words: the whole set is approved as it is, and the words steer what is left or are queued."""

    def ready_set(self) -> dict:
        made = self.confirmed_set()
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        return made

    def test_the_whole_set_is_approved_with_the_words_and_every_step_is_told_once(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        request_id = str(self.db.query("SELECT request_id FROM work_sets WHERE set_id=?", (set_id,))[0][0])
        project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))[0][0])
        self.service.work_projects.set_member(project, "Dana", "collaborator", "test")      # (nothing is left to run, so the words are queued: that needs a collaborator in the work project)
        status, body = self.decide("dana-phone", "changeset.approve", set_id, {"directions": WORDS})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertEqual("APPROVED", result["state"])
        self.assertEqual((True, "queue"), (result["direction"]["sent"], result["direction"]["route"]))
        self.assertEqual(2, len(result["approved_steps"]))
        self.assertIn("direction", result["message"])
        approvals = [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_APPROVED'")]
        self.assertEqual(2, len(approvals))
        self.assertTrue(all(item["with_direction"] for item in approvals))
        self.service.project_projector.run_once()
        told = [row["body"] for row in self.db.query("SELECT body FROM project_messages WHERE work_project_id=? ORDER BY seq", (project,))]
        self.assertEqual([], [text for text in told if text.startswith("Approved:")], "the steps' own SHADOW messages are not written beside the one message of the act")
        self.assertEqual(1, len([text for text in told if text == f"Approved with direction: {WORDS}"]), told)
        again = self.decide("dana-phone", "changeset.approve", set_id, {"directions": WORDS})[1]      # a set already approved: nothing more is sent
        self.assertFalse(again["result"]["direction"]["sent"])
        self.assertIn("already approved", again["result"]["direction"]["words"])

    def test_the_directions_are_checked_like_a_rejections_and_a_plain_approval_is_unchanged(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        status, body = self.decide("dana-phone", "changeset.approve", set_id, {"directions": "x" * 1001})
        self.assertEqual(400, status, body)
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_APPROVED'"))
        status, body = self.decide("dana-phone", "changeset.approve", set_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertNotIn("direction", body["result"])

    def test_the_other_destination_of_a_set_a_direction_to_the_request_needs_steering_not_queueing(self) -> None:
        """A set has nothing left once every step is decided, so its words are queued; when a step of the request is still to run, they steer it.  Here the request is made to have one (the route and the
        work-left read are set by hand), and a person who is not in the work project may send the words: steering needs edit on the request, not membership of the project."""
        made = self.ready_set()
        set_id = made["set_id"]
        requests = self.service._requests()
        request_id = str(self.db.query("SELECT request_id FROM work_sets WHERE set_id=?", (set_id,))[0][0])
        project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))[0][0])
        real_route, real_left = requests.approval_direction_route, type(requests).work_left
        requests.approval_direction_route = lambda rid, approving: {"request_id": rid, "work_project_id": project, "route": "steer", "steps_left": 1}      # type: ignore[method-assign]
        type(requests).work_left = lambda self, connection, rid, approving: True                                                                        # type: ignore[method-assign]
        try:
            status, body = self.decide("dana-phone", "changeset.approve", set_id, {"directions": WORDS})
        finally:
            requests.approval_direction_route = real_route                                                                                          # type: ignore[method-assign]
            type(requests).work_left = real_left                                                                                                    # type: ignore[method-assign]
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        # the destination was the request (steering needs edit on it, which Dana has; queueing would have refused her).  Delivery then follows the request's real state: once every step of a set is decided the
        # request has finished, so the steer is refused in plain words, after authority passed - the approval stands and nothing was queued instead
        direction = body["result"]["direction"]
        self.assertEqual((False, "steer"), (direction["sent"], direction["route"]))
        self.assertIn("no running work to steer", direction["words"])
        self.assertIn("The approval stands", direction["words"])
        self.assertEqual(2, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_APPROVED'")))
        self.assertEqual([], self.db.query("SELECT 1 FROM project_instructions WHERE work_project_id=?", (project,)))
        self.service.project_projector.run_once()
        told = [row["body"] for row in self.db.query("SELECT body FROM project_messages WHERE work_project_id=? ORDER BY seq", (project,))]
        self.assertEqual(1, len([text for text in told if "was not delivered" in text]), told)

    def test_a_person_who_may_approve_but_cannot_queue_in_the_project_is_not_offered_it_and_a_crafted_request_changes_nothing(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        request_id = str(self.db.query("SELECT request_id FROM work_sets WHERE set_id=?", (set_id,))[0][0])
        project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))[0][0])
        for role in (None, "viewer"):      # not a member, and a member who can only read
            if role:
                self.service.work_projects.set_member(project, "Dana", role, "test")
            status, body = self.read("dana-phone", f"/api/v1/requests/{request_id}/review")
            if status == 200:
                keys = [choice["key"] for choice in body["set"]["choices"]]
                self.assertEqual(["A", "R"], keys, (role, keys))      # approving is offered; approving with direction is not
            status, body = self.decide("dana-phone", "changeset.approve", set_id, {"directions": WORDS})
            self.assertEqual(403, status, (role, body))
            self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_APPROVED'"))
            self.assertEqual("READY", self.set_view("dana-phone", set_id)["state"])
        self.service.work_projects.set_member(project, "Dana", "collaborator", "test")
        status, body = self.read("dana-phone", f"/api/v1/requests/{request_id}/review")
        self.assertEqual(["A", "W", "R"], [choice["key"] for choice in body["set"]["choices"]])
        self.assertEqual([("W", True, True)], [(choice["key"], choice.get("with_direction", False), choice.get("needs_directions", False)) for choice in body["set"]["choices"] if choice["key"] == "W"])


class AuthorityAtExecutionTests(LevelWorld):
    """The destination of the words (steer or queue) is chosen when the intent runs, and the authority for THAT destination is judged then, before the approval is written.  Dana may approve and
    steer (approve on the repository) but is not in the work project, so she may not queue."""

    def setUp(self) -> None:
        super().setUp()
        self.grant("Dana", "approve")
        self.task = self.tasks[0]
        self.request_id = self.running["request_id"]
        project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (self.request_id,))[0][0])
        self.service.work_projects.set_member(project, "Alice", "collaborator", "test")      # (the work project was made before the accounts existed: Alice joins it as a collaborator, who may queue)
        plan = str(self.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (self.task,))[0][0])
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id=?", (self.task,))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,created_at,updated_at,display_name) "
                               "SELECT 'T-second',repository_id,'QUEUED','Do the second thing',100,'LOW','none','[]','[]',3,created_at,updated_at,'Second' FROM tasks WHERE task_id=?", (self.task,))
            connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status,title) VALUES(?,?,?,?,?,?,?,?)",
                               (plan, "second", "T-second", 1, "[]", "{}", "ASSIGNED", "Second"))

    def set_second(self, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id='T-second'", (state,))

    def approved(self) -> list:
        return list(self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id=?", (self.task,)))

    def offered(self, device: str) -> bool:
        status, body = self.read(device, "/api/v1/attention")
        self.assertEqual(200, status, body)
        return any(choice.get("with_direction") for item in body["items"] if item["subject"] == self.task for choice in item["choices"])

    def send(self, device: str) -> tuple[int, dict]:
        return self.attempt(device, "task.approve", self.task, {"reason": "Reviewed", "directions": WORDS})

    def test_with_steps_left_a_person_who_may_steer_is_offered_it_and_the_words_steer_without_project_membership(self) -> None:
        self.assertTrue(self.offered("dana-phone"))
        self.assertTrue(self.offered("alice-phone"))
        status, body = self.send("dana-phone")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual((True, "steer"), (body["result"]["direction"]["sent"], body["result"]["direction"]["route"]))
        self.assertEqual(1, len(self.approved()))

    def test_when_nothing_is_left_the_words_would_be_queued_and_a_person_who_cannot_queue_is_refused_with_nothing_changed(self) -> None:
        self.set_second("CANCELED")
        self.assertFalse(self.offered("dana-phone"), "approving is offered, approving with direction is not")
        self.assertTrue(self.offered("alice-phone"), "the project's owner may queue")
        status, body = self.send("dana-phone")
        self.assertEqual(403, status, body)
        self.assertEqual([], self.approved())
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task,))[0][0])
        self.assertEqual([], self.db.query("SELECT 1 FROM project_instructions"))

    def test_the_request_finishing_between_the_preview_and_the_send_is_refused_and_nothing_changes(self) -> None:
        """The pipeline's own check passes (a step is left); the destination read as the intent runs is the queue, which Dana may not use, so the approval is never written."""
        real = self.service._approval_direction_plan
        calls: list[int] = []

        def finishing(intent_type: str, target: str) -> dict:
            calls.append(1)
            if len(calls) == 2:
                self.set_second("CANCELED")      # the request has nothing left by the time the intent runs
            return real(intent_type, target)
        self.service._approval_direction_plan = finishing                                  # type: ignore[method-assign]
        try:
            status, body = self.send("dana-phone")
        finally:
            self.service._approval_direction_plan = real                                    # type: ignore[method-assign]
        self.assertGreaterEqual(len(calls), 2)
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        self.assertIn("not known to you", body["error"]["message"])
        self.assertEqual([], self.approved())
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task,))[0][0])
        self.assertEqual([], self.db.query("SELECT 1 FROM request_directions"))

    def test_work_that_changes_after_the_destination_was_chosen_is_caught_inside_the_approvals_own_transaction(self) -> None:
        real = self.service._direction_guard

        def moving(plan: dict):
            self.set_second("CANCELED")       # after the authority was judged for the steer, before the approval is written
            return real(plan)
        self.service._direction_guard = moving                                              # type: ignore[method-assign]
        try:
            status, body = self.send("alice-phone")
        finally:
            self.service._direction_guard = real                                            # type: ignore[method-assign]
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        self.assertIn("Nothing was approved", body["error"]["message"])
        self.assertEqual([], self.approved())

    def test_a_failure_after_authority_passed_leaves_the_approval_standing(self) -> None:
        self.set_second("CANCELED")
        with self.db.transaction() as connection:
            connection.execute("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=(SELECT work_project_id FROM work_project_requests WHERE request_id=?)", (self.request_id,))
        status, body = self.send("alice-phone")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertFalse(body["result"]["direction"]["sent"])
        self.assertIn("archived", body["result"]["direction"]["words"])
        self.assertEqual(1, len(self.approved()))


if __name__ == "__main__":
    unittest.main()
