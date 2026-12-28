"""Authenticated end-to-end request.answer_agent coverage."""
from __future__ import annotations

import threading
import unittest
from unittest.mock import patch

from forgecommand.runtime.acp import RuntimeRunStore
from forgecommand.runtime_questions import RuntimeQuestions
from tests import fast_fixtures
from tests.test_cloud_requests import CloudRequestWorld, REPOSITORY
from tests.test_dashboard_actions import ActionWorld


class RequestAgentIntentIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.use_scratch_databases()
        self.world = CloudRequestWorld()
        with patch.object(ActionWorld, "api", return_value=0):
            self.world.setUp()
        self.world.service._lock = threading.RLock()
        self.addCleanup(self.world.doCleanups)

    def test_authenticated_answer_is_task_bound_single_use_and_cancel_safe(self) -> None:
        world = self.world
        tokens = world.make_people()
        world.service.accounts.grant(REPOSITORY, "Sam", "edit", actor="test")
        world.service.accounts.grant(REPOSITORY, "Pat", "read", actor="test")
        flow = world.service.requests
        request_id = flow.submit("local:uid:1000", "Create bounded docs", REPOSITORY, "LOW", kind="WORK",
                                  allow_cloud=True, is_local=True, human=True)["request_id"]
        view = flow.get(request_id)
        world.service._work().confirm("local:uid:1000", True, view["plan_id"], view["plan"]["plan_digest"], human=True)
        task_id = flow.get(request_id)["tasks"][0]["task_id"]
        with world.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING',current_attempt=1 WHERE task_id=?", (task_id,))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES('qa-attempt',?,1,'qa-dispatch',?,'/tmp/result','{}','v','p','t','RUNNING')", (task_id, "a" * 40))
        store = RuntimeRunStore(world.db)
        store.prepare(runner_id="qa-runner", task_id=task_id, attempt_id="qa-attempt", dispatch_id="qa-dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        store.transition("qa-runner", "PREPARED", "STARTING")
        store.transition("qa-runner", "STARTING", "READY", session_id="qa-session")
        store.transition("qa-runner", "READY", "RUNNING")
        questions = RuntimeQuestions(world.db)
        question = questions.create(runner_id="qa-runner", task_id=task_id, attempt_id="qa-attempt", dispatch_id="qa-dispatch", session_id="qa-session", callback_id="write-q", question="Which color?")
        editor = world.tokens.authenticate("Bearer " + tokens["sam-phone"])
        reader = world.tokens.authenticate("Bearer " + tokens["pat-phone"])
        self.assertEqual(1, len(flow.get(request_id, world.service.viewer(editor))["agent_questions"]))
        self.assertEqual([], flow.get(request_id, world.service.viewer(reader))["agent_questions"])
        self.assertIn("request.answer_agent", world.service.session(editor)["actions"])
        with self.assertRaises(Exception):
            world.service.precondition("request.answer_agent", request_id, principal=reader)
        params = {"question_id": question["question_id"], "task_id": task_id, "answer": "Blue"}
        digest = world.service.precondition("request.answer_agent", request_id, principal=editor)["precondition_digest"]
        wrong = world.service.new_envelope("request.answer_agent", request_id, dict(params, task_id="T1"), precondition_digest=digest)
        self.assertEqual("FAILED", world.service.submit(editor, wrong)["outcome"])
        self.assertEqual("PENDING", questions.pending([task_id])[0]["state"])
        envelopes = [world.service.new_envelope("request.answer_agent", request_id, dict(params, answer=value), precondition_digest=digest) for value in ("Blue", "Red")]
        results: list[str] = []
        def send(envelope: dict) -> None:
            try:
                results.append(world.service.submit(editor, envelope)["outcome"])
            except Exception as exc:  # concurrent stale reply is an expected rejection
                results.append(type(exc).__name__)
        threads = [threading.Thread(target=send, args=(envelope,)) for envelope in envelopes]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(1, results.count("SUCCEEDED"), results)
        self.assertTrue(any(value in ("IntentConflict", "IntentPreconditionFailed") for value in results), results)
        questions.wait(runner_id="qa-runner", session_id="qa-session", heartbeat=lambda: None)
        store.transition("qa-runner", "RUNNING", "CANCEL_REQUESTED")
        with self.assertRaises(Exception):
            questions.reply(question["question_id"], "Blue", actor="sam-phone", task_id=task_id)

    def waiting_question(self, prefix: str) -> tuple:
        """A confirmed request whose running step has asked one question; returns (world, flow, tokens, request_id, task_id, question)."""
        world = self.world
        tokens = world.make_people()
        world.service.accounts.grant(REPOSITORY, "Sam", "edit", actor="test")
        flow = world.service.requests
        request_id = flow.submit("local:uid:1000", "Create bounded docs", REPOSITORY, "LOW", kind="WORK", allow_cloud=True, is_local=True, human=True)["request_id"]
        view = flow.get(request_id)
        world.service._work().confirm("local:uid:1000", True, view["plan_id"], view["plan"]["plan_digest"], human=True)
        task_id = flow.get(request_id)["tasks"][0]["task_id"]
        with world.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING',current_attempt=1 WHERE task_id=?", (task_id,))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES(?,?,1,?,?,'/tmp/result','{}','v','p','t','RUNNING')", (f"{prefix}-attempt", task_id, f"{prefix}-dispatch", "a" * 40))
        store = RuntimeRunStore(world.db)
        store.prepare(runner_id=f"{prefix}-runner", task_id=task_id, attempt_id=f"{prefix}-attempt", dispatch_id=f"{prefix}-dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        store.transition(f"{prefix}-runner", "PREPARED", "STARTING")
        store.transition(f"{prefix}-runner", "STARTING", "READY", session_id=f"{prefix}-session")
        store.transition(f"{prefix}-runner", "READY", "RUNNING")
        question = RuntimeQuestions(world.db).create(runner_id=f"{prefix}-runner", task_id=task_id, attempt_id=f"{prefix}-attempt", dispatch_id=f"{prefix}-dispatch",
                                                     session_id=f"{prefix}-session", callback_id="write-q", question="Which key?")
        return world, flow, tokens, request_id, task_id, question

    def test_a_secret_shaped_answer_is_refused_and_nothing_is_stored_or_delivered(self) -> None:
        """FC-29 B-2: the reply is relayed to the agent and its provider, so a secret never goes through this channel."""
        world, flow, tokens, request_id, task_id, question = self.waiting_question("qs")
        editor = world.tokens.authenticate("Bearer " + tokens["sam-phone"])
        digest = world.service.precondition("request.answer_agent", request_id, principal=editor)["precondition_digest"]
        for secret in ("password=hunter2hunter2", "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789", "-----BEGIN PRIVATE KEY-----\nabc",
                       "ghp_abcdefghij\u200bklmnopqrstuvwxyz0123", "my key ghp_abcdefghijklmn\nopqrstuvwxyz0123456", "key: " + "ab" * 20):
            with self.subTest(secret=secret[:20]):
                envelope = world.service.new_envelope("request.answer_agent", request_id, {"question_id": question["question_id"], "task_id": task_id, "answer": secret}, precondition_digest=digest)
                with self.assertRaisesRegex(Exception, "password, key or token.*nothing was stored"):
                    world.service.submit(editor, envelope)
                with self.assertRaisesRegex(Exception, "password, key or token"):
                    flow.answer_agent_question(request_id, "local:uid:1000", True, True, question["question_id"], secret, task_id)
        row = world.db.query("SELECT state,answer,replied_by,delivered_at FROM runtime_questions WHERE question_id=?", (question["question_id"],))[0]
        self.assertEqual(("PENDING", None, None, None), tuple(row))                                 # nothing stored, nothing delivered
        self.assertEqual([], world.db.query("SELECT * FROM audit_events WHERE event_type IN ('AGENT_QUESTION_ANSWERED','AGENT_QUESTION_DELIVERED')"))
        ok = world.service.new_envelope("request.answer_agent", request_id, {"question_id": question["question_id"], "task_id": task_id, "answer": "Use the key from the project settings."}, precondition_digest=digest)
        self.assertEqual("SUCCEEDED", world.service.submit(editor, ok)["outcome"])                  # the same answer in words is accepted

    def test_a_person_whose_saved_answer_was_not_delivered_is_told_so_on_the_request(self) -> None:
        """FC-29 B-3: an answer saved after the worker had already stopped waiting is reported as not delivered."""
        world, flow, tokens, request_id, task_id, question = self.waiting_question("nd")
        editor = world.tokens.authenticate("Bearer " + tokens["sam-phone"])
        store = RuntimeQuestions(world.db)
        self.assertEqual([], flow.get(request_id, world.service.viewer(editor))["agent_answers_undelivered"])
        store.reply(question["question_id"], "Blue", actor="sam-phone", task_id=task_id)             # saved ...
        claim = {key: question[key] for key in ("question_id", "session_id", "callback_id", "question")}
        store.relay({"runner_id": "nd-runner", "task_id": task_id, "attempt_id": "nd-attempt", "dispatch_id": "nd-dispatch", "machine_id": "build-bot"}, {**claim, "state": "EXPIRED"})   # ... but the worker had expired it
        shown = flow.get(request_id, world.service.viewer(editor))
        self.assertEqual([], shown["agent_questions"])
        self.assertEqual([question["question_id"]], [item["question_id"] for item in shown["agent_answers_undelivered"]])
        self.assertIn("not delivered", shown["agent_answers_undelivered"][0]["words"])
        self.assertEqual("EXPIRED", world.db.query("SELECT state FROM runtime_questions")[0][0])


if __name__ == "__main__":
    unittest.main()
