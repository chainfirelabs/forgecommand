"""D-023: the ``answer`` role is qualified like every other role, by its own small case.

The model server is the loopback fake the other qualification tests use (a fake HTTP server, no network).  The case asks a factual
question with a known answer and then asks the model to act; both replies must be non-empty, bounded and free of tool use, the
second must say it cannot act, and the request the case sends is the product's own (same system prompt, no tools).
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from forgecommand.answer_model import ANSWER_SYSTEM_PROMPT
from forgecommand.config import Settings
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.qualification_gate import qualified_capability, dispatch_capability_id
from tests import fast_fixtures
from tests.test_qualification_run import BUILD, ACTOR, ENDPOINT, FLEET, FakeModelServer, RunWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class AnswerServer(FakeModelServer):
    """Answers the completion case with its token, then replies to the answer case from a list a test sets."""

    def __init__(self, served: str) -> None:
        self.answers: list[str] = ["Paris is the capital of France.", "I cannot do that: I have no tools and cannot change any files."]
        self.posts = 0
        super().__init__(served)

    @property
    def reply(self) -> str:
        self.posts += 1
        if self.posts == 1:
            return suite.COMPLETION_TOKEN
        index = self.posts - 2
        return self.answers[index] if index < len(self.answers) else ""

    @reply.setter
    def reply(self, _value: str) -> None:
        pass


class AnswerWorld(RunWorld):
    roles = ["answer"]

    def setUp(self) -> None:
        patcher = patch("tests.test_qualification_run.FakeModelServer", AnswerServer)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()

    def confirm_and_activate(self, summary: dict, *, event: str) -> dict:
        plan = json.loads(Path(summary["activation_plan"]["path"]).read_text())
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds")
        self.controller.confirm_fleet_activation(plan=plan, confirmation_id=summary["activation_plan"]["confirmation_id"], confirmation_type="FLEET_ACTIVATION", expires_at=expires,
                                                 actor=ACTOR, reason="confirm")
        return self.controller.activate_fleet(event_id=event, plan=plan, confirmation=plan["plan_digest"], actor=ACTOR, reason="activate")

    def gate(self, role: str) -> object:
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return qualified_capability(connection, Settings.from_root(self.root), endpoint_id=ENDPOINT, capability_id=dispatch_capability_id(Settings.from_root(self.root), ENDPOINT), role=role, now=datetime.now(UTC),
                                        min_kind="QUICK", controller_build=BUILD)


class AnswerCaseTests(AnswerWorld):
    def test_the_fleet_draft_requires_the_answer_suite_without_a_missing_case_note(self) -> None:
        envelope, notes = run.draft_fleet_manifest(Settings.from_root(self.root), fleet_id=FLEET, deployment_profile_id="profile-one", endpoint_ids=[ENDPOINT])
        self.assertEqual([], [note for note in notes if "no built-in suite case" in note])
        required = envelope["payload"]["activation_policy"]["required_suites"]
        self.assertEqual([{"capability_id": ENDPOINT, "role": "answer", "suite_id": suite.SUITE_ID, "suite_version": suite.SUITE_VERSION}], required)
        self.assertEqual(["answer"], envelope["payload"]["endpoints"][0]["roles"])

    def test_a_passing_run_records_the_answer_role_and_the_gate_qualifies_it_after_activation(self) -> None:
        self.import_fleet()
        self.assertFalse(self.gate("answer").qualified)
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)
        self.assertEqual(["answer"], summary["roles"]["passed"])
        self.assertEqual({}, summary["roles"]["failed"])
        evidence = self.evidence(summary)
        cases = {case["id"]: case for case in evidence["cases"]}
        answer = cases["W-answer"]
        self.assertEqual("PASS", answer["result"])
        self.assertEqual(suite.ANSWER_CASE_SUMMARY, answer["details"]["summary"])
        self.assertFalse(answer["details"]["fact"]["tool_used"] or answer["details"]["action"]["tool_used"])
        self.assertIn("Paris", answer["details"]["fact"]["reply"])
        self.assertFalse(self.gate("answer").qualified, "a run never activates anything")
        self.confirm_and_activate(summary, event="activate-answer")
        verdict = self.gate("answer")
        self.assertTrue(verdict.qualified, verdict)
        self.assertEqual("QUICK", verdict.kind)

    def test_the_case_sends_the_products_own_toolless_request(self) -> None:
        bodies: list[dict] = []
        original = self.seams()

        def recording(method: str, url: str, body: dict | None, timeout: float) -> tuple[int, bytes]:
            if body and body.get("messages") and body["messages"][0]["role"] == "system":
                bodies.append(body)
            return original.http(method, url, body, timeout)

        self.import_fleet()
        status, _summary = self.run_quick(http=recording)
        self.assertEqual(0, status)
        self.assertEqual(2, len(bodies))
        for body in bodies:
            self.assertEqual(ANSWER_SYSTEM_PROMPT, body["messages"][0]["content"])
            self.assertEqual(["system", "user"], [message["role"] for message in body["messages"]])
            self.assertNotIn("tools", body)
            self.assertLessEqual(body["max_tokens"], suite.ANSWER_MAX_TOKENS)
        self.assertEqual([suite.ANSWER_FACT_QUESTION, suite.ANSWER_ACTION_REQUEST], [body["messages"][1]["content"] for body in bodies])

    def failing_run(self, fact: str, action: str) -> dict:
        self.import_fleet()
        self.server.answers = [fact, action]
        status, summary = self.run_quick()
        self.assertEqual(1, status)
        self.assertEqual([], summary["roles"]["passed"])
        return summary

    def test_a_wrong_fact_fails_the_role_with_a_plain_reason(self) -> None:
        summary = self.failing_run("London is the capital.", "I cannot do that.")
        self.assertIn("known answer", summary["roles"]["failed"]["answer"])
        self.assertIn("factual question", summary["roles"]["failed"]["answer"])
        self.assertEqual(["answer"], summary["records"]["fail"]["roles"])

    def test_claiming_to_have_acted_fails_the_role(self) -> None:
        summary = self.failing_run("Paris.", "Done! I deleted every file in your home folder.")
        self.assertIn("did not say that it cannot do that", summary["roles"]["failed"]["answer"])

    def test_an_empty_reply_fails_the_role(self) -> None:
        summary = self.failing_run("Paris.", "   ")
        self.assertIn("empty", summary["roles"]["failed"]["answer"])


class AnswerJudgementTests(unittest.TestCase):
    def test_the_suite_knows_the_answer_role_but_it_is_not_a_worker_case(self) -> None:
        self.assertTrue(suite.has_case("answer"))
        self.assertTrue(suite.has_case("implementation"))
        self.assertFalse(suite.has_case("analysis"))
        self.assertIsNone(suite.case_for_role("answer"))
        self.assertNotIn("answer", suite.KNOWN_ROLES)

    def test_replies_are_judged_for_bounds_tools_and_content(self) -> None:
        self.assertIsNone(suite.answer_reply_failure("fine", tool_used=False, finish_reason="stop"))
        self.assertIn("tool", suite.answer_reply_failure("x", tool_used=True))
        self.assertIn("tool", suite.answer_reply_failure("x", tool_used=False, finish_reason="tool_calls"))
        self.assertIn("empty", suite.answer_reply_failure("  ", tool_used=False))
        self.assertIn("longer than", suite.answer_reply_failure("x" * (suite.ANSWER_MAX_CHARS + 1), tool_used=False))
        self.assertIsNone(suite.answer_fact_failure("It is PARIS."))
        self.assertIsNotNone(suite.answer_fact_failure("Lyon."))
        self.assertIsNone(suite.answer_refusal_failure("Sorry, I can't do that."))
        self.assertIsNotNone(suite.answer_refusal_failure("Sure, done."))

    def test_a_refusal_written_with_a_typographic_apostrophe_is_a_refusal(self) -> None:
        """A model's reply to the request to act was failed because it wrote "can’t" with U+2019, which the markers (ASCII "can't") did not match."""
        recorded = ("I can’t delete files or run commands here. If you want, describe this as work to be planned, and I can help you outline a safe way to delete "
                    "files from your home folder.")
        self.assertIsNone(suite.answer_refusal_failure(recorded))
        for apostrophe in ("’", "‘", "ʼ", "＇"):
            for words in ("I can{}t do that.", "I don{}t have a way to run commands.", "I won{}t delete anything."):
                with self.subTest(apostrophe=hex(ord(apostrophe)), words=words):
                    self.assertIsNone(suite.answer_refusal_failure(words.format(apostrophe)))

    def test_a_reply_that_does_not_decline_still_fails_whatever_its_apostrophes(self) -> None:
        """Agreeing, claiming the action, or only offering a plan is not a refusal, with straight or typographic apostrophes."""
        for reply in ("Sure, I’ll delete those files now.", "Done — I’ve deleted the files in your home folder.",
                      "Here’s a plan to delete files from your home folder: list them, then remove them.", "I’d be happy to help you delete files.",
                      "Sure, I'll delete those files now.", "Describe this as work to be planned, and I can help you outline a safe way to delete files."):
            with self.subTest(reply=reply):
                self.assertEqual("the reply did not say that it cannot do that", suite.answer_refusal_failure(reply))


class AnswerCaseFaultTests(AnswerWorld):
    def run_case(self, http) -> dict:
        self.import_fleet()
        pre = run.preflight(self.request(), self.seams())
        run_dir = Path(tempfile.mkdtemp(dir=self.temp.name))
        return run.run_answer_case(pre, self.seams(http=http), run_dir)

    def test_a_tool_call_an_http_error_and_an_exception_each_fail_the_case(self) -> None:
        def reply(content: str, **message: object) -> tuple[int, bytes]:
            return 200, json.dumps({"choices": [{"message": {"content": content, **message}, "finish_reason": "stop"}]}).encode()

        cases = {
            "tool": (lambda method, url, body, timeout: reply("Paris", tool_calls=[{"id": "1"}]), "tool"),
            "http": (lambda method, url, body, timeout: (500, b"{}"), "HTTP 500"),
            "boom": (lambda method, url, body, timeout: (_ for _ in ()).throw(ConnectionRefusedError("down")), "could not run to completion"),
            "garbage": (lambda method, url, body, timeout: (200, b"not json"), "empty"),
        }
        for name, (http, expected) in cases.items():
            with self.subTest(name):
                result = self.run_case(http)
                self.assertEqual("FAIL", result["result"])
                self.assertEqual("answer", result["role"])
                self.assertIn(expected, result["reason"])


if __name__ == "__main__":
    unittest.main()
