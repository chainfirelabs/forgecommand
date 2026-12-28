"""FC-37.15r2: the shared intent door and the stop of a remote run (outside review S2, S3, S4, S6, S7).

* **S3.**  An intent whose ``prepare`` reaches the network reserves its ``PENDING`` row under the unique (principal, key) before ``prepare``; only the request that reserved it sends.  A reserved request that the
  locked step then refuses finishes its row ``FAILED`` with the refusal, so a resend gets that answer and nothing was sent.
* **S2.**  The run id the digest was checked against is the only one a stop may send, judged again in the transaction that writes the first audit row.
* **S4.**  A stop still goes through while paused or emergency-stopped (ECO-D-060); a submit and a poll do not.
* **S6.**  The session's action list offers ``assessments.stop`` (read from a real session response).
* **S7.**  One check of the step number, 1 to 3, in the precondition read and in the act.

Fakes only; 127.0.0.1 and ephemeral ports.
"""
from __future__ import annotations

import http.client
import json
import threading
import unittest
from datetime import timedelta
from unittest.mock import patch

from forgecommand import assessment_runs
from forgecommand.intents import IntentExpired, IntentInvalid, IntentPreconditionFailed, IntentService, OperatorTokens
from forgecommand.service import BackgroundServer, build_api_server
from tests import fast_fixtures
from tests.test_assessment_stop import StopWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DoorTests(StopWorld):
    def intent_rows(self) -> list:
        return self.db.query("SELECT intent_id,outcome,result_json FROM controller_intents WHERE intent_type='assessments.stop' ORDER BY created_at")

    def accepted(self) -> int:
        return len(self.audit("INTENT_ACCEPTED"))

    def envelope(self, key: str = "key-1") -> dict:
        return self.intents.new_envelope("assessments.stop", self.task_id, self.params(), idempotency_key=key, precondition_digest=self.digest())

    def fail_and_retry(self, *, resend: bool) -> None:
        """The run fails, a person tries the step again (and, with ``resend``, the runner sends the new run)."""
        self.server.polls_to_complete = 1
        self.server.final_status = "failed"
        for run in self.server.runs.values():
            run["polls"] = 99
        self.cycle(3)
        assessment_runs.retry_step(self.controller, self.task_id, 0, actor="a")
        if resend:
            self.cycle(2)

    # ---- S3
    def test_two_threads_with_one_key_synchronised_after_the_absence_check_send_one_request(self) -> None:
        self.sent()
        envelope = self.envelope()
        gate = threading.Barrier(2, timeout=20)
        original = IntentService._expiry_or_precondition
        results: list = []

        def meet(service, env, spec, principal=None):
            answer = original(service, env, spec, principal)
            if getattr(service._local, "precondition_connection", None) is None:
                gate.wait()      # both requests are past the stale check (the read of an absent row) and neither has reserved yet
            return answer

        def go() -> None:
            try:
                results.append(self.intents.submit(self.principal, envelope))
            except Exception as exc:  # noqa: BLE001 - the loser's answer is the thing under test
                results.append(exc)

        with patch.object(IntentService, "_expiry_or_precondition", meet):
            threads = [threading.Thread(target=go) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
        self.assertEqual(2, len(results))
        self.assertEqual(1, len(self.cancels()), "exactly one request reached the service")
        self.assertEqual(1, len([item for item in results if isinstance(item, dict) and item["outcome"] == "SUCCEEDED" and not item.get("idempotent_replay")]))
        self.assertEqual(1, len(self.intent_rows()))
        self.assertEqual("SUCCEEDED", self.intent_rows()[0]["outcome"])
        self.assertEqual(1, self.accepted())
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"], self.stop_rows())

    def test_a_reserved_request_that_the_locked_step_finds_out_of_date_finishes_failed_and_a_resend_gets_the_stored_refusal(self) -> None:
        self.sent()
        envelope = self.envelope()
        real = assessment_runs.stop_run

        def moved(*args, **kwargs):
            self.fail_and_retry(resend=False)      # after the reservation, before the locked step
            return real(*args, **kwargs)

        with patch.object(assessment_runs, "stop_run", moved):
            with self.assertRaises(IntentPreconditionFailed):
                self.intents.submit(self.principal, envelope)
        (row,) = self.intent_rows()
        self.assertEqual("FAILED", row["outcome"])
        self.assertIn("changed since this request was prepared", json.loads(row["result_json"])["error"]["message"])
        self.assertEqual(0, self.accepted())
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())
        again = self.intents.submit(self.principal, envelope)
        self.assertEqual(("FAILED", True), (again["outcome"], again["idempotent_replay"]))
        self.assertEqual([], self.cancels())
        self.assertEqual(1, len(self.intent_rows()))

    def test_a_reserved_request_that_expires_before_the_locked_step_finishes_failed_and_a_resend_gets_the_stored_refusal(self) -> None:
        self.sent()
        envelope = self.envelope()
        real = IntentService._expiry_or_precondition
        calls: list[int] = []

        def judged(service, env, spec, principal=None):      # the first judgment (before the reservation) passes; the clock has passed the expiry by the second (the locked step)
            calls.append(1)
            return real(service, env, spec, principal) if len(calls) == 1 else IntentExpired("This request expired before the controller handled it, so nothing was done.")

        with patch.object(IntentService, "_expiry_or_precondition", judged):
            with self.assertRaises(IntentExpired):
                self.intents.submit(self.principal, envelope)
            (row,) = self.intent_rows()
            self.assertEqual("FAILED", row["outcome"])
            self.assertEqual(0, self.accepted())
            again = self.intents.submit(self.principal, envelope)
        self.assertEqual(("FAILED", True), (again["outcome"], again["idempotent_replay"]))
        self.assertEqual(1, len(self.intent_rows()))

    def test_an_expired_request_reserves_nothing_and_sends_nothing(self) -> None:
        self.sent()
        envelope = self.envelope()
        with patch.object(self.intents, "_now", return_value=self.intents._now() + timedelta(hours=1)):
            with self.assertRaises(IntentExpired):
                self.intents.submit(self.principal, envelope)
        self.assertEqual([], self.intent_rows())
        self.assertEqual([], self.cancels())

    # ---- S2
    def test_a_retry_that_starts_before_the_run_is_read_sends_nothing_to_the_old_or_the_new_run(self) -> None:
        self.sent()
        envelope = self.envelope()
        real = assessment_runs.stop_run

        def before(*args, **kwargs):
            self.fail_and_retry(resend=True)
            return real(*args, **kwargs)

        with patch.object(assessment_runs, "stop_run", before):
            with self.assertRaises(IntentPreconditionFailed):
                self.intents.submit(self.principal, envelope)
        self.assertEqual(2, len(self.server.runs), "the step was sent again as a new run")
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    def test_a_retry_that_starts_after_the_run_is_read_sends_nothing_to_the_old_or_the_new_run(self) -> None:
        self.sent()
        envelope = self.envelope()
        real = assessment_runs.connection_entry

        once: list[int] = []

        def after(*args, **kwargs):      # stop_run has read the newest event and is about to write its first row (the runner uses this function too, so it moves the step only once)
            if not once:
                once.append(1)
                self.fail_and_retry(resend=True)
            return real(*args, **kwargs)

        with patch.object(assessment_runs, "connection_entry", after):
            with self.assertRaises(IntentPreconditionFailed):
                self.intents.submit(self.principal, envelope)
        self.assertEqual(2, len(self.server.runs))
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    def test_stop_run_itself_refuses_a_run_that_is_not_the_one_asked_for(self) -> None:
        self.sent()
        done = assessment_runs.stop_run(self.controller, self.task_id, 0, actor="a", client_seams=dict(self.intents.registry_intents.assessments.client_seams), expected_run_id="run-other")
        self.assertIn("not on the run you looked at", done["refusal"])
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    # ---- S4
    def halted_stop(self, flag: str) -> None:
        self.sent()
        digest = self.digest()
        before = len(self.server.requests)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?, 'true','now') ON CONFLICT(key) DO UPDATE SET value='true'", (flag,))
        self.assertTrue(assessment_runs.halted(self.controller))
        outcome = self.stop(digest=digest)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        (stop,) = self.cancels()
        sent = {item["path"] for item in self.server.requests[before:]}
        self.assertLessEqual(sent, {stop["path"], "/api/v1/health"}, "only the version read and the cancel for that run")
        count = len(self.server.requests)
        self.cycle(3)      # a poll (and a submission) is still refused
        self.assertEqual(count, len(self.server.requests))
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"], self.stop_rows())

    def test_a_stop_goes_through_while_paused(self) -> None:
        self.halted_stop("paused")

    def test_a_stop_goes_through_while_emergency_stopped(self) -> None:
        self.halted_stop("emergency_stop")

    def test_a_submission_is_still_refused_while_paused(self) -> None:
        self.receipt = self.verified_task()
        self.paused()
        self.cycle(3)
        self.assertEqual([], self.server.requests)
        self.assertEqual([], self.event_names())

    # ---- S7
    def test_the_step_number_is_one_to_three_on_the_read_and_on_the_act(self) -> None:
        for bad in (0, 4, 999, "x", "1", True, 1.5, None):
            with self.subTest(act=bad), self.assertRaisesRegex(IntentInvalid, "1 to 3"):
                self.intents.submit(self.principal, self.intents.new_envelope("assessments.stop", "T", {"position": bad}, precondition_digest="0" * 64))
        for good in (1, 2, 3):
            self.assertEqual(good, IntentService._clean_assessment_position({"position": good}))

    def test_position_is_refused_for_other_intents(self) -> None:
        for intent in ("task.cancel", "controller.pause", "folder.restore"):
            with self.subTest(intent), self.assertRaisesRegex(IntentInvalid, "does not take params.position"):
                self.intents.submit(self.principal, self.intents.new_envelope(intent, "T", {"position": 1}, precondition_digest="0" * 64))


class SessionAndReadTests(StopWorld):
    def setUp(self) -> None:
        super().setUp()
        self.sent()
        tokens = OperatorTokens(self.db)
        self.bearer = {"Authorization": "Bearer " + tokens.issue(principal_id="phone", kind="human", scopes=["read", "task:review"], expires_in_seconds=3600, actor="test-admin")["token"]}
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.intents, tokens=tokens)
        background = BackgroundServer(server, "test-api").start()
        self.addCleanup(background.stop)
        self.port = server.server_address[1]

    def get(self, path: str) -> tuple[int, dict]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", path, headers=self.bearer)
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()
        return response.status, body

    def test_the_session_offers_the_stop_to_a_person_who_may_review(self) -> None:
        status, body = self.get("/api/v1/session")
        self.assertEqual(200, status)
        self.assertIn("assessments.stop", body["actions"])

    def test_the_read_and_the_act_take_the_same_step_numbers(self) -> None:
        for number in ("0", "4", "999", "x", "01", "1.5", ""):
            with self.subTest(number):
                status, body = self.get(f"/api/v1/intents/precondition?type=assessments.stop&target={self.task_id}&position={number}")
                self.assertEqual(400, status, body)
        for number in (1, 2, 3):
            status, _body = self.get(f"/api/v1/intents/precondition?type=assessments.stop&target={self.task_id}&position={number}")
            self.assertEqual(200, status)


if __name__ == "__main__":
    unittest.main()
