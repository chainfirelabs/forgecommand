"""FC-37.15e (D-165, ECO-D-051): a person stops a remote assessment run: ``assessments.stop``, the controller's one outward act on a run, against a local stand-in service (127.0.0.1 only).

* **The act.**  The request to the service is made in ``prepare`` (after authorization, before the execution lock), with the run's id and nothing else; ``execute`` sends nothing and says what the service answered.
  It writes no step event: the next poll reads ``cancelled`` and ends the step ``FAILED`` / ``RUN_CANCELLED``, which the gate holds until a person retries or sets it aside.
* **Bound to the run.**  The digest binds to the task, the attempt, the position and the run id, not to the newest event, so a poll between the preview and the stop does not spoil it; a retry does.
* **Still sent while paused or emergency-stopped** (ECO-D-060; see ``tests.test_assessment_stop_door``).
* **Refused with nothing sent:** a step whose request is still being sent (the earlier run's id is never used), an ended step, a connection that is gone, a replay, a stale digest.
* **After a project's turn-off** a stop goes through only on the controller's own proof (the digest of the address the run was sent to); a re-pointed address, or a run sent as local that now resolves as cloud, is refused.
* **Recorded.**  Two audit rows, the first committed before the send, neither holding an address, a key or a word the service said.

Fakes only.  Nothing here touches a live root, a real service or the network beyond 127.0.0.1.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import ssl
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand import assessment_runs, cli
from forgecommand.assessment_client import AssessmentClient
from forgecommand.assessment_runs import AssessmentRefused
from forgecommand.cloud_access import CloudAccess
from forgecommand.intents import IntentPreconditionFailed, IntentService, OperatorTokens, local_principal
from forgecommand.key_store import KeyStore
from forgecommand.service import BackgroundServer, build_api_server
from forgecommand.settings_store import CONNECTIONS
from tests import fast_fixtures
from tests.assessment_world import REPOSITORY, policy_with_gate
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import KEY
from tests.oidc_world import certificates
from tests.test_assessment_runs import RunWorld

REASON = "The scan is not needed any more"
LOCAL = {"resolver": lambda host, port, timeout: ["127.0.0.1"]}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StopWorld(RunWorld):
    """A verified task whose one assessment step has been sent (``SUBMITTING``, ``SUBMITTED``), a long run at the stand-in, and an intent service beside the controller."""

    def setUp(self) -> None:
        super().setUp()
        self.server.polls_to_complete = 99
        self.state_dir = Path(self.controller.settings.database).parent
        self.intents = IntentService(self.db, root=self.controller.settings.root, controller_provider=lambda: self.controller)
        self.intents.registry_intents.assessments.client_seams = dict(LOCAL)
        self.principal = local_principal(self.state_dir)
        self.counter = 0

    # ---- helpers
    def sent(self) -> None:
        """Verify the task and send its step: the newest event is SUBMITTED."""
        self.receipt = self.verified_task()
        self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())

    def params(self, reason: str | None = None, position: int = 1) -> dict:
        return {"position": position, **({"reason": reason} if reason else {})}

    def digest(self, params: dict | None = None) -> str:
        return self.intents.precondition("assessments.stop", self.task_id, params or self.params(), self.principal)["precondition_digest"]

    def stop(self, params: dict | None = None, *, digest: str | None = None, key: str | None = None) -> dict:
        params = params or self.params()
        envelope = self.intents.new_envelope("assessments.stop", self.task_id, params, idempotency_key=key, precondition_digest=digest or self.digest(params))
        return self.intents.submit(self.principal, envelope)

    def cancels(self, server: fake.FakeTestSecurity | None = None) -> list[dict]:
        return [item for item in (server or self.server).requests if item["method"] == "POST" and item["path"].endswith("/cancel")]

    def audit(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def stop_rows(self) -> list[str]:
        return [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'ASSESSMENT_STOP%' ORDER BY audit_id")]

    def paused(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('paused','true','now') ON CONFLICT(key) DO UPDATE SET value='true'")


class StopTests(StopWorld):
    def test_a_stop_asks_the_service_once_and_the_next_poll_ends_the_step_which_the_gate_holds(self) -> None:
        policy_with_gate(self.controller, {"enabled": True, "block_at_severity": "high"})
        self.sent()
        outcome = self.stop(self.params(REASON))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual({"assessment_stop_asked": self.task_id, "position": 1, "run_status": "cancelled"}, outcome["result"])
        (stop,) = self.cancels()
        run_id = next(iter(self.server.runs))
        self.assertEqual(f"/api/v1/test-runs/{run_id}/cancel", stop["path"])
        self.assertEqual((b"", None, KEY), (stop["raw"], stop["body"], stop["headers"]["x-api-key"]))
        self.assertNotIn("idempotency-key", stop["headers"])
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names(), "the stop itself changes no step")
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("FAILED", "RUN_CANCELLED"), (last["event"], last["outcome_code"]))
        self.assertIn("ended without a result", assessment_runs.hold_reason(self.controller, self.task_id, REPOSITORY))
        self.assertEqual([], self.controller.integrate_ready(), "a stopped run cannot get a change past the gate")
        self.assertEqual("error", assessment_runs.runs_listing(self.controller, self.task_id)[0]["state"])

    def test_a_stop_of_a_run_the_poll_has_already_seen_works_and_a_poll_between_the_preview_and_the_stop_keeps_the_digest(self) -> None:
        self.sent()
        preview = self.digest()
        self.cycle()
        self.assertEqual("POLLED", self.event_names()[-1])
        self.cycle()
        self.assertEqual("SUCCEEDED", self.stop(digest=preview)["outcome"])
        self.assertEqual(1, len(self.cancels()))

    def test_a_retry_between_the_preview_and_the_stop_makes_the_digest_out_of_date_and_nothing_is_sent(self) -> None:
        self.server.polls_to_complete = 2
        self.server.final_status = "failed"
        self.sent()
        preview = self.digest()
        self.cycle(2)
        self.assertEqual(("FAILED", "RUN_FAILED"), (self.events()[-1]["event"], self.events()[-1]["outcome_code"]))
        assessment_runs.retry_step(self.controller, self.task_id, 0, actor="a")
        with self.assertRaises(IntentPreconditionFailed):
            self.stop(digest=preview)
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    def test_a_step_being_sent_again_after_a_failed_run_is_refused_and_the_old_run_id_is_never_sent(self) -> None:
        self.server.polls_to_complete = 2
        self.server.final_status = "failed"
        self.sent()
        old = next(iter(self.server.runs))
        self.cycle(2)
        assessment_runs.retry_step(self.controller, self.task_id, 0, actor="a")
        self.assertEqual("SUBMITTING", self.events()[-1]["event"])
        self.assertEqual(old, [row["ts_run_id"] for row in self.events() if row["ts_run_id"]][-1], "the earlier run's id is on record")
        outcome = self.stop()
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("still being sent", outcome["error"]["message"])
        self.assertIn("Nothing was sent", outcome["error"]["message"])
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    def test_an_ended_step_and_a_step_not_yet_started_are_refused_and_nothing_is_sent(self) -> None:
        self.receipt = self.verified_task()
        outcome = self.stop()
        self.assertIn("has not started", outcome["error"]["message"])
        self.cycle()
        self.server.polls_to_complete = 1
        self.server.final_status = "failed"
        self.cycle()
        self.assertEqual("FAILED", self.events()[-1]["event"])
        outcome = self.stop()
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("This step has ended", outcome["error"]["message"])
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    def test_a_second_stop_is_told_the_run_has_already_ended_in_plain_words(self) -> None:
        self.sent()
        self.assertEqual("SUCCEEDED", self.stop()["outcome"])
        again = self.stop()
        self.assertEqual("FAILED", again["outcome"])
        self.assertIn("the service says this run has already ended", again["error"]["message"])
        self.assertIn("collects its result at its next check", again["error"]["message"])
        self.assertIn("The step is unchanged", again["error"]["message"])
        self.assertNotIn("SECRET-LOOKING", json.dumps(again))
        self.assertEqual(2, len(self.cancels()))
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"] * 2, self.stop_rows())

    def test_an_answer_that_names_another_run_or_any_status_but_cancelled_is_unexpected_and_the_audit_row_says_which(self) -> None:
        cases = (({"id": "another-run"}, "RUN_ID_DIFFERS"), ({"status": "pending"}, "STATUS_NOT_CANCELLED"), ({"status": "running"}, "STATUS_NOT_CANCELLED"),
                 ({"status": "completed"}, "STATUS_NOT_CANCELLED"), ({"status": "failed"}, "STATUS_NOT_CANCELLED"), ({"id": "another-run", "status": "cancelled"}, "RUN_ID_DIFFERS"))
        for index, (answered, check) in enumerate(cases):
            with self.subTest(str(answered)):
                task = f"stop-answer-{index}"
                receipt = self.submit([self.STEP], task_id=task, path=f"answer{index}.txt")
                self.verified(receipt, path=f"answer{index}.txt")
                self.task_id = receipt["task_id"]
                self.cycle()
                self.server.cancel_answer = answered
                outcome = self.stop()
                self.assertEqual("FAILED", outcome["outcome"])
                self.assertIn("The assessment service did not stop the run: the service's answer was not what the controller expects", outcome["error"]["message"])
                self.assertNotIn("another-run", json.dumps(outcome))
                answers = [row for row in self.audit("ASSESSMENT_STOP_ANSWERED") if row["task_id"] == self.task_id]
                (details,) = [json.loads(row["details_json"]) for row in answers]
                self.assertEqual(("UNEXPECTED", None, check), (details["outcome"], details["run_status"], details["answer_check"]))
                self.assertNotIn("another-run", json.dumps(details))

    def test_an_answer_that_matches_leaves_no_check_on_the_row(self) -> None:
        self.sent()
        self.assertEqual("SUCCEEDED", self.stop()["outcome"])
        self.assertNotIn("answer_check", json.loads(self.audit("ASSESSMENT_STOP_ANSWERED")[0]["details_json"]))

    def test_a_replay_of_the_same_request_sends_once(self) -> None:
        self.sent()
        params, digest = self.params(), self.digest()
        first = self.stop(params, digest=digest, key="stop-once-0001")
        second = self.stop(params, digest=digest, key="stop-once-0001")
        self.assertEqual("SUCCEEDED", first["outcome"])
        self.assertEqual(first["result"], second["result"])
        self.assertEqual(1, len(self.cancels()))
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"], self.stop_rows())

    def test_two_audit_rows_in_order_the_first_before_the_send_and_neither_holds_an_address_a_key_or_service_text(self) -> None:
        self.sent()
        seen: list[list[str]] = []
        real = AssessmentClient.run_cancel

        def watching(client, run_id, **kwargs):
            seen.append(self.stop_rows())              # (what is on record at the moment the request is about to go out)
            return real(client, run_id, **kwargs)
        with patch.object(AssessmentClient, "run_cancel", watching):
            self.assertEqual("SUCCEEDED", self.stop(self.params(REASON))["outcome"])
        self.assertEqual([["ASSESSMENT_STOP_SENDING"]], seen)
        sending, answered = self.audit("ASSESSMENT_STOP_SENDING")[0], self.audit("ASSESSMENT_STOP_ANSWERED")[0]
        run_id = next(iter(self.server.runs))
        details = (json.loads(sending["details_json"]), json.loads(answered["details_json"]))
        self.assertEqual({"position": 0, "connection": "assess-one", "profile": "quick-scan", "target_id": fake.TARGET_ONE, "ts_run_id": run_id}, details[0])
        self.assertEqual({**details[0], "outcome": "OK", "run_status": "cancelled"}, details[1])
        self.assertEqual((self.principal.principal_id, REASON, self.principal.principal_id, REASON), (sending["actor"], sending["reason"], answered["actor"], answered["reason"]))
        text = json.dumps([dict(sending), dict(answered)], default=str)
        for secret in (KEY, "localhost", str(self.server.port), self.server.url(host="localhost"), "SECRET-LOOKING"):
            self.assertNotIn(secret, text)

    def test_a_service_failure_leaves_both_rows_and_a_refusal_with_the_service_words_and_no_service_text(self) -> None:
        self.sent()
        self.server.keys[KEY] = ["runs:read"]
        outcome = self.stop()
        self.assertEqual("FAILED", outcome["outcome"])
        message = outcome["error"]["message"]
        self.assertIn("The assessment service did not stop the run: authentication refused", message)
        self.assertIn("runs:write", message)
        self.assertIn("tester or an administrator", message)
        self.assertIn("The step is unchanged", message)
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"], self.stop_rows())
        self.assertEqual("AUTH_REFUSED", json.loads(self.audit("ASSESSMENT_STOP_ANSWERED")[0]["details_json"])["outcome"])
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())

    def test_a_service_that_cannot_be_reached_still_leaves_both_rows(self) -> None:
        self.sent()
        self.server.fault = "5xx"
        outcome = self.stop()
        self.assertIn("The run may still be going", outcome["error"]["message"])
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"], self.stop_rows())

    def test_a_connection_that_is_gone_is_refused_in_plain_words_and_sends_nothing(self) -> None:
        self.sent()
        self.set_connection_status("disabled")
        outcome = self.stop()
        self.assertIn("is missing, not enabled", outcome["error"]["message"])
        self.assertIn("Nothing was sent", outcome["error"]["message"])
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    def test_a_secret_in_the_reason_is_refused_without_being_repeated_and_sends_nothing(self) -> None:
        self.sent()
        outcome = self.stop(self.params("the token is sk-test-SEEDED-0123456789abcdef so stop it"))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("holds a secret", outcome["error"]["message"])
        self.assertNotIn("sk-test-SEEDED", json.dumps(outcome) + self.everything_text())
        self.assertEqual([], self.cancels())

    def test_execute_with_nothing_prepared_sends_nothing_and_is_refused(self) -> None:
        self.sent()
        spec = self.intents.specs["assessments.stop"]
        failures: list[Exception] = []

        def execute_on_another_thread() -> None:            # (what was prepared is kept per thread: a thread that prepared nothing has nothing)
            try:
                spec.execute(self.principal, self.task_id, self.params())
            except AssessmentRefused as exc:
                failures.append(exc)
        thread = threading.Thread(target=execute_on_another_thread)
        thread.start()
        thread.join()
        self.assertEqual(1, len(failures))
        self.assertIn("was not made, so nothing was sent", str(failures[0]))
        self.assertEqual([], self.cancels())
        with self.assertRaisesRegex(AssessmentRefused, "was not made, so nothing was sent"):
            spec.execute(self.principal, self.task_id, self.params())
        with self.assertRaisesRegex(AssessmentRefused, "not on the run you looked at"):      # (no reviewed facts on this thread: no run is bound, so nothing is sent)
            spec.prepare(self.principal, self.task_id, self.params())
            spec.execute(self.principal, self.task_id, self.params())
        self.assertEqual([], self.cancels())
        self.intents._local.checked_facts = spec.facts(self.task_id, self.params())      # (as the door leaves them after the digest check)
        spec.prepare(self.principal, self.task_id, self.params())            # (a stop that was prepared for another step is not this step's answer)
        self.assertEqual(1, len(self.cancels()))
        with self.assertRaisesRegex(AssessmentRefused, "was not made, so nothing was sent"):
            spec.execute(self.principal, self.task_id, self.params(position=2))
        self.assertEqual(1, len(self.cancels()), "execute sent nothing")

    def test_the_request_is_checked_before_anything_is_looked_at(self) -> None:
        from forgecommand.intents import IntentInvalid
        for params, words in (({"position": 0}, "number of the assessment step"), ({"position": 4}, "number of the assessment step"), ({"position": True}, "number of the assessment step"),
                              ({}, "number of the assessment step"), ({"position": 1, "reason": "x" * 301}, "at most 300"), ({"position": 1, "extra": 1}, "unsupported field")):
            with self.subTest(str(params)[:40]), self.assertRaisesRegex(IntentInvalid, words):
                self.intents.submit(self.principal, self.intents.new_envelope("assessments.stop", "T", params, precondition_digest="0" * 64))

    def test_the_intent_is_a_persons_at_the_edit_level_and_needs_a_digest(self) -> None:
        from forgecommand import request_authority
        spec = self.intents.specs["assessments.stop"]
        self.assertEqual(("project", "edit"), request_authority.INTENT_ACCESS["assessments.stop"])
        self.assertEqual(("task:review", True), (spec.scope, spec.human_only))
        self.assertIsNotNone(spec.prepare)


class PreconditionReadTests(StopWorld):
    """The digest the Work page reads (``GET /api/v1/intents/precondition?type=assessments.stop&target=T&position=N``) is the one ``submit`` computes for ``{position: N}``."""

    def setUp(self) -> None:
        super().setUp()
        self.sent()
        tokens = OperatorTokens(self.db)
        self.bearer = {"Authorization": "Bearer " + tokens.issue(principal_id="phone", kind="human", scopes=["read", "task:review"], expires_in_seconds=3600, actor="test-admin")["token"]}
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.intents, tokens=tokens)
        background = BackgroundServer(server, "test-api").start()
        self.addCleanup(background.stop)
        self.port = server.server_address[1]

    def read(self, query: str) -> tuple[int, dict]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", "/api/v1/intents/precondition?" + query, headers=self.bearer)
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()
        return response.status, body

    def test_the_read_with_the_position_gives_the_digest_submit_computes_and_without_it_another(self) -> None:
        status, with_position = self.read(f"type=assessments.stop&target={self.task_id}&position=1")
        self.assertEqual(200, status, with_position)
        self.assertEqual(self.digest(self.params()), with_position["precondition_digest"])
        status, without = self.read(f"type=assessments.stop&target={self.task_id}")
        self.assertEqual(200, status, without)
        self.assertNotEqual(without["precondition_digest"], with_position["precondition_digest"])
        done = self.stop(self.params(REASON), digest=with_position["precondition_digest"])
        self.assertEqual("SUCCEEDED", done["outcome"], done)

    def test_a_position_that_is_not_a_whole_number_or_is_on_another_intent_is_refused(self) -> None:
        for query in ("position=0", "position=x", "position=1.5", "position=01", "position=1000", "position=-1", "position=1&position=2"):
            with self.subTest(query):
                self.assertEqual(400, self.read(f"type=assessments.stop&target={self.task_id}&{query}")[0])
        for intent in ("task.cancel", "folder.restore"):
            with self.subTest(intent):
                status, body = self.read(f"type={intent}&target={self.task_id}&position=1")
                self.assertEqual(400, status)
                self.assertIn("Nothing was read.", body["message"])


class StoppableViewTests(StopWorld):
    """FC-37.15e2: the Work page's task view says which steps can be stopped, by the same rule the stop itself uses."""

    def stoppable(self) -> bool:
        return assessment_runs.task_view(self.controller, self.task_id)["steps"][0]["stoppable"]

    def test_a_step_is_stoppable_once_sent_and_while_polled_and_not_while_being_sent(self) -> None:
        self.receipt = self.verified_task()
        self.assertFalse(self.stoppable(), "a step that has not started")
        self.cycle()
        self.assertEqual("SUBMITTED", self.event_names()[-1])
        self.assertTrue(self.stoppable())
        self.clock.advance(31)
        self.cycle()
        self.assertEqual("POLLED", self.event_names()[-1])
        self.assertTrue(self.stoppable())

    def test_an_ended_step_is_not_stoppable_and_neither_is_one_sent_again_by_a_retry(self) -> None:
        self.server.polls_to_complete = 2
        self.server.final_status = "failed"
        self.sent()
        self.assertTrue(self.stoppable())
        self.cycle(2)
        self.assertEqual("FAILED", self.events()[-1]["event"])
        self.assertFalse(self.stoppable())
        assessment_runs.retry_step(self.controller, self.task_id, 0, actor="a")
        self.assertEqual("SUBMITTING", self.events()[-1]["event"])
        self.assertFalse(self.stoppable())


class StopCloudTests(StopWorld):
    """A stop after the project's cloud access is turned off, on the controller's own proof."""

    def setUp(self) -> None:
        super().setUp()
        self.addresses = {"localhost": ["127.0.0.1", "203.0.113.9"]}          # (a cloud-class address, though the connection goes to the stand-in service)
        self.context = ssl.create_default_context(cafile=certificates()["ca.pem"])
        self.cloud = CloudAccess(self.db, settings=self.store)
        self.server = fake.FakeTestSecurity(tls=True, polls_to_complete=99)
        self.addCleanup(self.server.stop)
        self.register_connection(url=self.server.url(host="localhost"), scope=[f"project:{REPOSITORY}"])
        self.settings_change(**{CONNECTIONS: "on"})
        self.cloud.grant([REPOSITORY], actor="Alex")
        self.seams = {"resolver": lambda host, port, timeout: list(self.addresses.get(host, ["127.0.0.1"])), "context": self.context}
        self.service = assessment_runs.AssessmentRunService(lambda: self.controller, poll_seconds=0.0, clock=self.clock, start_thread=lambda call: call(), client_seams=self.seams)
        self.intents.registry_intents.assessments.client_seams = self.seams

    def settings_change(self, **updates) -> None:
        self.store.change(updates, based_on=self.store.current().version, actor="Alex", reason="a test", may_remove_lock=True)

    def test_a_stop_after_the_projects_turn_off_goes_through_with_the_proof_and_sends_only_the_run_id(self) -> None:
        self.sent()
        self.cloud.revoke([REPOSITORY], actor="Alex")
        self.server.requests.clear()
        outcome = self.stop()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(["GET /api/v1/health", f"POST /api/v1/test-runs/{next(iter(self.server.runs))}/cancel"], self.server.paths())
        self.assertEqual([b"", b""], [item["raw"] for item in self.server.requests])
        self.cycle()
        self.assertEqual(("FAILED", "RUN_CANCELLED"), (self.events()[-1]["event"], self.events()[-1]["outcome_code"]))

    def test_a_re_pointed_address_is_refused_and_the_key_is_not_read(self) -> None:
        self.sent()
        self.cloud.revoke([REPOSITORY], actor="Alex")
        other = fake.FakeTestSecurity(tls=True)
        self.addCleanup(other.stop)
        self.register_connection(url=other.url(host="localhost"), scope=[f"project:{REPOSITORY}"])
        self.server.requests.clear()
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            outcome = self.stop()
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("the connection was changed", outcome["error"]["message"])
        self.assertIn("Nothing was sent", outcome["error"]["message"])
        self.assertEqual([], self.server.requests)
        self.assertEqual([], other.requests)
        self.assertEqual("CONNECTION_CHANGED", json.loads(self.audit("ASSESSMENT_STOP_ANSWERED")[0]["details_json"])["outcome"])

    def test_a_run_sent_as_local_that_now_resolves_as_cloud_is_refused_and_nothing_is_sent(self) -> None:
        self.addresses["localhost"] = ["127.0.0.1"]
        self.sent()
        sent = next(dict(item) for item in self.events() if item["event"] == "SUBMITTED")
        self.assertFalse(json.loads(sent["summary_json"])[assessment_runs.TO_CLOUD], "a local run holds a digest but no cloud mark")
        self.addresses["localhost"] = ["127.0.0.1", "203.0.113.9"]
        self.cloud.revoke([REPOSITORY], actor="Alex")
        self.server.requests.clear()
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            outcome = self.stop()
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("refused by the cloud policy", outcome["error"]["message"])
        self.assertEqual([], self.server.requests)

    def test_connections_turned_off_refuse_a_stop_even_with_the_proof(self) -> None:
        self.sent()
        self.settings_change(**{CONNECTIONS: "off"})
        self.server.requests.clear()
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            outcome = self.stop()
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertEqual([], self.server.requests)


class StopCommandTests(StopWorld):
    """``forgecommand assessments stop TASK STEP [--reason]``, confirmed like retry and waive."""

    def setUp(self) -> None:
        super().setUp()
        self.sent()

    def cli(self, *args: str, answers: list[str] | None = None, terminal: bool = False, json_output: bool = True) -> tuple[int, str, str]:
        out, err, asked = io.StringIO(), io.StringIO(), []

        def ask(question: str) -> str:
            asked.append(question)
            return (answers or [""]).pop(0)
        prefix = ["--root", str(self.controller.settings.root), *(["--json"] if json_output else [])]
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json" if json_output else "plain"}), patch("forgecommand.qualification_run._default_ask", ask), \
                patch("forgecommand.qualification_run.interactive_terminal", lambda: terminal), redirect_stdout(out), redirect_stderr(err):
            code = cli.main([*prefix, *args])
        self.asked = asked
        return code, out.getvalue(), err.getvalue()

    def test_the_plan_says_what_will_happen_and_changes_nothing(self) -> None:
        code, out, err = self.cli("assessments", "stop", self.task_id, "1", "--reason", REASON, "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn(f"Plan: Stop the run of step 1 of task {self.task_id}", out)
        self.assertIn("assess-one/quick-scan against", out)
        self.assertIn("No request body or project data is sent: the version check and the stop carry the run's id and the stored key", out)
        self.assertIn("shows as stopped at the controller's next check", out)
        self.assertIn("held until a person tries the step again or sets it aside", out)
        self.assertIn("Plan digest:", out)
        self.assertEqual([], self.cancels())

    def test_a_stop_confirmed_with_its_digest_asks_the_service_and_the_poll_then_ends_the_step(self) -> None:
        code, out, err = self.cli("assessments", "stop", self.task_id, "1", "--plan")
        self.assertEqual(4, code, out + err)
        digest = json.loads(out)["precondition_digest"]
        code, out, err = self.cli("assessments", "stop", self.task_id, "1", "--confirm", digest, json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Done. The assessment service was asked to stop the run", out)
        self.assertIn("The service says the run is canceled.", out)
        self.assertNotIn("run is cancelled", out)
        self.assertIn(f"forgecommand assessments runs --task {self.task_id}", out)
        self.assertEqual(1, len(self.cancels()))
        self.cycle()
        self.assertEqual("RUN_CANCELLED", self.events()[-1]["outcome_code"])

    def test_the_json_answer_keeps_the_services_own_status_value(self) -> None:
        code, out, err = self.cli("assessments", "stop", self.task_id, "1", "--plan")
        self.assertEqual(4, code, out + err)
        digest = json.loads(out)["precondition_digest"]
        code, out, err = self.cli("assessments", "stop", self.task_id, "1", "--confirm", digest)
        self.assertEqual(0, code, out + err)
        self.assertEqual("cancelled", json.loads(out)["result"]["run_status"])

    def test_in_a_terminal_it_asks_and_declining_sends_nothing(self) -> None:
        code, out, _err = self.cli("assessments", "stop", self.task_id, "1", answers=["n"], terminal=True)
        self.assertEqual(0, code)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual([], self.cancels())
        code, out, err = self.cli("assessments", "stop", self.task_id, "1", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        self.assertEqual(1, len(self.cancels()))

    def test_without_a_terminal_and_without_a_digest_it_is_refused_and_nothing_is_sent(self) -> None:
        code, out, _err = self.cli("assessments", "stop", self.task_id, "1", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("needs one, or a plan digest", out)
        self.assertEqual([], self.cancels())

    def test_a_refusal_is_in_plain_words(self) -> None:
        code, out, _err = self.cli("assessments", "stop", self.task_id, "9", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("number of the assessment step", out)
        self.assertEqual([], self.cancels())

    def test_a_digest_made_for_a_waiver_does_not_confirm_a_stop(self) -> None:
        code, out, _err = self.cli("assessments", "waive", self.task_id, "1", "--reason", "Reviewed the error; the scan does not matter here", "--plan")
        digest = json.loads(out)["precondition_digest"]
        code, out, _err = self.cli("assessments", "stop", self.task_id, "1", "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertEqual([], self.cancels())


if __name__ == "__main__":
    unittest.main()
