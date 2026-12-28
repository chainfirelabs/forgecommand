"""FC-27.2 (D-077, ECO-D-013): the controller runs a confirmed plan's assessment steps once the attempt is verified, and records what happened.

* **Verified first.**  Nothing is sent before the task's current attempt is VERIFIED.  Then each step is submitted (``SUBMITTING`` with the idempotency key, the request, ``SUBMITTED`` with the run id),
  polled (at most every 30 seconds), and its report read: the event row keeps the severity counts and the scanner identities (``image_digest`` included), and the report is kept as a private file that
  is checked again whenever it is read.
* **Restarts.**  A crash after ``SUBMITTING`` resubmits with the SAME key (the service replays the same run); a crash after ``SUBMITTED`` goes on polling that run; a run that never finishes ends as an
  ``ERROR`` (``TIMEOUT``); what cannot be resumed ends in plain words.
* **Failures** map to the client's closed set with fixed words; nothing a server said and no key is ever kept.
* **Untrusted.**  The ledgers are append-only, the summaries are evidence (never authority), a connection that was disabled ends the step, cloud access is judged for every request, and the key value is
  nowhere but in the request header.

Fakes only: a real throwaway controller root and database, the stand-in assessment service on 127.0.0.1 (``tests.fixtures.fake_testsecurity``) and a test that plays the worker.  Nothing here reaches a
live root, a real service or the network.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import ssl
import stat
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import assessment_client, assessment_runs
from forgecommand.assessment_runs import AssessmentRunService
from forgecommand.cloud_access import CloudAccess
from forgecommand.key_store import KeyStore
from forgecommand.settings_store import CONNECTIONS, LOCK
from tests import fast_fixtures
from tests.assessment_world import CONFIG, CONNECTION, PROFILE, REPOSITORY, AssessmentWorld
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import KEY, TARGET_ONE
from tests.oidc_world import certificates
from tests.test_mcp_probe import CaptureLogs


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RunWorld(AssessmentWorld, unittest.TestCase):
    def setUp(self) -> None:
        self.build_world()
        self.logs = CaptureLogs()
        logging.getLogger().addHandler(self.logs)
        self.addCleanup(logging.getLogger().removeHandler, self.logs)

    def verified_task(self, **options) -> dict:
        receipt = self.submit([self.STEP])
        self.verified(receipt)
        return receipt

    def everything_text(self) -> str:
        """Every table of the database, the evidence files and the logs, as one text (to look for a key value in)."""
        parts = []
        with closing(sqlite3.connect(self.settings.database)) as connection:
            parts.extend(connection.iterdump())
        root = assessment_runs.evidence_root(self.settings)
        if root.exists():
            parts.extend(path.read_text(encoding="utf-8") for path in root.rglob("*") if path.is_file())
        parts.extend(self.logs.text)
        return "\n".join(parts)


# ===================================================================================================== running
class RunningTests(RunWorld):
    def test_nothing_is_sent_before_the_attempt_is_verified_and_a_task_without_steps_sends_nothing_ever(self) -> None:
        receipt = self.submit([self.STEP])
        self.cycle(3)
        self.assertEqual([], self.events())
        self.assertEqual([], self.server.requests)
        self.assertEqual([], self.service.pending())
        self.verified(receipt)
        self.assertEqual([self.task_id], self.service.pending())
        # a task whose plan names no step: the phase finds nothing, whatever its state
        other = self.submit(None, task_id="no-steps", path="other.txt")
        self.verified(other, path="other.txt")
        self.assertNotIn(other["task_id"], self.service.pending())
        self.run_to_end()
        self.assertEqual([], self.events(other["task_id"]))
        self.assertEqual(1, len(self.server.runs), "only the task that named a step made a run")

    def test_a_verified_task_is_submitted_polled_completed_and_the_evidence_is_kept_and_verifies(self) -> None:
        receipt = self.submit([self.STEP])
        sha = self.verified(receipt)
        self.run_to_end()
        events = self.events()
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED", "COMPLETED"], [row["event"] for row in events])
        submitting, submitted, polled, completed = events
        self.assertEqual((None, None), (submitting["ts_run_id"], submitting["outcome_code"]))
        self.assertTrue(all(row["ts_run_id"] == submitted["ts_run_id"] for row in events[1:]))
        self.assertEqual({sha}, {row["candidate_sha"] for row in events})
        self.assertEqual({receipt["attempt_id"]}, {row["attempt_id"] for row in events})
        self.assertEqual({(0, CONNECTION, PROFILE, TARGET_ONE)}, {(row["position"], row["connection_id"], row["profile"], row["target_id"]) for row in events})
        # the request: the profile's configuration with the target the STEP named, and the key the events keep
        (run,) = self.server.runs.values()
        post = next(item for item in self.server.requests if item["method"] == "POST")
        self.assertEqual({"target_id": TARGET_ONE, **CONFIG}, post["body"])
        self.assertEqual(submitting["idempotency_key"], post["headers"]["idempotency-key"])
        self.assertEqual(1, len(self.server.runs))
        self.assertEqual(run["id"], submitted["ts_run_id"])
        # the summary: counts and scanner identities, never a finding's text
        summary = json.loads(completed["summary_json"])
        self.assertEqual({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0, "OTHER": 0}, summary["counts"])
        self.assertEqual([fake.IMAGE_DIGEST, fake.OTHER_DIGEST], [tool["image_digest"] for tool in summary["tools"]])
        self.assertEqual(["1.2.3", "0.9"], [tool["version"] for tool in summary["tools"]])
        self.assertEqual([None, "rules-2026-10"], [tool["ruleset_identity"] for tool in summary["tools"]])
        self.assertEqual("1.1", summary["report_schema"])
        self.assertLessEqual(len(completed["summary_json"].encode()), 16384)
        for forbidden in ("RAW-OUTPUT", '"severity"', '"id"'):
            self.assertNotIn(forbidden, completed["summary_json"])
        # the evidence file: private, inside the evidence folder, and checked against the digest every time it is read
        ok, why = assessment_runs.verify_evidence(self.settings, dict(completed))
        self.assertEqual((True, ""), (ok, why))
        path = Path(self.settings.runtime_dir) / completed["evidence_ref"]
        self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(path.parent.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(assessment_runs.evidence_root(self.settings).stat().st_mode))
        self.assertEqual(completed["report_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        document = json.loads(path.read_text())
        self.assertEqual((sha, receipt["attempt_id"], submitted["ts_run_id"], "1.1"), (document["candidate_sha"], document["attempt_id"], document["ts_run_id"], document["report"]["schema_version"]))
        self.assertNotIn("RAW-OUTPUT", path.read_text())
        # the audit trail says so in plain words, with ids and counts only
        audit = self.db.query("SELECT * FROM audit_events WHERE event_type='ASSESSMENT_STEP_COMPLETED'")
        self.assertEqual(1, len(audit))
        self.assertEqual(summary["counts"], json.loads(audit[0]["details_json"])["counts"])
        # nothing more is sent once the step has ended
        count = len(self.server.requests)
        self.cycle(3)
        self.assertEqual(count, len(self.server.requests))

    def test_the_idempotency_key_is_derived_from_the_attempt_the_position_and_the_configuration(self) -> None:
        step = {"connection_id": CONNECTION, "profile": PROFILE, "target_id": TARGET_ONE}
        key = assessment_runs.idempotency_key("attempt-1", 0, step, CONFIG)
        self.assertEqual(key, assessment_runs.idempotency_key("attempt-1", 0, step, CONFIG))
        others = {assessment_runs.idempotency_key("attempt-2", 0, step, CONFIG), assessment_runs.idempotency_key("attempt-1", 1, step, CONFIG),
                  assessment_runs.idempotency_key("attempt-1", 0, step, {"tool_configs": []}), assessment_runs.idempotency_key("attempt-1", 0, {**step, "target_id": "x"}, CONFIG),
                  assessment_runs.idempotency_key("attempt-1", 0, step, CONFIG, retry=1)}
        self.assertEqual(5, len(others))
        self.assertNotIn(key, others)
        self.assertRegex(key, r"^[\x21-\x7e]{1,255}$")

    def test_both_ledgers_are_append_only(self) -> None:
        self.verified_task()
        self.run_to_end()
        for sql in ("UPDATE assessment_run_events SET outcome_code='X'", "DELETE FROM assessment_run_events", "UPDATE task_assessment_steps SET profile='x'", "DELETE FROM task_assessment_steps"):
            with self.subTest(sql), self.assertRaisesRegex(Exception, "immutable ledger row"), self.db.transaction() as connection:
                connection.execute(sql)
        self.assertEqual(4, len(self.events()))

    def test_the_table_refuses_an_event_that_claims_more_than_it_holds(self) -> None:
        self.verified_task()
        row = {"task_id": self.task_id, "attempt_id": self.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]}
        insert = ("INSERT INTO assessment_run_events(task_id,attempt_id,candidate_sha,position,connection_id,profile,target_id,idempotency_key,event,ts_run_id,summary_json,report_sha256,evidence_ref,created_at) "
                  "VALUES(?,?,?,0,'c','p','t','k',?,?,'{}',?,?,'2026-10-22T09:00:00+00:00')")
        sha = "a" * 40
        bad = [("SUBMITTED", None, None, None), ("COMPLETED", "run-1", None, None), ("COMPLETED", "run-1", "b" * 64, None), ("UNKNOWN", None, None, None), ("COMPLETED", "run-1", "zz", "ref")]
        for event, run, digest, ref in bad:
            with self.subTest(event=event, run=run, digest=digest), self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:
                connection.execute(insert, (row["task_id"], row["attempt_id"], sha, event, run, digest, ref))
        with self.db.transaction() as connection:           # (and a well-formed one is accepted)
            connection.execute(insert, (row["task_id"], row["attempt_id"], sha, "COMPLETED", "run-1", "b" * 64, "assessment-evidence/x/y.json"))


# ===================================================================================================== polling, timeouts and failures
class PollingTests(RunWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service.poll_seconds = 30.0

    def test_a_run_is_read_at_most_once_every_thirty_seconds(self) -> None:
        self.verified_task()
        self.cycle()                                             # (submitted)
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())
        for _ in range(3):
            self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names(), "no read before the interval has passed")
        reads = lambda: len([item for item in self.server.requests if item["method"] == "GET" and "/test-runs/" in item["path"]])    # noqa: E731
        self.assertEqual(0, reads())
        self.clock.advance(29)
        self.cycle()
        self.assertEqual(0, reads())
        self.clock.advance(2)
        self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED"], self.event_names())
        self.cycle(2)
        self.assertEqual(1, reads())
        self.clock.advance(31)
        self.cycle()
        self.assertEqual("COMPLETED", self.event_names()[-1])

    def test_a_run_with_no_final_status_ends_as_a_timeout_error(self) -> None:
        self.server.polls_to_complete = 10 ** 6
        self.service = AssessmentRunService(lambda: self.controller, poll_seconds=30.0, timeout_seconds=900, clock=self.clock, start_thread=lambda call: call(),
                                            client_seams={"resolver": lambda host, port, timeout: ["127.0.0.1"]})
        self.controller._assessment_runs = self.service
        self.verified_task()
        for _ in range(5):
            self.cycle()
            self.clock.advance(31)
        self.assertEqual("POLLED", self.event_names()[-1])
        self.clock.advance(901)
        self.cycle()
        last = self.events()[-1]
        self.assertEqual(("ERROR", "TIMEOUT"), (last["event"], last["outcome_code"]))
        self.assertEqual(self.server.runs and next(iter(self.server.runs)), last["ts_run_id"], "the run id stays on record")
        count = len(self.server.requests)
        self.cycle(2)
        self.assertEqual(count, len(self.server.requests))
        self.assertIn("did not finish in the time allowed", assessment_runs._words_of("TIMEOUT"))

    def test_the_timeout_is_the_controllers_setting_and_defaults_to_six_hours(self) -> None:
        self.assertEqual(21_600, self.settings.assessment_run_timeout_seconds)
        self.assertEqual(21_600, AssessmentRunService(lambda: self.controller).timeout_seconds)
        self.assertEqual(900, AssessmentRunService(lambda: self.controller, timeout_seconds=900).timeout_seconds)
        from dataclasses import replace
        self.controller.settings = replace(self.controller.settings, assessment_run_timeout_seconds=1800)
        self.assertEqual(1800, AssessmentRunService(lambda: self.controller).timeout_seconds)


class FailureTests(RunWorld):
    def last(self) -> dict:
        return dict(self.events()[-1])

    def test_a_run_the_service_failed_is_FAILED_with_fixed_words_and_a_cancelled_one_too(self) -> None:  # noqa: N802 - the test name quotes a state or file name exactly as it is written
        for final, code in (("failed", "RUN_FAILED"), ("cancelled", "RUN_CANCELLED")):
            with self.subTest(final):
                self.server.final_status = final
                self.server.runs.clear()
                receipt = self.submit([self.STEP], task_id=f"fail-{final}", path=f"{final}.txt")
                self.verified(receipt, path=f"{final}.txt")
                self.run_to_end()
                row = [dict(item) for item in self.events(receipt["task_id"])][-1]
                self.assertEqual(("FAILED", code), (row["event"], row["outcome_code"]))
                self.assertEqual(assessment_runs.CONTROLLER_WORDS[code], assessment_runs._words_of(code))
                self.assertIsNone(row["report_sha256"])

    def test_each_refusal_ends_the_step_as_an_error_with_the_clients_code_and_nothing_a_server_said(self) -> None:
        cases = [("AUTH_REFUSED", lambda: self.server.keys.update({KEY: ["runs:read", "reports:read"]})), ("INVALID_CONFIG", lambda: setattr(self.server, "fault", "invalid_config")),
                 ("VERSION_UNSUPPORTED", lambda: setattr(self.server, "fault", "wrong_version"))]
        for index, (code, arrange) in enumerate(cases):
            with self.subTest(code):
                arrange()
                receipt = self.submit([self.STEP], task_id=f"refused-{index}", path=f"refused{index}.txt")
                self.verified(receipt, path=f"refused{index}.txt")
                self.run_to_end()
                row = [dict(item) for item in self.events(receipt["task_id"])][-1]
                self.assertEqual(("ERROR", code), (row["event"], row["outcome_code"]))
                self.assertEqual("{}", row["summary_json"])
                self.assertNotIn("SECRET-LOOKING", json.dumps(row))
                self.assertIn(code, assessment_client.CODES)
                self.server.fault = None
                self.server.keys[KEY] = list(fake.ALL_SCOPES)

    def test_a_step_on_an_archived_target_ends_as_target_archived_is_not_retried_by_itself_and_a_retry_after_a_restore_completes(self) -> None:
        """FC-27.3 (ECO-D-017): the service refuses a run on an archived target with a 409 of its own text; that is its own code, not ``CONFLICT``, and not worth asking again by itself."""
        self.server.version = "3.0.0"
        self.server.archive(TARGET_ONE)
        receipt = self.submit([self.STEP], task_id="archived", path="archived.txt")
        self.verified(receipt, path="archived.txt")
        self.run_to_end()
        rows = [dict(item) for item in self.events(receipt["task_id"])]
        self.assertEqual([("SUBMITTING", None), ("ERROR", "TARGET_ARCHIVED")], [(row["event"], row["outcome_code"]) for row in rows])
        self.assertEqual("{}", rows[-1]["summary_json"])
        self.assertNotIn("TARGET_ARCHIVED", assessment_runs.TRANSIENT)
        self.assertNotIn("Target is archived", json.dumps(rows))
        self.assertEqual(assessment_client.WORDS["TARGET_ARCHIVED"], assessment_runs._words_of("TARGET_ARCHIVED"))
        posts = [item for item in self.server.requests if item["method"] == "POST"]
        for _ in range(3):                                                                                       # (later rounds send nothing more)
            self.service._retry_after.clear()
            self.cycle()
        self.assertEqual(len(posts), len([item for item in self.server.requests if item["method"] == "POST"]))
        self.assertEqual({}, self.server.runs)
        self.server.restore(TARGET_ONE)
        assessment_runs.retry_step(self.controller, receipt["task_id"], 0, actor="local:uid:1000", reason="the target was restored")
        self.run_to_end()
        self.assertEqual(["SUBMITTING", "ERROR", "SUBMITTING", "SUBMITTED", "POLLED", "COMPLETED"], self.event_names(receipt["task_id"]))
        self.assertEqual(1, len(self.server.runs))

    def test_a_409_whose_body_is_too_slow_ends_the_step_as_conflict_and_is_not_asked_again(self) -> None:
        """FC-27.3 repair: an unreadable 409 body is ``CONFLICT``, not the transient ``TIMEOUT`` the step would retry by itself until its deadline."""
        self.server.version = "3.0.0"
        self.server.archive(TARGET_ONE)
        self.server.slow_error_status = 409
        receipt = self.submit([self.STEP], task_id="slow409", path="slow409.txt")
        self.verified(receipt, path="slow409.txt")
        with patch.object(assessment_client, "TOTAL_SECONDS", 1.5):
            self.run_to_end()
            for _ in range(3):
                self.service._retry_after.clear()
                self.cycle()
        rows = [dict(item) for item in self.events(receipt["task_id"])]
        self.assertEqual([("SUBMITTING", None), ("ERROR", "CONFLICT")], [(row["event"], row["outcome_code"]) for row in rows])
        self.assertEqual(1, len([item for item in self.server.requests if item["method"] == "POST"]))

    def test_an_idempotency_mismatch_still_ends_the_step_as_conflict_and_another_409_text_is_not_an_archived_target(self) -> None:
        self.server.conflict_body = b'{"detail": "Idempotency-Key reused with a different request."}'
        receipt = self.submit([self.STEP], task_id="mismatch", path="mismatch.txt")
        self.verified(receipt, path="mismatch.txt")
        self.run_to_end()
        row = [dict(item) for item in self.events(receipt["task_id"])][-1]
        self.assertEqual(("ERROR", "CONFLICT"), (row["event"], row["outcome_code"]))

    def test_a_report_the_controller_cannot_read_ends_the_step_as_an_error(self) -> None:
        self.server.fault = "bad_schema"                         # (the run itself goes well; only the report's schema version is one the controller does not read)
        receipt = self.submit([self.STEP], task_id="bad-report", path="bad.txt")
        self.verified(receipt, path="bad.txt")
        self.run_to_end()
        row = [dict(item) for item in self.events(receipt["task_id"])][-1]
        self.assertEqual(("ERROR", "VERSION_UNSUPPORTED"), (row["event"], row["outcome_code"]))
        self.assertIn("report schema not supported", assessment_client.REPORT_SCHEMA_WORDS)

    def test_a_service_that_cannot_be_reached_is_tried_again_and_the_same_key_is_used(self) -> None:
        self.server.fault = "5xx"
        self.verified_task()
        self.service.poll_seconds = 0.0
        self.cycle(2)
        self.assertEqual(["SUBMITTING"], self.event_names(), "an error status is not the end: the step waits for the service")
        key = self.events()[0]["idempotency_key"]
        self.server.fault = None
        for _ in range(3):
            self.service._retry_after.clear()
            self.cycle()
        self.run_to_end()
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED", "COMPLETED"], self.event_names())
        post = [item for item in self.server.requests if item["method"] == "POST" and item["headers"].get("idempotency-key")]
        self.assertEqual({key}, {item["headers"]["idempotency-key"] for item in post})

    def test_a_connection_that_was_disabled_or_removed_ends_the_step(self) -> None:
        self.verified_task()
        self.set_connection_status("disabled")
        self.cycle()
        row = self.last()
        self.assertEqual(("ERROR", "CONNECTION_UNAVAILABLE"), (row["event"], row["outcome_code"]))
        self.assertEqual([], self.server.requests, "nothing was sent")
        self.assertIn("missing, not enabled", assessment_runs._words_of("CONNECTION_UNAVAILABLE"))

    def test_a_profile_or_target_the_connection_no_longer_allows_ends_the_step(self) -> None:
        self.verified_task()
        self.register_connection(targets=[fake.TARGET_TWO])
        self.cycle()
        self.assertEqual("CONNECTION_UNAVAILABLE", self.last()["outcome_code"])

    def test_cloud_access_is_judged_for_every_request_and_nothing_is_sent_when_it_is_refused(self) -> None:
        self.service = AssessmentRunService(lambda: self.controller, poll_seconds=0.0, clock=self.clock, start_thread=lambda call: call(),
                                            client_seams={"resolver": lambda host, port, timeout: ["203.0.113.9"]})          # (a documentation address: not private, so a cloud target)
        self.controller._assessment_runs = self.service
        self.verified_task()
        self.cycle()
        row = self.last()
        self.assertEqual(("ERROR", "CLOUD_REFUSED"), (row["event"], row["outcome_code"]))
        self.assertEqual([], self.server.requests)

    def test_a_refused_address_class_is_refused_before_any_key_is_read(self) -> None:
        self.service = AssessmentRunService(lambda: self.controller, poll_seconds=0.0, clock=self.clock, start_thread=lambda call: call(),
                                            client_seams={"resolver": lambda host, port, timeout: ["169.254.169.254"]})
        self.controller._assessment_runs = self.service
        self.verified_task()
        self.cycle()
        self.assertEqual(("ERROR", "ADDRESS_REFUSED"), (self.last()["event"], self.last()["outcome_code"]))
        self.assertEqual([], self.server.requests)

    def test_the_key_value_is_nowhere_but_in_the_request_header(self) -> None:
        self.verified_task()
        self.run_to_end()
        self.server.keys[KEY] = ["targets:read"]
        receipt = self.submit([self.STEP], task_id="second", path="second.txt")
        self.verified(receipt, path="second.txt")
        self.run_to_end()
        self.assertEqual("AUTH_REFUSED", [dict(item) for item in self.events(receipt["task_id"])][-1]["outcome_code"])
        self.assertIn(KEY, [value for value in self.server.keys_seen() if value])
        text = self.everything_text()
        self.assertNotIn(KEY, text)
        self.assertNotIn(KEY.split("-")[2], text)
        self.assertEqual([], [line for line in self.logs.text if KEY in line])


# ===================================================================================================== a project turned off after a run was sent (FC-37.15d)
class SentToCloudTests(RunWorld):
    """A run proved to have been sent to a cloud service while the project's access was on is read after the project is turned off; nothing new is sent."""

    def setUp(self) -> None:
        super().setUp()
        self.addresses = {"localhost": ["127.0.0.1", "203.0.113.9"]}          # (a cloud-class address, though the connection goes to the stand-in service)
        self.context = ssl.create_default_context(cafile=certificates()["ca.pem"])
        self.cloud = CloudAccess(self.db, settings=self.store)
        self.server = self.cloud_server()
        self.project_scope = [f"project:{REPOSITORY}"]
        self.register_connection(url=self.server.url(host="localhost"), scope=self.project_scope)
        self.cloud_settings(**{CONNECTIONS: "on"})
        self.cloud.grant([REPOSITORY], actor="Alex")
        self.rebuild()

    def cloud_server(self) -> fake.FakeTestSecurity:
        server = fake.FakeTestSecurity(tls=True, severity_counts={"HIGH": 1, "LOW": 1})
        self.addCleanup(server.stop)
        return server

    def rebuild(self, **options) -> None:
        self.service = AssessmentRunService(lambda: self.controller, poll_seconds=0.0, clock=self.clock, start_thread=lambda call: call(),
                                            client_seams={"resolver": lambda host, port, timeout: list(self.addresses.get(host, ["127.0.0.1"])), "context": self.context}, **options)
        self.controller._assessment_runs = self.service

    def cloud_settings(self, **updates) -> None:
        self.store.change(updates, based_on=self.store.current().version, actor="Alex", reason="a test", may_remove_lock=True)

    def project_off(self) -> None:
        self.cloud.revoke([REPOSITORY], actor="Alex")

    def posts(self, server: fake.FakeTestSecurity | None = None) -> int:
        return len([item for item in (server or self.server).requests if item["method"] == "POST"])

    def reads(self, server: fake.FakeTestSecurity | None = None) -> int:
        return len([item for item in (server or self.server).requests if item["method"] == "GET" and "/test-runs/" in item["path"]])

    def sent_while_on(self) -> None:
        """A verified task with one step, sent while the project's access is on; then the project is turned off."""
        self.verified_task()
        self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())
        self.project_off()

    def test_a_run_sent_while_access_was_on_is_read_to_completion_after_the_project_is_turned_off(self) -> None:
        self.sent_while_on()
        self.run_to_end()
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED", "COMPLETED"], self.event_names())
        done = dict(self.events()[-1])
        self.assertEqual(("COMPLETED", "OK"), (done["event"], done["outcome_code"]))
        self.assertIsNotNone(done["evidence_ref"], "the result and its evidence are recorded")
        self.assertEqual(1, self.posts(), "one submission only")
        self.assertGreaterEqual(self.reads(), 3)
        reads = [item for item in self.server.requests if item["method"] == "GET" and "/test-runs/" in item["path"]]
        self.assertEqual([b""], sorted({item["raw"] for item in reads}), "a read sends no body")

    def test_the_sent_event_holds_a_digest_of_the_address_and_never_the_address(self) -> None:
        self.sent_while_on()
        self.run_to_end()
        digest = assessment_client.address_digest(self.server.url(host="localhost"))
        sent = next(dict(item) for item in self.events() if item["event"] == "SUBMITTED")
        self.assertEqual({assessment_runs.SERVICE_DIGEST: digest, assessment_runs.TO_CLOUD: True}, json.loads(sent["summary_json"]))
        everything = json.dumps([dict(item) for item in self.events()], default=str) + json.dumps(assessment_runs.runs_listing(self.controller, self.task_id))
        for address in ("localhost", str(self.server.port), self.server.url(host="localhost")):
            self.assertNotIn(address, everything)
        self.assertIn(digest, everything)

    def test_a_second_step_not_yet_sent_is_refused_and_nothing_is_posted_for_it(self) -> None:
        self.sent_while_on()
        earlier = self.task_id
        later = self.submit([self.STEP], task_id="second", path="second.txt")
        self.verified(later, path="second.txt")
        self.run_to_end()
        first = [dict(item) for item in self.events(earlier)]
        second = [dict(item) for item in self.events(later["task_id"])]
        self.assertEqual("COMPLETED", first[-1]["event"])
        self.assertEqual(["SUBMITTING", "ERROR"], [item["event"] for item in second])
        self.assertEqual("CLOUD_REFUSED", second[-1]["outcome_code"])
        self.assertEqual(1, self.posts(), "the second step was never posted")

    def test_connections_turned_off_keep_the_step_running_and_turned_on_again_it_completes(self) -> None:
        self.sent_while_on()
        self.cloud_settings(**{CONNECTIONS: "off"})
        count = len(self.server.requests)
        self.cycle(4)
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names(), "refused reads are not an end")
        self.assertEqual(count, len(self.server.requests), "nothing was sent while connections were off")
        self.cloud_settings(**{CONNECTIONS: "on"})
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1])

    def test_the_lock_keeps_the_step_running_and_sends_nothing(self) -> None:
        self.sent_while_on()
        self.cloud_settings(**{CONNECTIONS: "off"})
        self.cloud_settings(**{LOCK: True})
        count = len(self.server.requests)
        self.cycle(4)
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())
        self.assertEqual(count, len(self.server.requests))

    def test_connections_turned_off_between_the_status_and_the_report_keep_the_step_running(self) -> None:
        self.server.polls_to_complete = 1                      # (the first read already says completed, so the report is asked for in the same round)
        self.sent_while_on()
        self.server.before_answer = lambda count: self.cloud_settings(**{CONNECTIONS: "off"}) if self.server.requests[-1]["path"].endswith(("/test-runs/" + next(iter(self.server.runs)))) else None
        self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names(), "the refused report is not an end")
        self.assertEqual(1, self.reads(), "the report was not asked for")
        self.server.before_answer = None
        self.cloud_settings(**{CONNECTIONS: "on"})
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1])

    def test_a_run_that_stays_refused_until_the_deadline_ends_as_a_timeout(self) -> None:
        self.rebuild(timeout_seconds=900)
        self.sent_while_on()
        self.cloud_settings(**{CONNECTIONS: "off"})
        self.cycle(2)
        self.assertEqual("SUBMITTED", self.event_names()[-1])
        self.clock.advance(901)
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "TIMEOUT"), (last["event"], last["outcome_code"]))

    def test_a_run_with_no_digest_on_record_is_refused_as_before(self) -> None:
        with patch.object(assessment_runs, "submission_record", return_value={}):
            self.sent_while_on()
        count = len(self.server.requests)
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "CLOUD_REFUSED"), (last["event"], last["outcome_code"]))
        self.assertEqual(count, len(self.server.requests))

    def test_a_run_sent_to_a_local_address_holds_a_digest_but_no_cloud_mark_and_is_refused_if_the_service_now_resolves_as_cloud(self) -> None:
        self.addresses["localhost"] = ["127.0.0.1"]
        self.verified_task()
        self.cycle()
        sent = next(dict(item) for item in self.events() if item["event"] == "SUBMITTED")
        self.assertEqual({assessment_runs.SERVICE_DIGEST: assessment_client.address_digest(self.server.url(host="localhost")), assessment_runs.TO_CLOUD: False}, json.loads(sent["summary_json"]))
        self.addresses["localhost"] = ["127.0.0.1", "203.0.113.9"]
        self.project_off()
        count = len(self.server.requests)
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "CLOUD_REFUSED"), (last["event"], last["outcome_code"]))
        self.assertEqual(count, len(self.server.requests))

    def test_a_connection_pointed_elsewhere_under_the_same_id_ends_the_step_and_the_key_is_not_read(self) -> None:
        self.sent_while_on()
        elsewhere = self.cloud_server()
        self.register_connection(url=elsewhere.url(host="localhost"), scope=self.project_scope)
        count = len(self.server.requests)
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")) as resolve:
            self.cycle()
        self.assertFalse(resolve.called)
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "CONNECTION_CHANGED"), (last["event"], last["outcome_code"]))
        self.assertEqual([], elsewhere.requests, "nothing reached the new address")
        self.assertEqual(count, len(self.server.requests))

    def test_a_project_still_on_is_read_as_before(self) -> None:
        self.verified_task()
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1])

    # ---- FC-37.15r1: the project's decision on submit, and the proof of where a run was sent
    def test_a_deployment_wide_connection_does_not_carry_a_project_that_is_local_only_and_nothing_at_all_is_sent(self) -> None:
        self.register_connection(url=self.server.url(host="localhost"), scope="deployment")
        self.project_off()
        self.verified_task()
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "CLOUD_REFUSED"), (last["event"], last["outcome_code"]))
        self.assertEqual(["SUBMITTING", "ERROR"], self.event_names())
        self.assertEqual([], self.server.requests, "not even the version read")

    def test_a_deployment_wide_connection_submits_for_a_project_that_is_on(self) -> None:
        self.register_connection(url=self.server.url(host="localhost"), scope="deployment")
        self.verified_task()
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1])
        self.assertEqual(1, self.posts())

    def test_a_cloud_connection_pointed_at_another_cloud_service_with_the_project_still_on_ends_the_step_and_sends_nothing(self) -> None:
        self.verified_task()
        self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())
        elsewhere = self.cloud_server()
        self.register_connection(url=elsewhere.url(host="localhost"), scope=self.project_scope)
        count = len(self.server.requests)
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
            self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "CONNECTION_CHANGED"), (last["event"], last["outcome_code"]))
        self.assertEqual(([], count), (elsewhere.requests, len(self.server.requests)))
        audit = self.db.query("SELECT reason FROM audit_events WHERE event_type='ASSESSMENT_STEP_ENDED' ORDER BY audit_id DESC")[0]["reason"]
        self.assertIn("the connection was changed", audit)

    def test_the_same_host_on_another_port_or_with_another_path_ends_the_step_and_sends_nothing(self) -> None:
        for label, change in (("port", lambda url, port: url.replace(f":{port}", f":{port + 1}")), ("path", lambda url, port: url.replace("/api", "/other/api"))):
            with self.subTest(label):
                receipt = self.submit([self.STEP], task_id=f"task-{label}", path=f"{label}.txt")
                task = receipt["task_id"]
                self.verified(receipt, path=f"{label}.txt")
                self.cycle()
                self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names(task))
                self.register_connection(url=change(self.server.url(host="localhost"), self.server.port), scope=self.project_scope)
                count = len(self.server.requests)
                self.cycle()
                last = dict(self.events(task)[-1])
                self.assertEqual(("ERROR", "CONNECTION_CHANGED"), (last["event"], last["outcome_code"]))
                self.assertEqual(count, len(self.server.requests))
                self.register_connection(url=self.server.url(host="localhost"), scope=self.project_scope)

    def test_a_run_whose_record_holds_only_the_old_digest_is_read_while_that_digest_matches_and_refused_when_it_does_not(self) -> None:
        old = lambda entry, cloud: {assessment_runs.CLOUD_PROOF: hashlib.sha256(entry["url"].rstrip("/").encode("utf-8")).hexdigest()}          # noqa: E731 - what FC-37.15d wrote
        with patch.object(assessment_runs, "submission_record", old):
            self.sent_while_on()
        sent = next(dict(item) for item in self.events() if item["event"] == "SUBMITTED")
        self.assertEqual([assessment_runs.CLOUD_PROOF], list(json.loads(sent["summary_json"])))
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1], "the project was off and the old digest still matched")

    def test_an_old_digest_that_no_longer_matches_ends_the_step_with_nothing_sent(self) -> None:
        with patch.object(assessment_runs, "submission_record", lambda entry, cloud: {assessment_runs.CLOUD_PROOF: "0" * 64}):
            self.sent_while_on()
        count = len(self.server.requests)
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "CONNECTION_CHANGED"), (last["event"], last["outcome_code"]))
        self.assertEqual(count, len(self.server.requests))

    def test_a_run_with_no_digest_at_all_is_read_under_the_projects_own_decision_while_it_is_on(self) -> None:
        with patch.object(assessment_runs, "submission_record", return_value={}):
            self.verified_task()
            self.cycle()
        self.assertEqual("{}", dict(self.events()[1])["summary_json"])
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1])

    def test_the_proof_is_a_cloud_proof_only_for_a_run_with_a_record_and_none_otherwise(self) -> None:
        entry = {"url": "https://Service.Example.test:443/api/"}
        digest = assessment_client.address_digest(entry["url"])
        legacy = hashlib.sha256(entry["url"].rstrip("/").encode("utf-8")).hexdigest()

        def history(summary: str) -> list[dict]:
            return [{"event": "SUBMITTED", "ts_run_id": "run-1", "summary_json": summary}]
        made = assessment_runs.submitted_to_cloud(history(json.dumps({assessment_runs.SERVICE_DIGEST: digest, assessment_runs.TO_CLOUD: True})), "run-1", entry)
        self.assertIsInstance(made, assessment_client.CloudProof)
        self.assertEqual((digest, True), (made.address, made.cloud))
        local = assessment_runs.submitted_to_cloud(history(json.dumps({assessment_runs.SERVICE_DIGEST: digest, assessment_runs.TO_CLOUD: False})), "run-1", entry)
        self.assertEqual((digest, False), (local.address, local.cloud))
        matching = assessment_runs.submitted_to_cloud(history(json.dumps({assessment_runs.CLOUD_PROOF: legacy})), "run-1", entry)
        self.assertEqual((digest, True), (matching.address, matching.cloud))
        other = assessment_runs.submitted_to_cloud(history(json.dumps({assessment_runs.CLOUD_PROOF: "f" * 64})), "run-1", entry)
        self.assertNotEqual(digest, other.address)
        broken = assessment_runs.submitted_to_cloud(history(json.dumps({assessment_runs.SERVICE_DIGEST: 5})), "run-1", entry)
        self.assertNotEqual(digest, broken.address)
        for none in ("{}", "not json", "[]"):
            self.assertIsNone(assessment_runs.submitted_to_cloud(history(none), "run-1", entry), none)
        self.assertIsNone(assessment_runs.submitted_to_cloud(history("{}"), "another-run", entry))
        self.assertIsNone(assessment_runs.submitted_to_cloud([], "run-1", entry))


class DeadlineTests(RunWorld):
    """FC-37.15r1: a read starts only with a whole call (30 seconds) left before the run's deadline; the deadline itself counts as expired."""

    TIMEOUT = 900

    def setUp(self) -> None:
        super().setUp()
        self.server.polls_to_complete = 99
        self.service = AssessmentRunService(lambda: self.controller, poll_seconds=0.0, clock=self.clock, start_thread=lambda call: call(),
                                            client_seams={"resolver": lambda host, port, timeout: ["127.0.0.1"]}, timeout_seconds=self.TIMEOUT)
        self.controller._assessment_runs = self.service

    def sent(self) -> None:
        self.verified_task()
        self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())

    def test_a_read_with_exactly_one_call_left_is_made(self) -> None:
        self.sent()
        self.clock.advance(self.TIMEOUT - assessment_client.TOTAL_SECONDS)
        before = len(self.server.requests)
        self.cycle()
        self.assertEqual("POLLED", self.event_names()[-1])
        self.assertGreater(len(self.server.requests), before)

    def test_a_read_with_one_second_less_than_a_call_left_is_not_made_and_the_step_times_out(self) -> None:
        self.sent()
        self.clock.advance(self.TIMEOUT - assessment_client.TOTAL_SECONDS + 1)
        before = len(self.server.requests)
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "TIMEOUT"), (last["event"], last["outcome_code"]))
        self.assertEqual(before, len(self.server.requests))

    def test_a_report_read_is_not_started_when_less_than_a_call_is_left_after_the_status_read(self) -> None:
        self.server.polls_to_complete = 1
        self.sent()
        self.clock.advance(self.TIMEOUT - assessment_client.TOTAL_SECONDS)
        self.server.before_answer = lambda count: self.clock.advance(1) if not self.server.requests[-1]["path"].endswith("health") else None
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "TIMEOUT"), (last["event"], last["outcome_code"]))
        self.assertEqual([], [item for item in self.server.requests if "/report" in item["path"]])

    def test_the_deadline_itself_is_expired_and_one_second_before_it_a_step_still_being_sent_is_tried(self) -> None:
        self.server.fault = "5xx"
        self.verified_task()
        self.cycle()
        self.assertEqual(["SUBMITTING"], self.event_names(), "the request failed and will be repeated")
        self.clock.advance(self.TIMEOUT - 1)
        before = len(self.server.requests)
        self.cycle()
        self.assertEqual(["SUBMITTING"], self.event_names())
        self.assertGreater(len(self.server.requests), before, "one second before the deadline the request is repeated")
        self.clock.advance(1)
        before = len(self.server.requests)
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "TIMEOUT"), (last["event"], last["outcome_code"]), "at exactly the deadline it has expired")
        self.assertEqual(before, len(self.server.requests))


# ===================================================================================================== restarts
class RestartTests(RunWorld):
    def restarted(self, **options) -> AssessmentRunService:
        """A new service object: all that survives a restart is the database."""
        service = AssessmentRunService(lambda: self.controller, poll_seconds=0.0, clock=self.clock, start_thread=lambda call: call(),
                                       client_seams={"resolver": lambda host, port, timeout: ["127.0.0.1"]}, **options)
        self.controller._assessment_runs = self.service = service
        return service

    def test_a_crash_after_SUBMITTING_resubmits_with_the_same_key_and_the_service_replays_the_same_run(self) -> None:  # noqa: N802 - the test name quotes a state or file name exactly as it is written
        self.verified_task()
        original = self.service
        sent: list[str] = []
        real = assessment_client.AssessmentClient.submit_run

        def lost_answer(client, target_id, config, *, idempotency_key, **kwargs):
            sent.append(idempotency_key)
            answer = real(client, target_id, config, idempotency_key=idempotency_key, **kwargs)        # (the service got it and made the run ...)
            raise SystemExit("the controller stopped before it could write SUBMITTED")        # (... and the controller died before the run id was written)
        from unittest.mock import patch
        with patch.object(assessment_client.AssessmentClient, "submit_run", lost_answer), self.assertRaises(SystemExit):
            original.advance_task(self.task_id)
        self.assertEqual(["SUBMITTING"], self.event_names())
        self.assertEqual(1, len(self.server.runs))
        first_run = next(iter(self.server.runs))
        service = self.restarted()
        report = self.controller.assessment_runs().recover()
        self.assertEqual({"resubmit": [f"{self.task_id}:0"], "resume": [], "ended": []}, report)
        self.run_to_end()
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED", "COMPLETED"], self.event_names())
        self.assertEqual(first_run, self.events()[1]["ts_run_id"], "the replayed answer is the same run")
        self.assertEqual(1, len(self.server.runs), "no second run was made")
        posts = [item["headers"]["idempotency-key"] for item in self.server.requests if item["method"] == "POST"]
        self.assertEqual(2, len(posts))
        self.assertEqual(1, len(set(posts)), "the resubmission used the same key")
        self.assertEqual(sent[0], posts[1])
        self.assertIs(service, self.controller.assessment_runs())

    def test_a_crash_after_SUBMITTED_goes_on_polling_the_same_run(self) -> None:  # noqa: N802 - the test name quotes a state or file name exactly as it is written
        self.verified_task()
        self.cycle()                                              # (submitted)
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())
        run_id = self.events()[1]["ts_run_id"]
        self.restarted()
        report = self.controller.assessment_runs().recover()
        self.assertEqual({"resubmit": [], "resume": [f"{self.task_id}:0"], "ended": []}, report)
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1])
        self.assertEqual({run_id}, {row["ts_run_id"] for row in self.events() if row["ts_run_id"]})
        self.assertEqual(1, len([item for item in self.server.requests if item["method"] == "POST"]))

    def test_recover_is_part_of_the_controllers_recovery_and_reports_what_it_settled(self) -> None:
        self.verified_task()
        self.cycle()
        result = self.controller.recover()
        self.assertEqual({"resubmit": [], "resume": [f"{self.task_id}:0"], "ended": []}, result["assessments_settled"])

    def test_a_submission_older_than_the_service_keeps_keys_ends_as_an_error_in_plain_words(self) -> None:
        self.verified_task()
        original = self.service
        from unittest.mock import patch
        with patch.object(assessment_client.AssessmentClient, "submit_run", side_effect=SystemExit("stopped")), self.assertRaises(SystemExit):
            original.advance_task(self.task_id)
        self.assertEqual(["SUBMITTING"], self.event_names())
        self.clock.advance(25 * 3600)
        self.restarted(timeout_seconds=48 * 3600)
        report = self.controller.assessment_runs().recover()
        self.assertEqual([f"{self.task_id}:0"], report["ended"])
        row = dict(self.events()[-1])
        self.assertEqual(("ERROR", "RETENTION_EXPIRED"), (row["event"], row["outcome_code"]))
        self.assertEqual([], self.server.requests, "an old request is never repeated")
        self.assertIn("no longer keeps it for a safe repeat", assessment_runs._words_of("RETENTION_EXPIRED"))

    def test_steps_of_an_attempt_the_task_has_left_end_as_superseded(self) -> None:
        receipt = self.verified_task()
        self.cycle()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES('attempt-next',?,2,'dispatch-next',?,'/nowhere','{}','v','p','1','CREATED')", (self.task_id, "0" * 40))
            connection.execute("UPDATE tasks SET current_attempt=2 WHERE task_id=?", (self.task_id,))
        report = self.controller.assessment_runs().recover()
        self.assertEqual([f"{self.task_id}:0"], report["ended"])
        self.assertEqual(("ERROR", "SUPERSEDED"), (self.events()[-1]["event"], self.events()[-1]["outcome_code"]))
        self.assertEqual({receipt["attempt_id"]}, {row["attempt_id"] for row in self.events()})



class ShutdownTests(RunWorld):
    """MAINT-THREADS-STOP: serve() stops the service at shutdown.  A pass told to stop there ends before its next step; every event is one transaction, so the steps are left as a crash leaves them,
    and the next controller carries them to the same end."""

    def own_threads(self) -> AssessmentRunService:
        """The service as serve() runs it: its own named threads."""
        self.service = AssessmentRunService(lambda: self.controller, poll_seconds=0.0, clock=self.clock, client_seams={"resolver": lambda host, port, timeout: ["127.0.0.1"]})
        return self.service

    def restarted_to_end(self) -> tuple:
        RestartTests.restarted(self)
        report = self.controller.assessment_runs().recover()
        self.run_to_end()
        runs = {row["ts_run_id"] for row in self.events() if row["ts_run_id"]}
        settled = {kind: [item.replace(self.task_id, "<task>") for item in items] for kind, items in report.items()}      # (each world has its own task id)
        return settled, self.event_names(), len(runs), len([item for item in self.server.requests if item["method"] == "POST"])

    def test_a_pass_stopped_at_shutdown_is_left_as_a_crash_leaves_it_and_the_next_controller_ends_it_the_same_way(self) -> None:
        import threading
        self.verified_task()
        service = self.own_threads()
        in_flight = threading.Event()
        real = assessment_client.AssessmentClient.submit_run

        def held_answer(client, target_id, config, *, idempotency_key, **kwargs):
            answer = real(client, target_id, config, idempotency_key=idempotency_key, **kwargs)
            in_flight.set()
            service._shutdown.wait(10)                  # (the request is under way when the shutdown comes)
            return answer
        with patch.object(assessment_client.AssessmentClient, "submit_run", held_answer):
            self.assertEqual(1, service.run_pending())
            self.assertTrue(in_flight.wait(10), "the pass never reached the service, so the test proved nothing")
            self.assertEqual([], service.stop(timeout=3.0))
        self.assertFalse([thread for thread in threading.enumerate() if thread.name == "assessment-runs"], "stop() returned while the pass was running")
        self.assertEqual(0, service.run_pending(), "nothing is started after stop()")
        left = self.event_names()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], left, "the event under way was written whole; nothing after it")
        shutdown_end = self.restarted_to_end()
        # the crash path, in a fresh world: the controller died with the step at the same event
        self.build_world()
        self.verified_task()
        self.cycle()
        self.assertEqual(left, self.event_names())
        crash_end = self.restarted_to_end()
        self.assertEqual(crash_end, shutdown_end)
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED", "COMPLETED"], shutdown_end[1])
        self.assertEqual((1, 1), shutdown_end[2:], "one run, one request: nothing was sent twice")

    def test_a_pass_that_finds_the_service_stopped_writes_nothing(self) -> None:
        self.verified_task()
        self.assertEqual([], self.service.stop())
        self.service.advance_task(self.task_id)
        self.assertEqual([], self.event_names())
        self.assertEqual([], self.server.requests)
        RestartTests.restarted(self)
        self.run_to_end()
        self.assertEqual("COMPLETED", self.event_names()[-1], "the next controller runs the step from the start")

    def test_stop_waits_for_a_pass_thread_recorded_but_not_yet_started(self) -> None:
        """The pass thread is started under the lock that records it, so a stop() in between waits for the start and joins a started thread."""
        from tests.test_job_callbacks import stop_between_record_and_start
        service = AssessmentRunService(lambda: None)
        with patch.object(service, "pending", return_value=["task-1"]), patch.object(service, "advance_task", return_value=None):
            late = stop_between_record_and_start(self, lambda: self.assertEqual(1, service.run_pending()), service.stop, service, "_lock", "assessment-runs")
        self.assertEqual([], late)
        self.assertEqual(0, service.run_pending())


# ===================================================================================================== a person's views
class ViewTests(RunWorld):
    def test_the_steps_are_listed_with_their_state_counts_and_a_short_digest_and_no_finding_text_address_or_key(self) -> None:
        receipt = self.submit([self.STEP, {**self.STEP, "profile": "deep-scan"}])
        self.assertEqual([{"position": 0, "state": "pending"}, {"position": 1, "state": "pending"}],
                         [{key: step[key] for key in ("position", "state")} for step in assessment_runs.runs_listing(self.controller, self.task_id)])
        self.verified(receipt)
        self.cycle()
        self.assertEqual(["running", "running"], [step["state"] for step in assessment_runs.runs_listing(self.controller, self.task_id)])
        self.run_to_end()
        steps = assessment_runs.runs_listing(self.controller, self.task_id)
        self.assertEqual(["findings", "findings"], [step["state"] for step in steps], "high findings with the gate off are shown, and hold nothing")
        self.assertEqual(12, len(steps[0]["report"]))
        self.assertEqual(1, steps[0]["counts"]["HIGH"])
        text = json.dumps(steps)
        for secret in (KEY, self.server.url(), "localhost", "RAW-OUTPUT", "\"severity\": \"HIGH\""):
            self.assertNotIn(secret, text)
        view = assessment_runs.task_view(self.controller, self.task_id)
        self.assertEqual({"enabled": False, "block_at_severity": "high"}, view["gate"])
        self.assertEqual({"position", "connection", "profile", "target", "state", "words", "counts", "stoppable"}, set(view["steps"][0]))
        self.assertEqual({"steps": []}, assessment_runs.task_view(self.controller, "no-such-task"))

    def test_the_step_disclosure_and_the_request_card_show_each_steps_state(self) -> None:
        from forgecommand import capability_views
        receipt = self.submit([self.STEP])
        self.verified(receipt)
        self.run_to_end()
        shown = capability_views.task_capabilities(self.db, self.task_id)
        self.assertEqual("findings", shown["assessments"]["steps"][0]["state"])
        self.assertEqual({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0, "OTHER": 0}, shown["assessments"]["steps"][0]["counts"])
        self.assertNotIn(KEY, json.dumps(shown))
        plain = self.submit(None, task_id="plain", path="plain.txt")
        self.assertNotIn("assessments", capability_views.task_capabilities(self.db, plain["task_id"]), "a task without steps is shown exactly as before")

    def test_the_command_line_lists_the_steps_in_words(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch
        from forgecommand import cli
        receipt = self.submit([self.STEP])
        self.verified(receipt)
        self.run_to_end()
        for json_output in (True, False):
            out, err = io.StringIO(), io.StringIO()
            with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json" if json_output else "plain"}), redirect_stdout(out), redirect_stderr(err):
                code = cli.main(["--root", str(self.controller.settings.root), *(["--json"] if json_output else []), "assessments", "runs", "--task", self.task_id])
            self.assertEqual(0, code, out.getvalue() + err.getvalue())
            if json_output:
                shown = json.loads(out.getvalue())
                self.assertEqual((1, "findings"), (shown["count"], shown["steps"][0]["state"]))
            else:
                self.assertIn("1 assessment step:", out.getvalue())
                self.assertIn(f"step 1: {CONNECTION}/{PROFILE} on {TARGET_ONE} is findings", out.getvalue())
                self.assertIn("high 1, low 1", out.getvalue())
                self.assertNotIn(KEY, out.getvalue())


class EvidenceReadTests(RunWorld):
    def test_the_listing_checks_the_evidence_file_every_time_and_says_so_when_it_does_not_verify(self) -> None:
        self.verified_task()
        self.run_to_end()
        (step,) = assessment_runs.runs_listing(self.controller, self.task_id)
        self.assertTrue(step["evidence_verifies"])
        self.assertNotIn("evidence_problem", step)
        row = dict(self.events()[-1])
        path = Path(self.settings.runtime_dir) / row["evidence_ref"]
        path.write_bytes(path.read_bytes() + b" ")
        (step,) = assessment_runs.runs_listing(self.controller, self.task_id)
        self.assertFalse(step["evidence_verifies"])
        self.assertIn("the evidence file does not verify", step["evidence_problem"])
        path.unlink()
        (step,) = assessment_runs.runs_listing(self.controller, self.task_id)
        self.assertIn("missing", step["evidence_problem"])

    def test_the_command_line_says_it_in_words(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch
        from forgecommand import cli
        self.verified_task()
        self.run_to_end()
        path = Path(self.settings.runtime_dir) / self.events()[-1]["evidence_ref"]
        path.write_bytes(b"changed")
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.controller.settings.root), "assessments", "runs", "--task", self.task_id])
        self.assertEqual(0, code, out.getvalue() + err.getvalue())
        self.assertIn("the evidence file does not verify", out.getvalue())


class PauseRaceTests(RunWorld):
    def test_a_pause_that_arrives_mid_step_stops_any_new_request(self) -> None:
        from unittest.mock import patch
        self.verified_task()
        calls = iter([False, True, True, True])         # (not halted when the cycle starts, halted by the time the step is about to send)
        with patch.object(assessment_runs, "halted", lambda controller: next(calls, True)):
            self.service.advance_task(self.task_id)
        self.assertEqual([], self.server.requests)
        self.assertEqual(["SUBMITTING"], self.event_names(), "at most the request is written down (it is sent later with the same key)")


# ===================================================================================================== removing a connection
class ReferrerTests(RunWorld):
    def test_a_connection_that_unfinished_work_names_cannot_be_removed_until_the_work_has_ended(self) -> None:
        from forgecommand.settings_store import ASSESSMENTS, SettingsError
        self.submit([self.STEP])
        record = self.store.current()
        with self.assertRaisesRegex(SettingsError, "still referred to.*unfinished task .* has an assessment step that names it"):
            self.store.change({ASSESSMENTS: []}, based_on=record.version, actor="Alex", reason="remove it", may_remove_lock=False)
        self.assertEqual(1, len(self.store.current().assessment_connections))
        self.assertEqual([f"the unfinished task {self.task_id} has an assessment step that names it"], assessment_runs.referrers_of(self.db, CONNECTION))
        for state in ("ACCEPTED", "FAILED", "CANCELED", "READY_FOR_MANUAL_PUBLICATION"):
            with self.db.transaction() as connection:
                connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, self.task_id))
            self.assertEqual([], assessment_runs.referrers_of(self.db, CONNECTION), state)
        self.store.change({ASSESSMENTS: []}, based_on=record.version, actor="Alex", reason="remove it", may_remove_lock=False)
        self.assertEqual([], self.store.current().assessment_connections)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM task_assessment_steps")[0][0], "the record of what was confirmed stays")

    def test_another_connection_is_not_held_by_work_that_names_this_one(self) -> None:
        self.submit([self.STEP])
        self.assertEqual([], assessment_runs.referrers_of(self.db, "assess-other"))


if __name__ == "__main__":
    unittest.main()
