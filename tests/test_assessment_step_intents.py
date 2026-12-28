"""FC-27.2 (D-077, ECO-D-013): a person's decisions about a security-assessment step that ended without a result: ``assessments.retry`` and ``assessments.waive``.

* **A person only.**  Neither is open to automation, the emergency administrator, a read-only device or a disabled account, even holding every scope.
* **Levels.**  Retrying needs the edit level on the task's project (like retrying a task); setting a step aside needs the APPROVE level (like approving it), and a reason of 10 to 300 characters.
* **Bound to what was shown.**  Each is bound by a precondition digest to the task, its attempt and the newest event of the step; a digest made before the step moved is refused (412).
* **Recorded.**  A retry is a new idempotency key and an audit row; a waiver is a WAIVED event and an audit row with the person, never an automation, as the actor.
* **At the command line,** the same two decisions follow the registry's confirmation rule (D-051): a terminal and a yes, or ``--plan`` and then ``--confirm`` with its digest.

Fakes only.  Nothing here touches a live root or a real service.
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from unittest.mock import patch

from forgecommand import cli
from forgecommand import accounts as acc
from forgecommand.intents import SCOPES, IntentForbidden, IntentInvalid, IntentPreconditionFailed, Principal
from forgecommand.settings_store import ASSESSMENTS, SettingsStore
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.assessment_world import AssessmentWorld, policy_with_gate
from tests.fixtures.fake_testsecurity import ALL_SCOPES, KEY
from tests.intent_world import REPOSITORY

LEVELS = (None, "read", "edit", "review", "approve")
CAN_RETRY = {"edit", "review", "approve"}
CAN_WAIVE = {"approve"}
REASON = "Reviewed the error; this change does not touch what the scan covers"
URL = "https://tools.example.test/api"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StepWorld(AdminWorld):
    """A task (T1) whose current attempt is verified and whose one assessment step ended in an error."""

    def setUp(self) -> None:
        super().setUp()
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES('ts-key','encrypted','{}','[\"tools.example.test\"]','e1','t','admin','t','admin','api')")
            connection.commit()
        store = SettingsStore(self.db)
        entry = {"id": "assess-one", "name": "Assessment one", "owner": "local:uid:0", "scope": "deployment", "url": URL, "auth_key": "ts-key", "targets": ["target-1"],
                 "profiles": [{"name": "quick-scan", "config": {"tool_configs": []}}], "status": "enabled"}
        store.change({ASSESSMENTS: [entry]}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)
        sha = "a" * 40
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")           # (the plan of a legacy task: only the step and its events matter here)
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,verification_json,controller_version,"
                               "policy_version,task_template_version,status) VALUES('attempt-T1','T1',1,'dispatch-T1',?,'/nowhere','{}',?,?,'v','p','1','VERIFIED')",
                               ("0" * 40, sha, json.dumps({"status": "VERIFIED", "candidate_sha": sha})))
            connection.execute("UPDATE tasks SET current_attempt=1,state='READY_FOR_INTEGRATION' WHERE task_id='T1'")
            connection.execute("INSERT INTO task_assessment_steps(task_id,plan_id,position,connection_id,profile,target_id) VALUES('T1','plan-fixture',0,'assess-one','quick-scan','target-1')")
            for event, code in (("SUBMITTING", None), ("ERROR", "AUTH_REFUSED")):
                connection.execute("INSERT INTO assessment_run_events(task_id,attempt_id,candidate_sha,position,connection_id,profile,target_id,idempotency_key,event,outcome_code,summary_json,created_at) "
                                   "VALUES('T1','attempt-T1',?,0,'assess-one','quick-scan','target-1','fc27-key',?,?,'{}','2026-10-22T09:00:00+00:00')", (sha, event, code))
            connection.commit()
        self.emergency = Principal("emergency-admin", "human", frozenset(SCOPES), "emergency")

    def operator_level(self, level: str | None) -> None:
        if level is None:
            if acc.grants_of(self.db, self.account_id("team-reviewer")).get(REPOSITORY):
                self.accounts.revoke(REPOSITORY, "team-reviewer", actor="test")
        else:
            self.accounts.grant(REPOSITORY, "team-reviewer", level, actor="test")

    def allowed(self, who, intent: str, params: dict | None = None) -> bool:
        principal = who if isinstance(who, Principal) else self.principal(who)
        try:
            self.service._authorize(principal, self.service.new_envelope(intent, "T1", params or {"position": 1, "reason": REASON}), self.service.specs[intent])
            return True
        except IntentForbidden:
            return False

    def send(self, who, intent: str, params: dict, target: str = "T1") -> dict:
        principal = who if isinstance(who, Principal) else self.principal(who)
        digest = self.service.precondition(intent, target, params, principal)["precondition_digest"]
        return self.service.submit(principal, self.service.new_envelope(intent, target, params, precondition_digest=digest))

    def names(self) -> list[str]:
        return [row["event"] for row in self.db.query("SELECT event FROM assessment_run_events WHERE task_id='T1' ORDER BY event_id")]


class RightsTests(StepWorld):
    def test_the_two_intents_are_in_the_matrix_and_are_a_persons_only(self) -> None:
        from forgecommand import request_authority
        self.assertEqual(("project", "edit"), request_authority.INTENT_ACCESS["assessments.retry"])
        self.assertEqual(("project", "approve"), request_authority.INTENT_ACCESS["assessments.waive"])
        for name in ("assessments.retry", "assessments.waive"):
            self.assertTrue(self.service.specs[name].human_only)
            self.assertEqual("task:review", self.service.specs[name].scope)

    def test_the_levels_an_operator_needs_are_edit_for_a_retry_and_approve_for_a_waiver(self) -> None:
        for level in LEVELS:
            self.operator_level(level)
            with self.subTest(level=level):
                self.assertEqual(level in CAN_RETRY, self.allowed("team-phone", "assessments.retry"), f"retry at {level}")
                self.assertEqual(level in CAN_WAIVE, self.allowed("team-phone", "assessments.waive"), f"waive at {level}")

    def test_an_administrator_holds_every_level(self) -> None:
        self.assertTrue(self.allowed("alex-phone", "assessments.retry"))
        self.assertTrue(self.allowed("alex-phone", "assessments.waive"))
        for intent, params in (("assessments.retry", {"position": 1}), ("assessments.waive", {"position": 1, "reason": REASON})):
            with self.assertRaisesRegex(IntentForbidden, "scope"):
                self.send("alex-reader", intent, params)           # (a device restricted to reading does not hold the scope to decide)
        self.assertEqual(["SUBMITTING", "ERROR"], self.names())

    def test_nobody_else_may_decide_not_even_with_every_scope(self) -> None:
        self.operator_level("approve")
        _token, robot = self.token_principal("robot-three", "automation", *SCOPES)
        for intent in ("assessments.retry", "assessments.waive"):
            with self.subTest(intent):
                self.assertFalse(self.allowed(robot, intent))
                self.assertFalse(self.allowed(self.emergency, intent))
                self.assertFalse(self.allowed("stray-phone", intent), "a device that belongs to no account")
                with self.assertRaisesRegex(IntentForbidden, "human"):
                    self.service.submit(robot, self.service.new_envelope(intent, "T1", {"position": 1, "reason": REASON}, precondition_digest="0" * 64))
        self.assertEqual(["SUBMITTING", "ERROR"], self.names())

    def test_a_disabled_account_decides_nothing_and_a_task_nobody_may_read_is_not_shared(self) -> None:
        self.operator_level("approve")
        principal = self.principal("team-phone")
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertFalse(self.allowed(principal, "assessments.retry"))
        self.accounts.set_state("team-reviewer", "active", actor="test")
        self.operator_level(None)
        with self.assertRaisesRegex(IntentForbidden, "not shared with you"):
            self.service.precondition("assessments.retry", "T1", {"position": 1}, principal)
        self.operator_level("approve")
        with self.assertRaisesRegex(IntentForbidden, "not shared with you"):
            self.service.precondition("assessments.retry", "no-such-task", {"position": 1}, principal)


class StopRightsTests(StepWorld):
    """FC-37.15e (D-165): ``assessments.stop`` is a person's at the edit level on the task's project, like retrying; the stop itself is tested in ``tests.test_assessment_stop``."""

    def test_the_levels_an_operator_needs_are_edit_and_above(self) -> None:
        from forgecommand import request_authority
        self.assertEqual(("project", "edit"), request_authority.INTENT_ACCESS["assessments.stop"])
        self.assertEqual(("task:review", True), (self.service.specs["assessments.stop"].scope, self.service.specs["assessments.stop"].human_only))
        for level in LEVELS:
            self.operator_level(level)
            with self.subTest(level=level):
                self.assertEqual(level in CAN_RETRY, self.allowed("team-phone", "assessments.stop", {"position": 1}), f"stop at {level}")

    def test_a_read_only_device_automation_the_emergency_administrator_and_a_stray_device_may_not_stop_a_run(self) -> None:
        self.operator_level("approve")
        _token, robot = self.token_principal("robot-three", "automation", *SCOPES)
        self.assertTrue(self.allowed("alex-phone", "assessments.stop", {"position": 1}))
        for who in (robot, self.emergency, "stray-phone"):
            with self.subTest(str(getattr(who, "principal_id", who))):
                self.assertFalse(self.allowed(who, "assessments.stop", {"position": 1}))
        with self.assertRaisesRegex(IntentForbidden, "human"):
            self.service.submit(robot, self.service.new_envelope("assessments.stop", "T1", {"position": 1}, precondition_digest="0" * 64))
        with self.assertRaisesRegex(IntentForbidden, "scope"):
            self.send("alex-reader", "assessments.stop", {"position": 1})
        self.assertEqual(["SUBMITTING", "ERROR"], self.names())

    def test_a_task_nobody_may_read_is_not_shared(self) -> None:
        self.operator_level(None)
        with self.assertRaisesRegex(IntentForbidden, "not shared with you"):
            self.service.precondition("assessments.stop", "T1", {"position": 1}, self.principal("team-phone"))


class ExecutionTests(StepWorld):
    def setUp(self) -> None:
        super().setUp()
        self.operator_level("approve")

    def test_a_retry_is_a_new_key_recorded_with_the_person_as_actor(self) -> None:
        outcome = self.send("team-phone", "assessments.retry", {"position": 1, "reason": "the key was rotated"})
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        self.assertEqual({"assessment_retried": "T1", "position": 1, "retry": 1}, outcome["result"])
        self.assertEqual(["SUBMITTING", "ERROR", "SUBMITTING"], self.names())
        keys = [row["idempotency_key"] for row in self.db.query("SELECT idempotency_key FROM assessment_run_events WHERE event='SUBMITTING' ORDER BY event_id")]
        self.assertEqual(2, len(set(keys)))
        (audit,) = self.audit("ASSESSMENT_STEP_RETRIED")
        self.assertEqual(("team-phone", "the key was rotated"), (audit["actor"], audit["reason"]))
        self.assertEqual(1, json.loads(audit["details_json"])["retry"])

    def test_a_retry_that_cannot_run_is_refused_in_plain_words_and_writes_nothing(self) -> None:
        store = SettingsStore(self.db)
        store.change({ASSESSMENTS: [{**store.current().assessment_connections[0], "status": "disabled"}]}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)
        outcome = self.send("team-phone", "assessments.retry", {"position": 1})
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("is missing, not enabled, or no longer allows this profile or target", outcome["error"]["message"])
        self.assertEqual(["SUBMITTING", "ERROR"], self.names())

    def test_a_waiver_is_a_waived_event_with_the_reason_and_the_person(self) -> None:
        outcome = self.send("team-phone", "assessments.waive", {"position": 1, "reason": REASON})
        self.assertEqual({"assessment_waived": "T1", "position": 1}, outcome["result"])
        self.assertEqual(["SUBMITTING", "ERROR", "WAIVED"], self.names())
        last = self.db.query("SELECT * FROM assessment_run_events ORDER BY event_id DESC LIMIT 1")[0]
        self.assertEqual({"waived_by": "team-phone", "reason": REASON}, json.loads(last["summary_json"]))
        (audit,) = self.audit("ASSESSMENT_STEP_WAIVED")
        self.assertEqual(("team-phone", REASON), (audit["actor"], audit["reason"]))
        self.assertNotIn("local:uid", audit["actor"])

    def test_a_digest_made_before_the_step_moved_is_refused(self) -> None:
        principal = self.principal("team-phone")
        params = {"position": 1, "reason": REASON}
        stale = self.service.precondition("assessments.waive", "T1", params, principal)["precondition_digest"]
        self.send("team-phone", "assessments.retry", {"position": 1})
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(principal, self.service.new_envelope("assessments.waive", "T1", params, precondition_digest=stale))
        self.assertEqual(["SUBMITTING", "ERROR", "SUBMITTING"], self.names())

    def test_the_request_is_checked_before_anything_is_looked_at(self) -> None:
        principal = self.principal("team-phone")
        for params, words in (({"position": 0, "reason": REASON}, "number of the assessment step"), ({"position": 4, "reason": REASON}, "number of the assessment step"),
                              ({"position": True, "reason": REASON}, "number of the assessment step"), ({"position": "1", "reason": REASON}, "number of the assessment step"),
                              ({"reason": REASON}, "number of the assessment step"), ({"position": 1}, "params.reason is required"),
                              ({"position": 1, "reason": "short"}, "10 to 300 characters"), ({"position": 1, "reason": "x" * 301}, "at most 300"),
                              ({"position": 1, "reason": REASON, "extra": 1}, "unsupported field")):
            with self.subTest(str(params)[:50]), self.assertRaisesRegex(IntentInvalid, words):
                self.service.submit(principal, self.service.new_envelope("assessments.waive", "T1", params, precondition_digest="0" * 64))
        with self.assertRaisesRegex(IntentInvalid, "unsupported field"):
            self.service.submit(principal, self.service.new_envelope("assessments.retry", "T1", {"position": 1, "mode": "x"}, precondition_digest="0" * 64))

    def test_a_secret_in_the_reason_is_refused_without_being_repeated(self) -> None:
        outcome = self.send("team-phone", "assessments.waive", {"position": 1, "reason": "the token is sk-test-SEEDED-0123456789abcdef so it was fine"})
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("holds a secret", outcome["error"]["message"])
        self.assertNotIn("sk-test-SEEDED", json.dumps(outcome) + self.everything_recorded())
        self.assertEqual(["SUBMITTING", "ERROR"], self.names())


# ===================================================================================================== at the command line
class CommandLineTests(AssessmentWorld, unittest.TestCase):
    def setUp(self) -> None:
        self.build_world()
        policy_with_gate(self.controller, {"enabled": True, "block_at_severity": "high"})
        self.server.keys[KEY] = ["targets:read"]
        self.verified(self.submit([self.STEP]))
        self.run_to_end()
        self.assertEqual("ERROR", self.events()[-1]["event"])
        self.server.keys[KEY] = list(ALL_SCOPES)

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

    def plan(self, *args: str) -> str:
        code, out, err = self.cli(*args, "--plan")
        self.assertEqual(4, code, out + err)
        shown = json.loads(out)
        self.assertEqual("PLAN", shown["status"], out)
        return shown["precondition_digest"]

    def test_without_a_terminal_and_without_a_digest_a_decision_is_refused_and_nothing_changes(self) -> None:
        for verb, extra in (("retry", ()), ("waive", ("--reason", REASON))):
            code, out, _err = self.cli("assessments", verb, self.task_id, "1", *extra, json_output=False)
            self.assertEqual(1, code)
            self.assertIn("needs one, or a plan digest", out)
        self.assertEqual("ERROR", self.events()[-1]["event"])

    def test_the_plan_shows_the_change_and_changes_nothing_and_a_digest_of_another_command_does_not_confirm(self) -> None:
        code, out, err = self.cli("assessments", "retry", self.task_id, "1", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn(f"Plan: Try step 1 of task {self.task_id}", out)
        self.assertIn("assess-one/quick-scan against", out)
        self.assertIn("Plan digest:", out)
        self.assertEqual("ERROR", self.events()[-1]["event"])
        digest = self.plan("assessments", "retry", self.task_id, "1")
        code, out, _err = self.cli("assessments", "waive", self.task_id, "1", "--reason", REASON, "--confirm", digest)
        self.assertEqual(1, code)
        self.assertEqual("ERROR", self.events()[-1]["event"], "a digest made for a retry does not confirm a waiver")

    def test_a_retry_confirmed_with_its_digest_starts_the_step_again_and_it_runs_to_the_end(self) -> None:
        digest = self.plan("assessments", "retry", self.task_id, "1")
        code, out, err = self.cli("assessments", "retry", self.task_id, "1", "--confirm", digest)
        self.assertEqual(0, code, out + err)
        shown = json.loads(out)
        self.assertEqual(("DONE", "retry"), (shown["status"], shown["action"]))
        self.assertEqual("SUBMITTING", self.events()[-1]["event"])
        (audit,) = self.audit_rows("ASSESSMENT_STEP_RETRIED")
        self.assertRegex(audit["actor"], r"^local:uid:\d+$")
        self.run_to_end()
        self.assertEqual("COMPLETED", self.events()[-1]["event"])

    def audit_rows(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=?", (event_type,))

    def test_a_waiver_in_a_terminal_asks_and_records_the_reason(self) -> None:
        code, out, err = self.cli("assessments", "waive", self.task_id, "1", "--reason", REASON, answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        self.assertEqual("WAIVED", self.events()[-1]["event"])
        self.assertIn(f"Set aside step 1 of task {self.task_id}", err)
        self.assertEqual(REASON, json.loads(self.events()[-1]["summary_json"])["reason"])

    def test_declining_changes_nothing(self) -> None:
        code, out, _err = self.cli("assessments", "waive", self.task_id, "1", "--reason", REASON, answers=["n"], terminal=True)
        self.assertEqual(0, code)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual("ERROR", self.events()[-1]["event"])

    def test_a_bad_request_is_refused_in_plain_words(self) -> None:
        for args, words in (((self.task_id, "9", "--reason", REASON), "number of the assessment step"), ((self.task_id, "1", "--reason", "short"), "10 to 300 characters")):
            code, out, _err = self.cli("assessments", "waive", *args, "--plan", json_output=False)
            self.assertEqual(1, code, out)
            self.assertIn(words, out)
        code, out, _err = self.cli("assessments", "waive", self.task_id, "1", "--reason", REASON, "--confirm", "not-a-digest", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("64 letters and digits", out)
        self.assertEqual("ERROR", self.events()[-1]["event"])

    def test_the_plain_output_reads_as_sentences_and_offers_the_next_step(self) -> None:
        digest = self.plan("assessments", "waive", self.task_id, "1", "--reason", REASON)
        code, out, err = self.cli("assessments", "waive", self.task_id, "1", "--reason", REASON, "--confirm", digest, json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Done. The step was set aside", out)
        self.assertIn(f"forgecommand assessments runs --task {self.task_id}", out)
        self.assertNotIn('"status"', out)


if __name__ == "__main__":
    unittest.main()
