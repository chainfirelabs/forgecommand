"""FC-25.2 (D-086): step-up re-authentication for approving a script of a skill over the network.

``POST /api/v1/step-up`` checks the signed-in account's own factors (password, authenticator code, or both, whichever it has) with the same waits as a password change and returns a single-use proof that
lives in controller memory for 2 minutes, bound to the session, the account, the purpose and the skill.  ``skills.approve_command`` over the network spends it; nothing is approved without one.
The password, the code and the proof appear in no table, audit row or log, and a replay with the same idempotency key needs no second proof.
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import re
import unittest
from datetime import timedelta

from forgecommand import step_up as step_up_module
from forgecommand.settings_store import SKILLS_REGISTRY, SettingsStore
from tests import fast_fixtures
from tests import test_skill_commands as commands
from tests.password_world import GOOD, OTHER, PasswordWorld
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_intent_transports import call

STEP_UP = "/api/v1/step-up"
APPROVE = "skills.approve_command"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage() + (record.exc_text or ""))


class StepUpWorld(commands.ScriptRights, PasswordWorld):
    def setUp(self) -> None:
        super().setUp()
        record = self.settings.current()
        self.settings.change({SKILLS_REGISTRY: [*record.skills, commands.skill_entry(self.script_package, id="script-two", name="Second script skill", status="registered")]},
                             based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        self.operator = self.use(self.sign_up("team-reviewer", GOOD))                    # (password only)
        self.admin = self.use(self.sign_up("Alex", GOOD))                                 # (password and authenticator, once enrolled)
        self.accounts.create("Sso", "operator", actor="test")
        self.people["sso-phone"], _ = self.token_principal("sso-phone", "human", *ACTION_SCOPES)
        self.accounts.attach("sso-phone", "Sso", actor="test")                            # (a device of an account with no password or authenticator)
        self.capture = Capture()
        root = logging.getLogger()
        root.addHandler(self.capture)
        self.addCleanup(root.removeHandler, self.capture)
        self.addCleanup(root.setLevel, root.level)
        root.setLevel(logging.DEBUG)          # (every message the controller and its listener log at any level is captured)

    # ---- the two steps, as the page sends them
    def step_up(self, who: str, target: str = "script-skill", **body) -> tuple[int, dict, dict]:
        headers = {"Authorization": f"Bearer {self.people[who]}"}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers=headers, body={"purpose": APPROVE, "target": target, **body})

    def proof_of(self, who: str, target: str = "script-skill", **body) -> str:
        status, _headers, answer = self.step_up(who, target, **body)
        self.assertEqual(200, status, answer)
        return answer["step_up"]["proof"]

    def approve(self, who: str, proof: str | None, target: str = "script-skill", key: str | None = None) -> tuple[int, dict, dict]:
        """Preview (never with the proof), then send the approval with the proof in its body."""
        params = self.approve_params()
        status, shown = self.preview(who, APPROVE, target, params)
        self.assertEqual(200, status, shown)
        sent = {**params, **({} if proof is None else {"step_up": proof})}
        envelope = self.service.new_envelope(APPROVE, target, sent, idempotency_key=key or "ui-" + os.urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        return self.post(envelope, self.people[who])

    def fresh_code(self, seed: bytes) -> str:
        self.clock.advance(seconds=30)
        return self.current_code(seed)

    def enrol_admin(self) -> bytes:
        return self.enrol("Alex", GOOD)

    def everything(self) -> str:
        parts = []
        for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table'"):
            parts.append(json.dumps([dict(item) for item in self.db.query(f"SELECT * FROM {row[0]}")], default=repr))
        return "\n".join(parts)


class FactorsTests(StepUpWorld):
    def test_a_password_only_account_gives_its_password(self) -> None:
        status, _headers, body = self.step_up(self.operator)
        self.assertEqual(400, status, body)
        self.assertIn("Enter your password", body["message"])
        status, _headers, body = self.step_up(self.operator, password=OTHER)
        self.assertEqual(401, status, body)
        status, _headers, body = self.step_up(self.operator, password=GOOD)
        self.assertEqual((200, "password"), (status, body["step_up"]["method"]), body)
        self.assertEqual(120, body["step_up"]["expires_in_seconds"])
        status, _headers, body = self.step_up(self.operator, password=GOOD, code="123456")          # (a code it cannot use is ignored)
        self.assertEqual((200, "password"), (status, body["step_up"]["method"]), body)

    def test_an_account_with_both_gives_both_and_a_code_works_once(self) -> None:
        seed = self.enrol_admin()
        status, _headers, body = self.step_up(self.admin, password=GOOD)
        self.assertEqual(400, status, body)
        self.assertIn("6-digit code", body["message"])
        status, _headers, body = self.step_up(self.admin, code=self.fresh_code(seed))
        self.assertEqual(400, status, body)
        self.assertIn("Enter your password", body["message"])
        code = self.fresh_code(seed)
        self.assertEqual(401, self.step_up(self.admin, password=OTHER, code=code)[0])          # (a wrong password does not spend the code)
        status, _headers, body = self.step_up(self.admin, password=GOOD, code=code)
        self.assertEqual((200, "password+authenticator"), (status, body["step_up"]["method"]), body)
        self.assertEqual(401, self.step_up(self.admin, password=GOOD, code=code)[0])          # (the same code is not accepted twice)
        self.mono.now += 121.0                                                                 # (two quiet minutes: a third failure now would start the account's wait)
        self.assertEqual(401, self.step_up(self.admin, password=GOOD, code="000000")[0])

    def test_an_account_with_only_an_authenticator_gives_its_code(self) -> None:
        seed = self.enrol_admin()
        self.db_execute("DELETE FROM password_credentials WHERE account_id=?", (self.account_id("Alex"),))
        status, _headers, body = self.step_up(self.admin, code=self.fresh_code(seed))
        self.assertEqual((200, "authenticator"), (status, body["step_up"]["method"]), body)
        self.assertEqual(401, self.step_up(self.admin, code="000000")[0])

    def test_an_account_with_neither_is_told_to_use_the_command_line_or_add_an_authenticator(self) -> None:
        status, _headers, body = self.step_up("sso-phone", password=GOOD)
        self.assertEqual(403, status, body)
        self.assertIn("workstation command line", body["message"])
        self.assertIn("authenticator", body["message"])

    def db_execute(self, sql: str, args: tuple) -> None:
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute(sql, args)
            connection.commit()

    def test_who_may_ask(self) -> None:
        refused = {"a device that belongs to no account": self.step_up("stray-phone", password=GOOD)[0],
                   "a read-only device": self.step_up("alex-reader", password=GOOD)[0]}
        for label, status in refused.items():
            with self.subTest(label):
                self.assertEqual(403, status)
        robot = self.token_principal("robot-step", "automation", "read", "work:submit")[0]
        self.people["robot-step"] = robot
        self.assertEqual(403, self.step_up("robot-step", password=GOOD)[0])
        self.assertEqual(401, call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, body={"purpose": APPROVE, "target": "script-skill", "password": GOOD})[0])
        for body in ({"purpose": "admin.keys.add", "target": "x", "password": GOOD}, {"purpose": APPROVE, "password": GOOD}, {"purpose": APPROVE, "target": "Bad Id", "password": GOOD},
                     {"purpose": APPROVE, "target": "script-skill", "password": GOOD, "extra": 1}, {"purpose": APPROVE, "target": "script-skill", "password": 7}):
            with self.subTest(body=sorted(body)):
                status, _headers, answer = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers={"Authorization": f"Bearer {self.people[self.operator]}"}, body=body)
                self.assertEqual(400, status, answer)

    def test_a_device_token_of_an_account_with_a_password_can_confirm_too(self) -> None:
        status, _headers, body = self.step_up("team-phone", password=GOOD)
        self.assertEqual(200, status, body)
        self.assertEqual(401, self.step_up("team-phone", password=OTHER)[0])


class ThrottlingTests(StepUpWorld):
    def test_wrong_passwords_wait_longer_and_a_burst_cannot_be_used_to_approve(self) -> None:
        waits = 0
        for attempt in range(20):
            status, headers, body = self.step_up(self.operator, password=OTHER + str(attempt))
            if status == 429:
                waits += 1
                self.assertIn("Too many sign-in attempts failed", body["message"])
                retry = int(headers["retry-after"])
                break
        else:
            self.fail("the waits never started")
        self.assertGreaterEqual(waits, 1)
        status, _headers, body = self.step_up(self.operator, password=GOOD)          # (the right password during a wait is not even looked at)
        self.assertEqual(429, status, body)
        self.assertNotIn("step_up", body)
        self.mono.now += retry + 1
        self.assertEqual(200, self.step_up(self.operator, password=GOOD)[0])

    def test_other_addresses_guessing_the_account_hold_up_a_step_up_only_from_three_failures_within_two_minutes(self) -> None:
        for index in range(2):
            self.mono.now += 1.0
            self.assertEqual(401, self.sign_in("team-reviewer", f"someone else guessing {index}", ip=f"10.61.0.{index + 1}")[0])
        self.assertEqual(200, self.step_up(self.operator, password=GOOD)[0])                      # one or two bad guesses elsewhere never stop the owner
        self.mono.now += 1.0
        self.sign_in("team-reviewer", "someone else guessing 3", ip="10.61.0.3")
        status, _headers, _body = self.step_up(self.operator, password=GOOD)
        self.assertEqual(429, status)                                                              # three within two minutes: every address waits
        self.mono.now += 121.0
        self.assertEqual(200, self.step_up(self.operator, password=GOOD)[0])

    def test_a_right_password_clears_the_account_streak(self) -> None:
        for attempt in range(1, 5):
            self.mono.now += 61.0                                            # (61 s apart: never three within two minutes, so only the streak is seen)
            self.assertEqual(401, self.step_up(self.operator, password=OTHER + str(attempt))[0])
        self.assertEqual(200, self.step_up(self.operator, password=GOOD)[0])
        for attempt in range(5, 9):                                          # four more typos: a fresh count, so no wait yet
            self.mono.now += 61.0
            self.assertEqual(401, self.step_up(self.operator, password=OTHER + str(attempt))[0], attempt)

    def test_a_wrong_step_up_does_not_end_the_session_and_one_mistype_cannot_lock_a_device(self) -> None:
        """The 401 of a wrong password is counted like a wrong sign-in (``_password_failed``); the service's token-failure counting (``_auth_failed``) also notes it for the address.  Neither ever
        delays or ends a request that carries a VALID credential: the wait is enforced only on the step-up itself (the fifth wrong answer within ten minutes starts it) and on requests whose own
        credential is refused."""
        def alive() -> None:
            self.assertEqual(200, self.get("/api/v1/account", self.people[self.operator])[0])
            self.assertEqual(200, self.get("/api/v1/skills/offers", self.people[self.operator])[0])
            self.assertEqual(200, self.get("/api/v1/account", self.people["team-phone"])[0])          # (the account's device token as well)
        for attempt in range(1, 5):
            self.mono.now += 61.0          # (61 s apart: never three within two minutes, so the account-wide wait stays out of it)
            status, _headers, body = self.step_up(self.operator, password=OTHER + str(attempt))
            self.assertEqual(401, status, (attempt, body))
            alive()
            self.assertEqual(0, self.service.tracker.waiting_seconds("127.0.0.1"), attempt)          # (the address is not held up by one, or four, mistypes)
            self.assertEqual(0, self.service.account_tracker.waiting_seconds(self.service._account_key("team-reviewer")), attempt)
        status, headers, body = self.step_up(self.operator, password=OTHER + "5")
        self.assertEqual(429, status, body)          # (the threshold: the 5th wrong answer within ten minutes starts the wait)
        self.assertGreaterEqual(int(headers["retry-after"]), 1)
        alive()          # (even then the session and the device keep working; only further step-ups wait)
        self.assertEqual(200, self.get("/api/v1/skills/registry", self.people[self.operator])[0])
        self.mono.now += int(headers["retry-after"]) + 1
        self.assertEqual(200, self.step_up(self.operator, password=GOOD)[0])

    def test_failures_and_successes_are_both_audited_without_any_secret(self) -> None:
        self.step_up(self.operator, password=OTHER)
        proof = self.proof_of(self.operator, password=GOOD)
        refused, granted = self.audit("STEP_UP_REFUSED"), self.audit("STEP_UP_GRANTED")
        self.assertEqual(1, len(refused))
        self.assertEqual(1, len(granted))
        details = json.loads(granted[0]["details_json"])
        self.assertEqual(("team-reviewer", "operator", APPROVE, "script-skill", "password"), (details["account_name"], details["role"], details["purpose"], details["target"], details["method"]))
        self.assertTrue(details["step_up_id"].startswith("su-"))
        self.assertNotIn(proof, json.dumps(details))


class ProofTests(StepUpWorld):
    def test_a_proof_approves_one_skill_once(self) -> None:
        proof = self.proof_of(self.operator, password=GOOD)
        status, _headers, body = self.approve(self.operator, proof)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(1, len(self.approvals()))
        self.assertEqual("script-skill", self.approvals()[0]["skill"])
        self.assertEqual("active", body["result"]["approval"]["status"])
        before = self.version()
        revoke = {"based_on": self.version(), "approval": self.approvals()[0]["id"]}
        self.must(self.operator, "skills.revoke_command", "script-skill", revoke)          # (revoking needs no proof)
        self.assertEqual([], self.approvals())
        status, _headers, again = self.approve(self.operator, proof)
        self.assertEqual(422, status, again)
        self.assertIn("already used", again["error"]["message"])
        self.assertEqual([], self.approvals())
        self.assertLess(before, self.version())

    def test_without_a_proof_or_with_a_wrong_one_nothing_is_approved(self) -> None:
        version = self.version()
        for label, proof in (("missing", None), ("made up", "A" * 22), ("not a proof", "short")):
            with self.subTest(label):
                status, _headers, body = self.approve(self.operator, proof)
                self.assertIn(status, (400, 422), body)
                self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual([], self.approvals())
        self.assertEqual(version, self.version())
        status, _headers, body = self.approve(self.operator, None)
        self.assertIn("proof is missing", json.dumps(body))

    def test_a_proof_expires_after_two_minutes(self) -> None:
        proof = self.proof_of(self.operator, password=GOOD)
        self.clock.advance(seconds=step_up_module.TTL_SECONDS + 1)
        status, _headers, body = self.approve(self.operator, proof)
        self.assertEqual(422, status, body)
        self.assertIn("has expired", json.dumps(body))
        self.assertEqual([], self.approvals())
        proof = self.proof_of(self.operator, password=GOOD)
        self.clock.advance(seconds=step_up_module.TTL_SECONDS - 5)
        self.assertEqual("SUCCEEDED", self.approve(self.operator, proof)[2].get("outcome"))

    def test_a_proof_is_bound_to_the_skill_and_is_spent_when_used_for_another(self) -> None:
        proof = self.proof_of(self.operator, "script-skill", password=GOOD)
        status, _headers, body = self.approve(self.operator, proof, target="script-two")
        self.assertEqual(422, status, body)
        self.assertIn("different action, skill, account or session", json.dumps(body))
        self.assertEqual([], self.approvals())
        status, _headers, body = self.approve(self.operator, proof, target="script-skill")          # (a mismatched proof is spent)
        self.assertEqual(422, status, body)
        self.assertEqual([], self.approvals())

    def test_a_proof_is_bound_to_the_session(self) -> None:
        proof = self.proof_of(self.operator, password=GOOD)
        second = self.use(self.log_in("team-reviewer", GOOD))          # (the same account, another sign-in)
        status, _headers, body = self.approve(second, proof)
        self.assertEqual(422, status, body)
        self.assertIn("different action, skill, account or session", json.dumps(body))
        self.assertEqual([], self.approvals())

    def test_a_proof_is_bound_to_the_account(self) -> None:
        proof = self.proof_of(self.operator, password=GOOD)
        status, _headers, body = self.approve(self.admin, proof)
        self.assertEqual(422, status, body)
        self.assertEqual([], self.approvals())

    def test_a_restart_ends_every_proof(self) -> None:
        proof = self.proof_of(self.operator, password=GOOD)
        self.service.step_ups = step_up_module.StepUpProofs(self.service._now)          # (the proofs are in memory only: a new controller starts with none)
        status, _headers, body = self.approve(self.operator, proof)
        self.assertEqual(422, status, body)
        self.assertEqual([], self.approvals())

    def test_the_proof_is_never_asked_for_in_a_preview_or_a_web_address(self) -> None:
        params = {**self.approve_params(), "step_up": "A" * 22}
        status, body = self.preview(self.operator, APPROVE, "script-skill", params)
        self.assertEqual(400, status, body)
        self.assertIn("never sent in a web address", json.dumps(body))

    def test_the_preview_says_whether_a_proof_is_needed(self) -> None:
        status, shown = self.preview(self.operator, APPROVE, "script-skill", self.approve_params())
        self.assertEqual((200, True), (status, shown["preview"]["step_up"]["required"]))
        local = self.service.preview(self.workstation, APPROVE, "script-skill", self.approve_params())
        self.assertFalse(local["preview"]["step_up"]["required"])

    def test_the_workstation_approves_with_no_proof_and_is_audited_as_local(self) -> None:
        entry = self.approve_as_workstation()
        self.assertEqual("script-skill", entry["approval"]["skill"])
        details = json.loads(self.audit("CLOUD_SETTINGS_CHANGED")[-1]["details_json"])
        self.assertEqual(("local", "local"), (details["actor_role"], details["reauthenticated_by"]))
        self.assertIsNone(details["step_up_id"])

    def test_who_is_never_an_operator_for_approving(self) -> None:
        proof = self.proof_of(self.operator, password=GOOD)
        status, _headers, body = self.approve_forged("stray-phone", proof)
        self.assertEqual(403, status, body)
        status, _headers, body = self.approve_forged("sso-phone", proof)          # (an operator account with no factor of its own cannot use another account's proof)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        robot = self.token_principal("robot-approve", "automation", "work:submit")[1]
        self.assertIsNotNone(self.service._registry_refusal(robot, APPROVE, "script-skill", self.approve_params()))
        self.assertIsNotNone(self.service._registry_refusal(self.emergency, APPROVE, "script-skill", self.approve_params()))
        self.assertEqual([], self.approvals())

    def approve_forged(self, who: str, proof: str) -> tuple[int, dict, dict]:
        envelope = self.service.new_envelope(APPROVE, "script-skill", {**self.approve_params(), "step_up": proof}, precondition_digest="0" * 64)
        return self.post(envelope, self.people[who])


class AuditAndReplayTests(StepUpWorld):
    def test_an_approval_is_audited_with_the_account_the_role_the_method_and_the_step_up_id(self) -> None:
        seed = self.enrol_admin()
        proof = self.proof_of(self.admin, password=GOOD, code=self.fresh_code(seed))
        body = self.approve(self.admin, proof)[2]
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        details = json.loads(self.audit("CLOUD_SETTINGS_CHANGED")[-1]["details_json"])
        self.assertEqual(("admin", self.account_id("Alex"), "password+authenticator"), (details["actor_role"], details["account_id"], details["reauthenticated_by"]))
        self.assertTrue(re.fullmatch(r"su-[0-9a-f]{16}", details["step_up_id"]))
        granted = json.loads(self.audit("STEP_UP_GRANTED")[-1]["details_json"])
        self.assertEqual(details["step_up_id"], granted["step_up_id"])
        revoke = {"based_on": self.version(), "approval": self.approvals()[0]["id"]}
        self.must(self.operator, "skills.revoke_command", "script-skill", revoke)
        details = json.loads(self.audit("CLOUD_SETTINGS_CHANGED")[-1]["details_json"])
        self.assertEqual(("operator", self.account_id("team-reviewer")), (details["actor_role"], details["account_id"]))
        self.assertIn("none", details["reauthenticated_by"])

    def test_a_refused_use_of_a_proof_is_audited(self) -> None:
        self.approve(self.operator, "A" * 22)
        refused = [json.loads(row["details_json"]) for row in self.audit("STEP_UP_REFUSED")]
        self.assertEqual(("script-skill", APPROVE), (refused[-1]["target"], refused[-1]["purpose"]))

    def test_the_same_idempotency_key_replays_the_outcome_without_a_new_proof(self) -> None:
        proof = self.proof_of(self.operator, password=GOOD)
        params = self.approve_params()
        shown = self.preview(self.operator, APPROVE, "script-skill", params)[1]
        envelope = self.service.new_envelope(APPROVE, "script-skill", {**params, "step_up": proof}, idempotency_key="approve-once-1", precondition_digest=shown["precondition_digest"])
        first = self.post(envelope, self.people[self.operator])
        self.assertEqual("SUCCEEDED", first[2]["outcome"], first)
        again = self.post(envelope, self.people[self.operator])
        self.assertEqual((200, True), (again[0], again[2]["idempotent_replay"]), again)
        other = {**envelope, "params": {**envelope["params"], "step_up": "B" * 22}}          # (a different proof under the same key: the proof is not what the request is bound to)
        replayed = self.post(other, self.people[self.operator])
        self.assertEqual((200, True), (replayed[0], replayed[2]["idempotent_replay"]), replayed)
        self.assertEqual(1, len(self.approvals()))
        digests = {row["request_digest"] for row in self.intent_rows() if row["idempotency_key"] == "approve-once-1"}
        self.assertEqual(1, len(digests))

    def test_the_proof_is_not_in_the_stored_digest(self) -> None:
        one = self.service.request_digest(self.service.new_envelope(APPROVE, "script-skill", {**self.approve_params(), "step_up": "A" * 22}, idempotency_key="k-1"))
        two = self.service.request_digest(self.service.new_envelope(APPROVE, "script-skill", {**self.approve_params(), "step_up": "B" * 22}, idempotency_key="k-1"))
        none = self.service.request_digest(self.service.new_envelope(APPROVE, "script-skill", self.approve_params(), idempotency_key="k-1"))
        self.assertEqual(one, two)
        self.assertNotEqual(one, none)


class NoSecretAnywhereTests(StepUpWorld):
    def test_the_password_the_code_and_the_proof_are_in_no_table_and_no_log(self) -> None:
        seed = self.enrol_admin()
        before = self.everything()
        code = self.fresh_code(seed)
        proof_one = self.proof_of(self.admin, password=GOOD, code=code)
        wrong = "wrong horse battery staple 9"
        self.step_up(self.operator, password=wrong)
        self.approve(self.operator, "C" * 22)          # (a made-up proof is refused, and audited)
        proof_two = self.proof_of(self.operator, "script-two", password=GOOD)
        self.assertEqual("SUCCEEDED", self.approve(self.admin, proof_one)[2]["outcome"])
        self.assertEqual("SUCCEEDED", self.approve(self.operator, proof_two, target="script-two")[2]["outcome"])
        after, logs = self.everything(), "\n".join(self.capture.lines)
        self.assertGreater(len(self.capture.lines), 0)
        for label, secret in (("password", GOOD), ("wrong password", wrong), ("proof", proof_one), ("second proof", proof_two), ("made-up proof", "C" * 22)):
            with self.subTest(label):
                self.assertNotIn(secret, after)
                self.assertNotIn(secret, logs)
        pattern = re.compile(rf"(?<![0-9A-Za-z]){code}(?![0-9A-Za-z])")
        if not pattern.search(before):          # (a six-digit number that was already somewhere in the tables proves nothing)
            self.assertIsNone(pattern.search(after))
        self.assertIsNone(pattern.search(logs))
        digests = [row["request_digest"] for row in self.intent_rows()]
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", item) for item in digests))


class ApprovalsAreProjectScopedTests(StepUpWorld):
    def test_the_approvals_of_a_project_skill_are_shown_only_to_a_reader_of_the_project_and_to_administrators(self) -> None:
        record = self.settings.current()
        self.settings.change({SKILLS_REGISTRY: [*record.skills, commands.skill_entry(self.script_package, id="project-script", name="Project script", scope=f"project:{commands.rights.REPOSITORY}", status="registered")]},
                             based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        for skill in ("script-skill", "project-script"):
            self.assertEqual("SUCCEEDED", self.send(self.workstation, APPROVE, skill, self.approve_params())["outcome"])
        def approvals(device: str) -> list:
            return sorted(item["skill"] for item in self.get("/api/v1/skills/registry", self.people[device])[2].get("command_approvals", []))
        self.operator_level(None)
        self.assertEqual(["script-skill"], approvals("team-phone"))
        self.operator_level("read")
        self.assertEqual(["project-script", "script-skill"], approvals("team-phone"))
        self.operator_level(None)
        self.assertEqual(["project-script", "script-skill"], approvals("alex-phone"))


def documented_examples() -> list:
    """The JSON examples of the step-up fixture (tests/fixtures/step_up_examples.md), in order: the step-up body, its answer, the approval, an offer list, the key names and the registry read's facts about the caller."""
    from pathlib import Path
    section = (Path(__file__).resolve().parent / "fixtures" / "step_up_examples.md").read_text()      # (the examples were API detail, so they now live as a fixture and no longer in a served guide)
    return [json.loads(block) for block in re.findall(r"```json\n(.*?)\n```", section, re.S)]


class DocumentationExampleTests(StepUpWorld):
    def test_the_documented_examples_have_the_shapes_the_code_answers_with(self) -> None:
        body, answer, approval, offers, names, registry = documented_examples()
        self.assertEqual(set(body), {"purpose", "target", "password"})
        self.assertTrue(set(body) <= step_up_module.FIELDS)
        actual = self.step_up(self.operator, password=GOOD)[2]
        self.assertEqual(set(answer), set(actual))
        self.assertEqual(set(answer["step_up"]), set(actual["step_up"]))
        self.assertEqual(answer["step_up"]["note"], actual["step_up"]["note"])
        self.assertEqual(step_up_module.TTL_SECONDS, answer["step_up"]["expires_in_seconds"])
        self.assertEqual(approval["intent_type"], APPROVE)
        self.assertEqual({"based_on", "asset", "arguments", "step_up"}, set(approval["params"]))
        keys = self.get("/api/v1/keys/names", self.people[self.operator])[2]
        self.assertEqual(set(names), set(keys))
        self.assertEqual(names["note"], keys["note"])
        self.assertEqual(set(names["keys"][0]), set(keys["keys"][0]))
        self.assertEqual(set(offers), {"schema_version", "readable", "words", "offers"})


class ProofStoreTests(unittest.TestCase):
    """The pure half: a proof is single-use, bound and short-lived, and only its hash is kept."""

    def setUp(self) -> None:
        from datetime import UTC, datetime
        self.now = datetime(2026, 10, 26, 12, 0, tzinfo=UTC)
        self.proofs = step_up_module.StepUpProofs(lambda: self.now)

    def issue(self, **over):
        facts = {"session": "ps-1", "account_id": "ac-1", "purpose": APPROVE, "target": "s", "method": "password", **over}
        return self.proofs.issue(**facts)

    def consume(self, proof, **over):
        facts = {"session": "ps-1", "account_id": "ac-1", "purpose": APPROVE, "target": "s", **over}
        return self.proofs.consume(proof, **facts)

    def test_single_use(self) -> None:
        proof, record = self.issue()
        self.assertEqual(record, self.consume(proof))
        with self.assertRaises(step_up_module.StepUpRefused):
            self.consume(proof)

    def test_each_binding_is_checked(self) -> None:
        for field, value in (("session", "ps-2"), ("account_id", "ac-2"), ("purpose", "other.purpose"), ("target", "t")):
            proof, _record = self.issue()
            with self.subTest(field), self.assertRaises(step_up_module.StepUpRefused) as caught:
                self.consume(proof, **{field: value})
            self.assertIn("different action, skill, account or session", str(caught.exception))
            self.assertEqual((_record.step_up_id, "password"), (caught.exception.step_up_id, caught.exception.method), "a mismatch names the proof it spent")
            with self.assertRaises(step_up_module.StepUpRefused):
                self.consume(proof)          # (spent by the mismatch)

    def test_a_proof_that_was_not_found_carries_no_record(self) -> None:
        proof, _record = self.issue()
        self.consume(proof)
        for presented in (proof, "never-issued-0000000000", ""):
            with self.subTest(presented), self.assertRaises(step_up_module.StepUpRefused) as caught:
                self.consume(presented)
            self.assertEqual((None, None), (caught.exception.step_up_id, caught.exception.method))

    def test_expiry_is_exactly_at_the_time_to_live(self) -> None:
        proof, _record = self.issue()
        self.now += timedelta(seconds=step_up_module.TTL_SECONDS - 1)
        self.assertEqual("s", self.consume(proof).target)
        proof, _record = self.issue()
        self.now += timedelta(seconds=step_up_module.TTL_SECONDS)
        with self.assertRaises(step_up_module.StepUpRefused):
            self.consume(proof)

    def test_only_the_hash_is_kept_and_the_proof_has_128_bits(self) -> None:
        proof, record = self.issue()
        self.assertNotIn(proof, repr(self.proofs.__dict__))
        self.assertIn(step_up_module.digest(proof), self.proofs._live)
        self.assertGreaterEqual(len(proof), 22)
        self.assertEqual(record.step_up_id, step_up_module.public_id(step_up_module.digest(proof)))
        self.assertNotIn(proof, record.step_up_id)

    def test_nothing_unusual_passes(self) -> None:
        for value in (None, "", 7, b"x", ["a"]):
            with self.subTest(value=value), self.assertRaises(step_up_module.StepUpRefused):
                self.consume(value)

    def test_the_store_is_bounded_and_a_session_can_be_forgotten(self) -> None:
        for _ in range(step_up_module.MAX_PROOFS + 5):
            self.issue()
        self.assertLessEqual(len(self.proofs._live), step_up_module.MAX_PROOFS)
        self.proofs.end_session("ps-1")
        self.assertEqual({}, self.proofs._live)


if __name__ == "__main__":
    unittest.main()
