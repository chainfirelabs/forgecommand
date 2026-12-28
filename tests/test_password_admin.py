"""Stage 17a.4 (D-035): setup codes, password resets and sessions on the admin page, and a person's own account (password, authenticator, sessions).

Every change is previewed, bound to the state it was computed from, confirmed, audited and kept free of secrets; the single response that issues a setup code or an
authenticator seed is the only place it appears.
"""
from __future__ import annotations

import base64
import json
import os
import unittest

from forgecommand import credentials as cred
from forgecommand.intents import SECRET_PARAMS, digest_of
from tests import fast_fixtures
from tests.password_world import FIREFOX, GOOD, OTHER, THIRD, PasswordWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AdminWorldWithSessions(PasswordWorld):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])          # Alex's phone: the admin session

    def refused(self, device: str, intent: str, target: str, params: dict | None = None) -> dict:
        status, body = self.change(device, intent, target, params)
        self.assertEqual(422, status, body)
        self.assertEqual("FAILED", body["outcome"])
        return body["error"]


class SetupCodeChangeTests(AdminWorldWithSessions):
    def test_issuing_a_setup_code_is_previewed_audited_shown_once_and_never_stored(self) -> None:
        sam = self.account_id("team-reviewer")
        status, shown = self.preview("alex-phone", "admin.account.issue_setup_code", sam, {"origin": self.dashboard_origin})
        self.assertEqual(200, status, shown)
        preview = shown["preview"]
        self.assertEqual("Issue a setup code for team-reviewer", preview["title"])
        self.assertIn("works once and for 24 hours", " ".join(preview["changes"]))
        self.assertIsNone(preview["blocked"])
        self.assertEqual("Issue the setup code", preview["confirm_label"])
        body = self.must("alex-phone", "admin.account.issue_setup_code", sam, {"origin": self.dashboard_origin})
        once, result = body["once"], body["result"]
        code = once["setup_code"]
        self.assertRegex(code, r"^(?:[A-Z2-7]{4}-){4}[A-Z2-7]{4}$")
        self.assertEqual(f"{self.dashboard_origin}/sign-in#setup={code}", once["setup_code_link"])
        self.assertTrue(once["qr_svg"].startswith("<svg"))
        self.assertEqual("the sign-in link", once["qr_encodes"])
        self.assertNotIn(code, json.dumps(result))
        self.assertTrue(result["secret_shown_once"])
        self.assert_no_secret(code)
        (details,) = self.audit_details("SETUP_CODE_ISSUED")
        self.assertEqual(("team-reviewer", False), (details["account_name"], details["replaced_earlier_code"]))
        self.assertEqual(self.principal_of_device("alex-phone"), self.audit("SETUP_CODE_ISSUED")[0]["actor"])
        # the person uses it
        status, _h, answer = self.post_json("/api/v1/sign-in", {"setup_code": code, "password": GOOD})
        self.assertEqual(200, status, answer)
        self.assertEqual("team-reviewer", answer["account"]["name"])

    def principal_of_device(self, device: str) -> str:
        return device

    def test_the_code_without_an_address_encodes_the_code_only(self) -> None:
        body = self.must("alex-phone", "admin.account.issue_setup_code", self.account_id("team-reviewer"), {})
        self.assertEqual((None, "the setup code only"), (body["once"]["setup_code_link"], body["once"]["qr_encodes"]))

    def test_an_address_the_listener_was_not_started_for_is_refused(self) -> None:
        status, body = self.preview("alex-phone", "admin.account.issue_setup_code", self.account_id("team-reviewer"), {"origin": "https://elsewhere.example"})
        self.assertEqual(400, status)
        self.assertIn("params.origin", body["message"])

    def test_a_replay_of_the_same_request_never_shows_the_code_again(self) -> None:
        sam = self.account_id("team-reviewer")
        status, shown = self.preview("alex-phone", "admin.account.issue_setup_code", sam, {})
        envelope = self.service.new_envelope("admin.account.issue_setup_code", sam, {}, idempotency_key="ui-setup-once", precondition_digest=shown["precondition_digest"])
        status, _h, first = self.post(envelope, self.people["alex-phone"])
        code = first["once"]["setup_code"]
        status, headers, replay = self.post(envelope, self.people["alex-phone"])
        self.assertEqual((200, True), (status, replay["idempotent_replay"]))
        self.assertNotIn("once", replay)
        self.assertNotIn(code, json.dumps(replay))
        self.assertIn("cannot be shown again", replay["secret_note"])
        self.assertEqual("no-store", headers["cache-control"])
        self.assertEqual(1, len(self.db.query("SELECT * FROM setup_codes")))                  # no second code was made

    def test_a_new_code_replaces_the_previous_one_and_the_preview_says_so(self) -> None:
        sam = self.account_id("team-reviewer")
        first = self.must("alex-phone", "admin.account.issue_setup_code", sam, {})["once"]["setup_code"]
        shown = self.preview("alex-phone", "admin.account.issue_setup_code", sam, {})[1]["preview"]
        self.assertIn("replaced by a new one", " ".join(shown["changes"]))
        second = self.must("alex-phone", "admin.account.issue_setup_code", sam, {})
        self.assertTrue(second["result"]["replaced_earlier_code"])
        self.assertEqual(401, self.post_json("/api/v1/sign-in", {"setup_code": first, "password": GOOD})[0])
        self.assertEqual(200, self.post_json("/api/v1/sign-in", {"setup_code": second["once"]["setup_code"], "password": GOOD})[0])

    def test_a_stale_preview_is_refused_with_the_usual_precondition_message(self) -> None:
        sam = self.account_id("team-reviewer")
        status, shown = self.preview("alex-phone", "admin.account.issue_setup_code", sam, {})
        self.must("alex-phone", "admin.account.issue_setup_code", sam, {})                    # the state moved (a code is now pending)
        envelope = self.service.new_envelope("admin.account.issue_setup_code", sam, {}, precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(412, status)
        self.assertIn("changed since", body["message"])

    def test_only_an_administrator_with_a_live_session_may_and_not_for_a_disabled_account(self) -> None:
        sam = self.account_id("team-reviewer")
        status, body = self.preview("team-phone", "admin.account.issue_setup_code", sam, {})
        self.assertEqual(403, status)
        self.assertEqual(403, self.get("/api/v1/intents/precondition?type=admin.account.issue_setup_code&target=" + sam, self.people["team-phone"])[0])
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertIn("is disabled", self.preview("alex-phone", "admin.account.issue_setup_code", sam, {})[1]["preview"]["blocked"])
        self.assertIn("disabled", self.refused("alex-phone", "admin.account.issue_setup_code", sam, {})["message"])
        self.assertIn("no account called", self.preview("alex-phone", "admin.account.issue_setup_code", "ac-0123456789abcdef", {})[1]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM setup_codes"))

    def test_the_overview_shows_who_has_a_password_an_authenticator_a_pending_code_and_sessions_and_no_secret(self) -> None:
        self.sign_up("Alex")
        self.log_in("Alex")
        code = self.must("alex-phone", "admin.account.issue_setup_code", self.account_id("team-reviewer"), {})["once"]["setup_code"]
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status)
        people = {item["name"]: item for item in body["people"]}
        self.assertTrue(people["Alex"]["password"])
        self.assertEqual(2, people["Alex"]["sessions"])
        self.assertEqual(("none", False), (people["Alex"]["authenticator"], bool(people["Alex"]["setup_code"])))
        self.assertFalse(people["team-reviewer"]["password"])
        self.assertTrue(people["team-reviewer"]["setup_code"]["expires_at"])
        self.assertEqual(2, len(body["sessions"]))
        self.assertEqual({"Firefox on Linux"}, {item["device"] for item in body["sessions"]})
        text = json.dumps(body)
        self.assertNotIn(code, text)
        self.assertNotIn("fcs1", text)
        self.assertNotIn("hash_hex", text)
        self.assertNotIn("code_sha256", text)
        self.assertNotIn("alex-phone:session:", text)
        alex_devices = people["Alex"]["devices"]
        self.assertTrue(all(not name.startswith("session:") for name in alex_devices))      # sign-ins are listed apart from tokens


class ResetPasswordTests(AdminWorldWithSessions):
    def test_a_reset_ends_the_sessions_removes_the_old_password_and_shows_a_new_code_once(self) -> None:
        self.sign_up("team-reviewer")
        sam = self.log_in("team-reviewer")
        sam_id = self.account_id("team-reviewer")
        shown = self.preview("alex-phone", "admin.account.reset_password", sam_id, {"clear_authenticator": False})[1]
        lines = " | ".join(shown["preview"]["changes"])
        self.assertIn("set → removed (it stops working now)", lines)
        self.assertIn("Sign-in sessions of team-reviewer: 2 → 0", lines)
        self.assertFalse(shown["preview"]["ends_your_session"])
        body = self.must("alex-phone", "admin.account.reset_password", sam_id, {"clear_authenticator": False, "origin": self.dashboard_origin})
        code = body["once"]["setup_code"]
        self.assertEqual(2, body["result"]["sessions_ended"])
        self.assertEqual(401, self.get("/api/v1/session", sam["session"])[0])
        self.assertEqual(401, self.sign_in("team-reviewer", GOOD)[0])                          # the old password stopped working at once
        self.assertEqual([], self.db.query("SELECT * FROM password_credentials WHERE account_id=?", (sam_id,)))
        self.assert_no_secret(code, GOOD, sam["session"])
        (details,) = self.audit_details("PASSWORD_RESET")
        self.assertEqual((2, True, False), (details["sessions_ended"], details["had_password"], details["authenticator_cleared"]))
        status, _h, answer = self.post_json("/api/v1/sign-in", {"setup_code": code, "password": OTHER})
        self.assertEqual(200, status)
        self.assertEqual(200, self.sign_in("team-reviewer", OTHER)[0])

    def test_clearing_the_authenticator_is_a_choice_and_the_preview_says_which(self) -> None:
        self.sign_up("team-reviewer")
        sam_id = self.account_id("team-reviewer")
        self.enrol("team-reviewer", GOOD)
        keep = self.preview("alex-phone", "admin.account.reset_password", sam_id, {"clear_authenticator": False})[1]["preview"]
        clear = self.preview("alex-phone", "admin.account.reset_password", sam_id, {"clear_authenticator": True})[1]["preview"]
        self.assertIn("kept (the person still needs its code to sign in)", " ".join(keep["changes"]))
        self.assertIn("set up → cleared", " ".join(clear["changes"]))
        self.assertTrue(any("lost their authenticator" in line for line in keep["warnings"]))
        self.must("alex-phone", "admin.account.reset_password", sam_id, {"clear_authenticator": True})
        self.assertEqual("none", self.service.credentials.status_of(sam_id)["authenticator"])
        self.assertEqual(1, len(self.audit("PASSWORD_RESET")))
        self.assertTrue(self.audit_details("PASSWORD_RESET")[0]["authenticator_cleared"])

    def enrol(self, name: str, password: str) -> bytes:
        account_id = self.account_id(name)
        self.service.credentials.authenticator_begin(account_id, password, actor="test")
        row = dict(self.db.query("SELECT * FROM authenticators WHERE account_id=?", (account_id,))[0])
        seed = cred.decrypt_seed(self.service.credentials.key_file.load(), row)
        self.service.credentials.authenticator_confirm(account_id, self.current_code(seed), actor="test")
        return seed

    def test_an_administrator_resetting_their_own_password_follows_the_same_path_and_ends_their_own_sign_in(self) -> None:
        self.sign_up("Alex")
        alex = self.log_in("Alex")
        name = self.use(alex)
        self.assertEqual(200, self.start_session(name)[0])
        alex_id = self.account_id("Alex")
        shown = self.preview(name, "admin.account.reset_password", alex_id, {})[1]["preview"]
        self.assertTrue(shown["ends_your_session"])
        self.assertTrue(any("your own sign-in ends" in line for line in shown["warnings"]))
        self.assertIsNone(shown["blocked"])                                                # the last-admin rule does not apply to a reset
        body = self.must(name, "admin.account.reset_password", alex_id, {})
        self.assertGreaterEqual(body["result"]["sessions_ended"], 2)
        self.assertEqual(401, self.get("/api/v1/session", alex["session"])[0])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alex-phone"])[0])    # the device token still works
        self.assertEqual(200, self.post_json("/api/v1/sign-in", {"setup_code": body["once"]["setup_code"], "password": THIRD})[0])

    def test_a_reset_of_an_account_that_has_no_password_still_issues_a_code(self) -> None:
        body = self.must("alex-phone", "admin.account.reset_password", self.account_id("team-reviewer"), {})
        self.assertEqual(0, body["result"]["sessions_ended"])
        self.assertTrue(body["once"]["setup_code"])

    def test_end_all_sessions_and_end_one(self) -> None:
        self.sign_up("team-reviewer")
        first, second = self.log_in("team-reviewer"), self.log_in("team-reviewer")
        sam_id = self.account_id("team-reviewer")
        shown = self.preview("alex-phone", "admin.signin_session.end", self.session_id(first), {})[1]["preview"]
        self.assertIn("Firefox on Linux", " ".join(shown["changes"]))
        self.must("alex-phone", "admin.signin_session.end", self.session_id(first), {})
        self.assertEqual(401, self.get("/api/v1/session", first["session"])[0])
        self.assertEqual(200, self.get("/api/v1/session", second["session"])[0])
        self.assertIn("already ended", self.preview("alex-phone", "admin.signin_session.end", self.session_id(first), {})[1]["preview"]["blocked"])
        self.must("alex-phone", "admin.account.end_sessions", sam_id, {})
        self.assertEqual(401, self.get("/api/v1/session", second["session"])[0])
        self.assertIn("no sign-in session to end", self.preview("alex-phone", "admin.account.end_sessions", sam_id, {})[1]["preview"]["blocked"])
        self.assertEqual(200, self.get("/api/v1/session", self.people["team-phone"])[0])          # tokens are untouched
        self.assertTrue(self.audit("PASSWORD_SESSIONS_ENDED"))

    def test_removing_or_disabling_an_account_ends_its_sessions_at_once(self) -> None:
        self.sign_up("team-reviewer")
        sam = self.log_in("team-reviewer")
        self.must("alex-phone", "admin.account.disable", self.account_id("team-reviewer"), {})
        self.assertEqual(403, self.get("/api/v1/session", sam["session"])[0])
        self.must("alex-phone", "admin.account.enable", self.account_id("team-reviewer"), {})
        self.assertEqual(401, self.get("/api/v1/session", sam["session"])[0])                  # enabling does not bring a sign-in back
        again = self.log_in("team-reviewer")
        self.must("alex-phone", "admin.account.remove", self.account_id("team-reviewer"), {})
        status, _h, body = self.get("/api/v1/session", again["session"])
        self.assertEqual(403, status)
        self.assertIn("was removed", body["message"])


class OwnAccountTests(PasswordWorld):
    def setUp(self) -> None:
        super().setUp()
        self.sign_up("team-reviewer")
        self.mine = self.log_in("team-reviewer")
        self.name = self.use(self.mine)

    def intent(self, intent: str, target: str, params: dict | None = None, *, key: str | None = None, name: str | None = None):
        who = name or self.name
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type={intent}&target={target}", self.people[who])
        self.assertEqual(200, status, reading)
        envelope = self.service.new_envelope(intent, target, params or {}, idempotency_key=key or "ui-" + os.urandom(8).hex(), precondition_digest=reading["precondition_digest"])
        return self.post(envelope, self.people[who])[0::2]

    def test_changing_the_password_needs_the_current_one_and_ends_the_other_sessions(self) -> None:
        other = self.log_in("team-reviewer")
        status, body = self.intent("account.password.change", "password", {"current_password": "not the password 1", "new_password": OTHER})
        self.assertEqual((422, "FAILED"), (status, body["outcome"]))
        self.assertIn("current password was not accepted", body["error"]["message"])
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": "short"})
        self.assertEqual(422, status)
        self.assertIn("at least 12", body["error"]["message"])
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        self.assertEqual(2, body["result"]["other_sessions_ended"])                              # (the sign-in made with the setup code, and the extra one)
        self.assertEqual(401, self.get("/api/v1/session", other["session"])[0])
        self.assertEqual(200, self.get("/api/v1/session", self.mine["session"])[0])
        self.assertEqual(401, self.sign_in("team-reviewer", GOOD)[0])
        self.assertEqual(200, self.sign_in("team-reviewer", OTHER)[0])
        self.assert_no_secret(GOOD, OTHER, "not the password 1")

    def test_the_passwords_are_never_part_of_the_digest_stored_with_the_intent(self) -> None:
        key = "ui-pw-once"
        self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER}, key=key)
        (row,) = [item for item in self.intent_rows() if item["intent_type"] == "account.password.change"]
        digest = row["request_digest"]
        params_with_real = {"current_password": GOOD, "new_password": OTHER}
        envelope = {"intent_type": "account.password.change", "target": "password", "params": params_with_real, "precondition_digest": row["precondition_digest"]}
        stored = self.service.request_digest({**envelope, "params": {"current_password": "x", "new_password": "y"}})
        self.assertEqual(stored, digest)                                                         # any password gives the same stored digest
        real = digest_of({"schema_version": "1.0", "intent_type": "account.password.change", "target": "password", "params": params_with_real, "precondition_digest": row["precondition_digest"]})
        self.assertNotEqual(real, digest)
        self.assertIn("password", " ".join(sorted(SECRET_PARAMS)))
        self.assert_no_secret(GOOD, OTHER)

    def test_a_wrong_current_password_counts_like_a_wrong_sign_in_so_a_stolen_sign_in_cannot_guess(self) -> None:
        for index in range(6):
            self.mono.now += 61.0
            status, body = self.intent("account.password.change", "password", {"current_password": f"guess number {index} here", "new_password": OTHER})
            self.assertEqual(422, status)
        self.assertIn("no attempt is checked", body["error"]["message"])
        self.assertTrue(self.audit("PASSWORD_SIGN_IN_FAILED"))
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER})
        self.assertEqual((422, "FAILED"), (status, body["outcome"]))                             # during the account's wait even the right password is refused unchecked ...
        self.assertIn("no attempt is checked", body["error"]["message"])
        self.mono.now += 31
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))                          # ... and accepted once it is over

    def restrict(self, session: dict) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", (self.principal_of(session), "t", "test"))

    def test_a_read_only_sign_in_can_still_manage_its_own_credentials_and_nothing_else(self) -> None:
        self.restrict(self.mine)
        self.assertEqual(["read"], self.get("/api/v1/session", self.mine["session"])[2]["scopes"])
        other = self.log_in("team-reviewer")
        status, body = self.intent("account.sessions.end_others", "others", {})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        self.assertEqual(401, self.get("/api/v1/session", other["session"])[0])
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        status, body = self.intent("account.authenticator.begin", "authenticator", {"password": OTHER})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        # work and admin changes stay refused, at the gate and before any body beyond the small limit is read
        status, _h, refused = self.post(self.service.new_envelope("work.submit", "work", {"request": "x"}), self.mine["session"])
        self.assertEqual(403, status)
        self.assertIn("only the 'read' scope", refused["message"])
        self.assertIn("except changes to your own password", refused["message"])
        status, _h, refused = self.post(self.service.new_envelope("request.cancel", "rq-0123456789abcdef", {}, precondition_digest="0" * 64), self.mine["session"])
        self.assertEqual(403, status)
        big = self.service.new_envelope("account.password.change", "password", {"current_password": "x" * 250, "new_password": "y" * 250, "padding": "z" * 6000})
        self.assertEqual(403, self.post(big, self.mine["session"])[0])                          # (refused at the gate before its body is read)

    def test_a_read_only_device_token_of_a_person_may_do_the_same_and_an_automation_token_may_not(self) -> None:
        self.sign_up("Alex")
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER}, name="alex-reader")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        status, _h, refused = self.post(self.service.new_envelope("task.cancel", "T1", {}), self.people["alex-reader"])
        self.assertEqual(403, status)
        robot_envelope = self.service.new_envelope("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER}, precondition_digest="0" * 64)
        reader_robot, _ = self.token_principal("read-robot", "automation", "read")
        status, _h, refused = self.post(robot_envelope, reader_robot)
        self.assertEqual(403, status)                                                              # (read-only automation still cannot submit anything)

    def test_a_missing_key_file_gives_the_network_plain_words_without_a_path_or_a_command(self) -> None:
        self.sign_up("Alex")
        seed = self.enrol("Alex", GOOD)
        self.service.credentials.key_file.path.unlink()
        self.clock.advance(seconds=60)
        status, _h, body = self.sign_in("Alex", GOOD, code=self.current_code(seed))
        self.assertEqual(403, status)
        self.assertEqual(cred.KEY_PUBLIC_WORDS, body["message"])
        for word in ("credential-key", "/", "forgecommand", "clear-authenticator"):
            self.assertNotIn(word, body["message"])
        # starting an authenticator for someone else while those of other accounts are orphaned is refused, in the same plain words
        status, body = self.intent("account.authenticator.begin", "authenticator", {"password": GOOD})
        self.assertEqual(422, status)
        self.assertEqual(cred.KEY_PUBLIC_WORDS + " Nothing was changed.", body["error"]["message"])
        self.assertFalse(self.service.credentials.key_file.path.exists())

    def test_the_authenticator_flow_shows_the_seed_once_and_needs_a_code_to_turn_on(self) -> None:
        key = "ui-auth-begin"
        status, body = self.intent("account.authenticator.begin", "authenticator", {"password": "not the password 1"})
        self.assertEqual(422, status)
        status, _h, reading = self.get("/api/v1/intents/precondition?type=account.authenticator.begin&target=authenticator", self.people[self.name])
        envelope = self.service.new_envelope("account.authenticator.begin", "authenticator", {"password": GOOD}, idempotency_key=key, precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people[self.name])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        once = body["once"]
        secret = once["authenticator_uri"].split("secret=")[1].split("&")[0]
        self.assertTrue(once["qr_svg"].startswith("<svg"))
        self.assertNotIn('"once":', json.dumps(body["result"]))
        self.assertNotIn(secret, json.dumps(body["result"]))
        self.assert_no_secret(secret, once["authenticator_key"])
        status, _h, again = self.post(envelope, self.people[self.name])                                                         # the same request again: a replay of the first
        self.assertEqual((200, True), (status, again["idempotent_replay"]))
        self.assertNotIn('"once":', json.dumps(again))
        self.assertIn("cannot be shown again", again["secret_note"])
        status, body = self.intent("account.authenticator.begin", "authenticator", {"password": GOOD})                           # a new request replaces the pending seed
        self.assertEqual(200, status)
        status, body = self.intent("account.authenticator.confirm", "authenticator", {"code": "000000"})
        self.assertEqual(422, status)
        self.assertIn("code was not accepted", body["error"]["message"])
        row = dict(self.db.query("SELECT * FROM authenticators")[0])
        seed = cred.decrypt_seed(self.service.credentials.key_file.load(), row, self.account_id("team-reviewer"))                  # (the newest begin replaced the pending seed)
        status, body = self.intent("account.authenticator.confirm", "authenticator", {"code": self.current_code(seed)})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        sign_in = self.sign_in("team-reviewer", GOOD)
        self.assertEqual((401, "authenticator_required"), (sign_in[0], sign_in[2]["error"]))
        self.assertIn("6-digit code", sign_in[2]["message"])
        self.mono.now += 31
        self.clock.advance(seconds=31)
        status, _h, answer = self.sign_in("team-reviewer", GOOD, code=self.current_code(seed))
        self.assertEqual((200, "password+authenticator"), (status, answer["method"]))
        self.assertEqual(1, len([row for row in self.audit("SIGN_IN") if json.loads(row["details_json"]).get("method") == "password+authenticator"]))
        self.assert_no_secret(secret, GOOD)

    def test_turning_it_off_needs_the_password(self) -> None:
        self.intent("account.authenticator.begin", "authenticator", {"password": GOOD})
        seed = cred.decrypt_seed(self.service.credentials.key_file.load(), dict(self.db.query("SELECT * FROM authenticators")[0]))
        self.intent("account.authenticator.confirm", "authenticator", {"code": self.current_code(seed)})
        status, body = self.intent("account.authenticator.disable", "authenticator", {"password": "not the password 1"})
        self.assertEqual(422, status)
        status, body = self.intent("account.authenticator.disable", "authenticator", {"password": GOOD})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        self.assertEqual("none", self.service.credentials.status_of(self.account_id("team-reviewer"))["authenticator"])
        self.assertEqual(200, self.sign_in("team-reviewer", GOOD)[0])

    def test_a_person_ends_their_own_sessions_and_never_another_persons(self) -> None:
        other = self.log_in("team-reviewer")
        status, body = self.intent("account.session.end", self.session_id(other), {})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        self.assertEqual(401, self.get("/api/v1/session", other["session"])[0])
        self.sign_up("Alex")
        alex = self.log_in("Alex")
        status, body = self.intent("account.session.end", self.session_id(alex), {})
        self.assertEqual(422, status)
        self.assertIn("no such sign-in session", body["error"]["message"])
        self.assertEqual(200, self.get("/api/v1/session", alex["session"])[0])
        third = self.log_in("team-reviewer")
        status, body = self.intent("account.sessions.end_others", "others", {})
        self.assertEqual(2, body["result"]["sessions_ended"])                                    # (the setup-code sign-in and the third one)
        self.assertEqual(200, self.get("/api/v1/session", self.mine["session"])[0])
        self.assertEqual(401, self.get("/api/v1/session", third["session"])[0])

    def test_ending_the_sign_in_you_are_using_signs_you_out(self) -> None:
        status, body = self.intent("account.session.end", self.session_id(self.mine), {})
        self.assertEqual((200, True), (status, body["result"]["this_one"]))
        self.assertEqual(401, self.get("/api/v1/session", self.mine["session"])[0])

    def test_a_device_with_no_account_and_the_workstation_cannot_use_them_and_nobody_else_can_name_another_account(self) -> None:
        status, _h, body = self.get("/api/v1/intents/precondition?type=account.password.change&target=password", self.people["stray-phone"])
        self.assertEqual(200, status)
        envelope = self.service.new_envelope("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER}, precondition_digest=body["precondition_digest"])
        status, _h, refusal = self.post(envelope, self.people["stray-phone"])
        self.assertEqual(403, status)
        self.assertIn("does not belong to a person's account", refusal["message"])
        status, _h, answer = self.post(self.service.new_envelope("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER, "account": "Alex"},
                                                                  precondition_digest=body["precondition_digest"]), self.people[self.name])
        self.assertEqual(400, status)                                                              # there is no field that names an account
        from forgecommand.intents import IntentForbidden
        with self.assertRaises(IntentForbidden):
            self.service.submit(self.local, self.service.new_envelope("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER},
                                                                      precondition_digest=body["precondition_digest"]))

    def test_a_device_token_of_a_person_may_change_the_password_only_with_the_current_one(self) -> None:
        self.sign_up("Alex")
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER}, name="alex-phone")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        status, body = self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": THIRD}, name="alex-laptop")
        self.assertEqual(422, status)                                                              # the old password no longer opens the door
        status, body = self.intent("account.password.change", "password", {"current_password": "anything at all 1", "new_password": THIRD}, name="team-phone")
        self.assertEqual(422, status)                                                              # a device of another person: the same plain refusal for the wrong password
        self.assertIn("current password was not accepted", body["error"]["message"])

    def test_nothing_secret_reaches_the_audit_trail_or_the_stored_outcomes(self) -> None:
        self.intent("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER})
        self.intent("account.authenticator.begin", "authenticator", {"password": OTHER})
        seed = cred.decrypt_seed(self.service.credentials.key_file.load(), dict(self.db.query("SELECT * FROM authenticators")[0]))
        code = self.current_code(seed)
        self.intent("account.authenticator.confirm", "authenticator", {"code": code})
        recorded = self.everything_recorded()
        for secret in (GOOD, OTHER, code, seed.hex(), base64.b32encode(seed).decode().rstrip("="), self.mine["session"], self.mine["session"].split(".")[2]):
            self.assertNotIn(secret, recorded)
        for row in self.db.query("SELECT result_json,request_digest FROM controller_intents WHERE intent_type LIKE 'account.%'"):
            self.assertNotIn('"once":', row["result_json"] or "")
            self.assertNotIn("qr_svg", row["result_json"] or "")


if __name__ == "__main__":
    unittest.main()
