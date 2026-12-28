"""Stage 17a.4 (D-035): signing in with a password over the private-network listener.

Setup code to first password, wrong name and wrong password (same answer, same work), the F-058 rules for both kinds of credential, sessions as devices of the account (ownership,
project levels, the read-only restriction, Block, admin sessions), sign-out, and the narrow set of paths the listener gained.
"""
from __future__ import annotations

import http.client
import json
import socket
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import credentials as cred
from forgecommand.service import BackgroundServer, CONTENT_SECURITY_POLICY, build_control_socket_server, make_handler
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.password_world import FIREFOX, GOOD, OTHER, SIGN_IN, SIGN_OUT, PasswordWorld
from tests.test_intent_transports import UnixConnection, call


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FirstPasswordTests(PasswordWorld):
    def test_a_setup_code_chooses_the_password_and_signs_in(self) -> None:
        code = self.setup_code("Alex", origin=self.dashboard_origin)
        status, headers, body = self.post_json(SIGN_IN, {"setup_code": code, "password": GOOD, "remember": False}, **{"User-Agent": FIREFOX})
        self.assertEqual(200, status, body)
        self.assertEqual("no-store", headers["cache-control"])
        self.assertNotIn("set-cookie", headers)                                       # no cookies: the credential is sent in a header
        self.assertRegex(body["session"], r"^fcs1\.[0-9a-f]{16}\.[0-9a-f]{64}$")
        self.assertEqual(("Alex", "admin", "password", False), (body["account"]["name"], body["account"]["role"], body["method"], body["remembered"]))
        self.assertEqual(7200, body["idle_limit_seconds"])
        self.assertEqual("Firefox on Linux", body["device"])
        self.assert_no_secret(code, GOOD, body["session"])
        status, _h, again = self.post_json(SIGN_IN, {"setup_code": code, "password": OTHER})   # single use
        self.assertEqual(401, status)
        self.assertIn("setup code was not accepted", again["message"])

    def test_the_session_credential_works_like_a_device_token(self) -> None:
        answer = self.sign_up()
        status, _h, body = self.get("/api/v1/session", answer["session"])
        self.assertEqual(200, status)
        self.assertEqual(("Alex", "admin"), (body["account"]["name"], body["account"]["role"]))
        self.assertEqual("session:" + self.session_id(answer), body["principal_id"])
        self.assertEqual("human", body["principal_kind"])
        self.assertEqual(sorted(["read", "task:review", "task:cancel", "control:switch", "work:submit", "fleet:requalify", "jobs:assign", "machine:approve", "machine:restart-service", "docs:write", "publication:approve", "adapter:lifecycle"]), body["scopes"])
        self.assertEqual("password", body["sign_in"]["kind"])
        self.assertEqual("Firefox on Linux", body["device"])
        self.assertIn("work.submit", body["actions"])
        self.assertTrue(body["admin"])
        self.assertNotIn(answer["session"].split(".")[2], json.dumps(body))
        self.assertEqual(401, self.get("/api/v1/session", "")[0])

    def test_the_first_sign_in_by_code_is_recorded_as_a_sign_in_with_the_method_and_no_secret(self) -> None:
        answer = self.sign_up(agent=FIREFOX, ip="192.168.1.50")
        (row,) = [dict(item) for item in self.audit("SIGN_IN")][-1:]
        details = json.loads(row["details_json"])
        self.assertEqual("session:" + self.session_id(answer), row["actor"])
        self.assertEqual(("Alex", "password", "192.168.1.50", "Firefox on Linux", True), (details["account_name"], details["method"], details["address"], details["device_label"], details["first_password"]))
        self.assert_no_secret(answer["session"], GOOD)
        from forgecommand import timeline
        sentence = timeline.describe(dict(self.audit("SIGN_IN")[-1]))["sentence"]
        self.assertIn("Alex signed in", sentence)
        self.assertIn("192.168.1.50", sentence)

    def test_password_rules_are_checked_by_the_server_with_a_plain_message(self) -> None:
        for password, words in (("short", "at least 12"), ("alex", "at least 12"), ("Password12345", "attackers try first"), ("alexalexalexalex", "repeats the same few")):
            body = {"setup_code": self.setup_code("Alex"), "password": password}
            status, _h, answer = self.post_json(SIGN_IN, body)
            self.assertEqual(400, status, answer)
            self.assertIn(words, answer["message"])
            self.assertIn("Nothing was changed", answer["message"])
        self.assertEqual([], self.db.query("SELECT * FROM password_credentials"))
        self.assertEqual(1, len(self.db.query("SELECT * FROM setup_codes")))                  # the code was not used up by a refused password
        status, _h, answer = self.post_json(SIGN_IN, {"setup_code": "AAAA-AAAA-AAAA-AAAA-AAAA", "password": "short"})
        self.assertEqual(400, status)                                                          # a weak password reads the same whether the code is right or wrong
        self.assertIn("at least 12", answer["message"])


class WrongCredentialTests(PasswordWorld):
    def test_wrong_name_and_wrong_password_get_the_same_answer_with_the_same_work(self) -> None:
        self.sign_up()
        answers = []
        with patch.object(cred, "scrypt_hash", wraps=cred.scrypt_hash) as hashed:
            for name, password in (("Alex", OTHER), ("Nobody", GOOD), ("team-reviewer", GOOD), ("", "")):
                before = hashed.call_count
                status, headers, body = self.sign_in(name, password, ip="192.168.1.60")
                answers.append((status, body.get("error"), body.get("message")))
                self.assertEqual(1, hashed.call_count - before, name)
                self.assertNotIn("set-cookie", headers)
        self.assertEqual(1, len(set(answers)), answers)
        self.assertEqual(401, answers[0][0])
        self.assertIn("name and password were not accepted", answers[0][2])
        self.assertIn("setup code", answers[0][2])

    def test_a_wrong_attempt_is_audited_without_the_name_when_there_is_no_such_account_and_never_the_password(self) -> None:
        self.sign_up()
        self.sign_in("Nobody", "whatever password 123", ip="192.168.1.61")
        self.sign_in("Alex", "another wrong password", ip="192.168.1.62")
        rows = [json.loads(row["details_json"]) for row in self.audit("PASSWORD_SIGN_IN_FAILED")]
        self.assertEqual(2, len(rows))
        self.assertNotIn("account_name", rows[0])
        self.assertEqual("Alex", rows[1]["account_name"])
        recorded = self.everything_recorded()
        for secret in ("whatever password 123", "another wrong password", "Nobody"):
            self.assertNotIn(secret, recorded)

    def test_bad_requests_are_refused_plainly_before_any_check(self) -> None:
        for body, words in (({}, "Send"), ({"name": "Alex"}, "name and a password"), ({"name": "Alex", "password": GOOD, "extra": 1}, "Send"), ({"name": 5, "password": GOOD}, "must be text"),
                            ({"name": "Alex", "password": GOOD, "remember": "yes"}, "true or false"), ({"setup_code": "x", "name": "Alex", "password": GOOD}, "name and a password, or a setup code"),
                            ({"name": "Alex", "password": "x" * 301}, "at most 300")):
            status, _h, answer = self.post_json(SIGN_IN, body)
            self.assertEqual(400, status, body)
            self.assertIn(words, answer["message"], body)
        status, _h, answer = self.post_json(SIGN_IN, [1, 2])
        self.assertEqual(400, status)


class ThrottleTests(PasswordWorld):
    """F-063 (Opus amendment 2026-10-10): for passwords the wait is enforced BEFORE anything is evaluated, per address and per account name, so guessing is bounded; a refused attempt is not counted
    (a wait never grows into a lock), runs no scrypt and reveals nothing.  Device tokens and session credentials keep F-058: a correct one is never held up (tests further down)."""

    def setUp(self) -> None:
        super().setUp()
        self.sign_up()

    def fail(self, name: str = "Alex", ip: str = "10.20.30.40", n: int = 1, password: str | None = None) -> tuple[int, dict]:
        last = (0, {})
        for index in range(n):
            self.mono.now += 61.0                               # (the same wrong password inside a minute is one attempt; these are distinct)
            status, _h, body = self.sign_in(name, password or f"wrong password number {index} {self.mono.now}", ip=ip)
            last = (status, body)
        return last

    def test_the_fifth_wrong_attempt_starts_a_wait_during_which_even_the_right_password_is_refused_with_the_real_retry_after(self) -> None:
        self.assertEqual(401, self.fail(n=4)[0])
        status, body = self.fail(n=1)
        self.assertEqual(429, status)
        self.assertIn("no attempt is checked for the next 10 seconds", body["message"])
        self.assertIn("Nothing is blocked for good", body["message"])
        self.mono.now += 3
        with patch.object(cred, "scrypt_hash", wraps=cred.scrypt_hash) as hashed:
            status, headers, body = self.sign_in("Alex", GOOD, ip="10.20.30.40")
        self.assertEqual((429, "7"), (status, headers["retry-after"]))                        # the real number of seconds left, not a fixed one
        self.assertEqual(0, hashed.call_count)                                                  # nothing was evaluated
        self.assertNotIn("session", body)
        self.mono.now += 8                                                                      # the wait is over
        status, _h, body = self.sign_in("Alex", GOOD, ip="10.20.30.40")
        self.assertEqual(200, status, body)

    def test_one_address_streak_never_holds_other_addresses_when_their_failures_are_spread_out(self) -> None:
        self.fail(n=5)
        self.mono.now += 11
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.20.30.50")[0])                       # (another address: never held by this streak)
        for index in range(4):                                                                  # other addresses, one typo each, spread out: plain refusals, no account-wide wait
            self.assertEqual(401, self.fail(ip="10.20.30.51")[0], index)
        status, body = self.fail(ip="10.20.30.52")
        self.assertEqual(401, status)
        self.assertNotIn("next", body.get("message", ""))

    def test_a_success_does_not_clear_the_address_count(self) -> None:
        self.fail(n=5)
        self.mono.now += 11
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.20.30.40")[0])
        status, body = self.fail()                                                               # the address still owes its streak: one account's success buys no fresh guesses
        self.assertEqual(429, status, body)

    def test_an_attempt_refused_during_a_wait_is_not_counted_so_a_wait_never_grows_into_a_lock(self) -> None:
        self.fail(n=5)
        for index in range(30):
            status, _h, body = self.sign_in("Alex", GOOD if index % 2 else f"spam {index}", ip="10.20.30.40")
            self.assertEqual(429, status)
        counts = {item["address"]: item["failures"] for item in self.service.sign_in_warnings()}
        self.assertEqual({"10.20.30.40": 5, "the account Alex": 5}, counts)                      # thirty refused attempts added nothing
        self.mono.now += 11
        status, _h, body = self.sign_in("Alex", "one more wrong guess", ip="10.20.30.40")
        self.assertEqual(429, status)
        self.assertIn("next 30 seconds", body["message"])                                      # the second step, as if nothing else had happened
        self.mono.now += 31
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.20.30.40")[0])

    def test_waits_follow_the_documented_steps_and_never_exceed_five_minutes(self) -> None:
        seen = []
        for index in range(9):
            status, _h, body = self.sign_in("Alex", f"wrong guess {index}", ip="10.20.30.41")
            if status == 429:
                seconds = int(body["message"].split("next ")[1].split(" second")[0])
                seen.append(seconds)
                self.mono.now += seconds + 1
            else:
                self.mono.now += 1
        self.assertEqual([10, 30, 60, 120, 300], seen)

    def test_an_unknown_name_waits_exactly_like_a_real_one_and_reveals_nothing(self) -> None:
        answers = []
        for name in ("Alex", "Nobody At All"):
            for index in range(5):
                self.mono.now += 1.0
                self.sign_in(name, f"guess number {index} {name}", ip=f"10.9.{len(answers)}.{index + 1}")
            status, headers, body = self.sign_in(name, GOOD, ip="192.168.1.77")                 # the right password for Alex; nothing for the unknown name
            answers.append((status, headers["retry-after"], body["message"].split("Nothing is blocked")[0], sorted(body)))
        self.assertEqual(answers[0], answers[1])
        self.assertEqual(429, answers[0][0])

    def test_an_account_wait_holds_from_other_addresses_but_a_setup_code_still_recovers_the_account(self) -> None:
        for index in range(5):
            self.mono.now += 1.0
            self.sign_in("Alex", f"guess number {index}", ip=f"10.9.8.{index + 1}")             # five addresses, one failure each: the account itself waits
        status, _h, body = self.sign_in("Alex", GOOD, ip="192.168.1.77")
        self.assertEqual(429, status)
        code = self.setup_code("Alex")
        status, _h, answer = self.post_json(SIGN_IN, {"setup_code": code, "password": OTHER}, **{"X-Forwarded-For": "192.168.1.78"})
        self.assertEqual(200, status, answer)                                                   # the account wait does not apply to the setup-code path
        self.mono.now += 121                                                                    # (two quiet minutes end the account-wide wait)
        self.assertEqual(200, self.sign_in("Alex", OTHER, ip="192.168.1.77")[0])

    def test_the_address_wait_holds_the_setup_code_path_too(self) -> None:
        for index in range(5):
            self.mono.now += 1.0
            self.sign_in(f"nobody-{index}", f"guess number {index}", ip="10.9.7.1")
        code = self.setup_code("Alex")
        status, headers, body = self.post_json(SIGN_IN, {"setup_code": code, "password": OTHER}, **{"X-Forwarded-For": "10.9.7.1"})
        self.assertEqual(429, status)
        self.assertIn("Retry-After".lower(), headers)
        self.assertEqual(200, self.post_json(SIGN_IN, {"setup_code": code, "password": OTHER}, **{"X-Forwarded-For": "10.9.7.2"})[0])

    def test_wrong_authenticator_codes_are_counted_and_reach_a_wait(self) -> None:
        seed = self.enrol("Alex", GOOD)
        self.clock.advance(seconds=60)
        for index in range(4):
            self.mono.now += 61.0                                                                   # (61 s apart: never three within two minutes, so only this count is seen)
            status, _h, body = self.sign_in("Alex", GOOD, code=f"00000{index + 1}", ip="10.9.6.1")           # the right password, a different wrong code each time
            self.assertEqual((401, "unauthenticated"), (status, body["error"]))
        self.mono.now += 61.0
        status, _h, body = self.sign_in("Alex", GOOD, code="000009", ip="10.9.6.1")
        self.assertEqual(429, status)                                                               # the fifth wrong code started a wait
        status, _h, body = self.sign_in("Alex", GOOD, code=self.current_code(seed), ip="10.9.6.1")
        self.assertEqual(429, status)                                                               # during it the right code is refused unchecked
        self.mono.now += 11
        status, _h, answer = self.sign_in("Alex", GOOD, code=self.current_code(seed), ip="10.9.6.1")
        self.assertEqual((200, "password+authenticator"), (status, answer["method"]))
        self.assertTrue(self.audit("PASSWORD_SIGN_IN_FAILED"))

    def test_the_same_wrong_code_again_is_one_attempt_but_each_new_wrong_code_counts(self) -> None:
        self.enrol("Alex", GOOD)
        self.clock.advance(seconds=60)
        for _ in range(6):
            self.sign_in("Alex", GOOD, code="000001", ip="10.9.5.1")
        self.assertEqual([], self.service.sign_in_warnings())                                      # one attempt, however often it is sent
        for index in range(2, 6):
            self.mono.now += 61.0                                                                   # (61 s apart: never three within two minutes, so each one counts)
            self.sign_in("Alex", GOOD, code=f"00000{index}", ip="10.9.5.1")
        self.assertTrue(any(item["address"] == "the account Alex" and item["failures"] >= 5 for item in self.service.sign_in_warnings()))

    def test_flooding_the_trackers_with_thousands_of_names_cannot_hide_a_wait(self) -> None:
        for index in range(5):
            self.mono.now += 1.0
            self.sign_in("Alex", f"guess number {index}", ip=f"10.9.4.{index + 1}")
        self.assertEqual(429, self.sign_in("Alex", GOOD, ip="192.168.1.77")[0])
        for index in range(2000):                                                                  # two thousand other names and addresses fail once each
            self.service.account_tracker.failed(f"account:flood-{index}", key=f"k{index}")
            self.service.password_tracker.failed(f"172.16.{index // 250}.{index % 250}", key=f"k{index}")
        status, headers, body = self.sign_in("Alex", GOOD, ip="192.168.1.77")
        self.assertEqual(429, status, body)
        self.assertTrue(int(headers["retry-after"]) >= 1)
        status, _h, body = self.sign_in("Alex", "another wrong guess", ip="10.9.4.99")
        self.assertEqual(429, status)

    def test_parallel_attempts_for_one_account_are_checked_one_at_a_time(self) -> None:
        import threading
        import time
        state = {"now": 0, "most": 0}
        gate = threading.Lock()
        real = cred.scrypt_hash

        def slow(*args, **kwargs):
            with gate:
                state["now"] += 1
                state["most"] = max(state["most"], state["now"])
            time.sleep(0.15)
            try:
                return real(*args, **kwargs)
            finally:
                with gate:
                    state["now"] -= 1
        results = []

        def attempt(number: int) -> None:
            results.append(self.sign_in("Alex", f"parallel wrong guess {number}", ip=f"10.8.{number}.1")[0])
        with patch.object(cred, "scrypt_hash", slow):
            threads = [threading.Thread(target=attempt, args=(number,)) for number in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(1, state["most"])                                                         # never two checks of the same account at once
        self.assertEqual(8, len(results))
        self.assertIn(401, results)
        self.assertIn(429, results)                                                                # the others were refused unchecked
        self.mono.now += 400                                                                       # (whatever wait the failures started is over)
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.8.99.1")[0])

    def test_the_wait_applies_to_changing_a_password_with_a_session_too(self) -> None:
        session = self.log_in(ip="192.168.1.90")
        name = self.use(session)
        for index in range(5):
            self.mono.now += 1.0
            self.sign_in("Alex", f"guess number {index}", ip=f"10.9.3.{index + 1}")
        status, _h, reading = self.get("/api/v1/intents/precondition?type=account.password.change&target=password", self.people[name])
        envelope = self.service.new_envelope("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER}, precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people[name])
        self.assertEqual(422, status)
        self.assertIn("no attempt is checked", body["error"]["message"])
        self.mono.now += 121
        envelope = self.service.new_envelope("account.password.change", "password", {"current_password": GOOD, "new_password": OTHER}, precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people[name])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))

    def test_the_same_wrong_password_sent_again_within_a_minute_is_one_attempt(self) -> None:
        for _ in range(8):
            status, _h, body = self.sign_in("Alex", "the very same wrong password", ip="10.20.30.42")
        self.assertEqual(401, status)
        self.assertEqual([], self.audit("SIGN_IN_REPEATED_FAILURES"))

    def test_the_first_wait_is_recorded_once_naming_the_address_and_the_status_page_warns_administrators_only(self) -> None:
        for _ in range(7):
            self.mono.now += 61.0                                             # (61 s apart: never three within two minutes, so each one counts)
            self.sign_in("Alex", f"wrong {self.mono.now}", ip="10.20.30.43")
        rows = [json.loads(row["details_json"]) for row in self.audit("SIGN_IN_REPEATED_FAILURES")]
        self.assertTrue(any(item["client"] == "10.20.30.43" for item in rows))
        self.assertTrue(any(item["client"] == "the account Alex" for item in rows))
        warnings = self.service.sign_in_warnings()
        self.assertTrue(any(item["address"] == "10.20.30.43" for item in warnings))
        self.assertTrue(any(item["address"] == "the account Alex" for item in warnings))
        self.assertNotIn("Nobody", json.dumps(warnings))
        for _ in range(6):                                                    # a name that is not an account (a password typed into the wrong box) is never named
            self.mono.now += 11.0
            self.sign_in("hunter2 is my password", "wrong password guess", ip="10.20.30.44")
        self.assertNotIn("hunter2", json.dumps(self.service.sign_in_warnings()))
        self.assertNotIn("hunter2", self.everything_recorded())

    def test_nothing_is_blocked_for_good(self) -> None:
        for _ in range(8):
            self.mono.now += 11.0
            self.sign_in("Alex", f"wrong {self.mono.now}", ip="10.20.30.45")
        self.mono.now += 600
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.20.30.45")[0])
        self.mono.now += 3600
        status, _h, body = self.sign_in("Alex", "wrong after a long quiet", ip="10.20.30.45")
        self.assertEqual(401, status)                                          # the streak has expired: an ordinary refusal again

    def test_a_request_without_any_credential_is_not_a_failed_sign_in(self) -> None:
        for _ in range(8):
            status, _h, _b = self.get("/api/v1/session", "", **{"X-Forwarded-For": "10.20.30.46"})
            self.assertEqual(401, status)
        self.assertEqual(0, len(self.audit("AUTHENTICATION_FAILED")))
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.20.30.46")[0])

    def test_a_valid_session_is_never_held_up_by_a_wait_and_a_wrong_one_counts_like_a_wrong_token(self) -> None:
        answer = self.log_in(ip="10.20.30.47")
        wrong = "fcs1." + "0" * 16 + "." + "1" * 64
        for index in range(6):
            self.mono.now += 61.0
            self.get("/api/v1/session", f"fcs1.{index:016x}." + "2" * 64, **{"X-Forwarded-For": "10.20.30.47"})
        self.assertEqual(429, self.get("/api/v1/session", wrong, **{"X-Forwarded-For": "10.20.30.47"})[0])
        status, _h, body = self.get("/api/v1/session", answer["session"], **{"X-Forwarded-For": "10.20.30.47"})
        self.assertEqual(200, status, body)

    def test_a_valid_device_token_is_never_held_up_either(self) -> None:
        for index in range(6):
            self.mono.now += 61.0
            self.get("/api/v1/session", "fct1." + f"{index:016x}" + "." + "3" * 64, **{"X-Forwarded-For": "10.20.30.48"})
        self.assertEqual(429, self.get("/api/v1/session", "fct1." + "9" * 16 + "." + "4" * 64, **{"X-Forwarded-For": "10.20.30.48"})[0])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alex-phone"], **{"X-Forwarded-For": "10.20.30.48"})[0])

    def test_an_ended_session_is_a_plain_ended_message_and_not_a_failed_attempt(self) -> None:
        answer = self.log_in(ip="10.20.30.49")
        self.service.credentials.end_session(self.session_id(answer), actor="x", reason="test")
        for _ in range(8):
            self.mono.now += 61.0
            status, _h, body = self.get("/api/v1/session", answer["session"], **{"X-Forwarded-For": "10.20.30.49"})
            self.assertEqual((401, "session_ended"), (status, body["error"]))
        self.assertIn("Sign in again", body["message"])
        self.assertEqual(0, len(self.audit("AUTHENTICATION_FAILED")))
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.20.30.49")[0])

    def test_a_session_credential_and_a_device_token_cannot_be_mistaken_for_each_other(self) -> None:
        answer = self.log_in()
        token = self.people["alex-phone"]
        swapped_session = "fct1." + answer["session"].split(".", 1)[1]
        swapped_token = "fcs1." + token.split(".", 1)[1]
        for bad in (swapped_session, swapped_token):
            self.assertEqual(401, self.get("/api/v1/session", bad)[0], bad[:12])
        self.assertEqual(200, self.get("/api/v1/session", token)[0])
        self.assertEqual(200, self.get("/api/v1/session", answer["session"])[0])


class OwnerIsNeverLockedOutByOneGuessTests(PasswordWorld):
    """A single bad password never locks the owner out: an address that failed for an account keeps its own growing wait, and every address waits for that account only
    while three or more attempts for the name failed within two minutes (from any addresses), and only for as long as that holds."""

    def setUp(self) -> None:
        super().setUp()
        self.sign_up()

    def guess(self, ip: str, text: str) -> int:
        self.mono.now += 1.0
        return self.sign_in("Alex", f"wrong guess {text}", ip=ip)[0]

    def test_one_bad_guess_from_another_address_does_not_delay_the_owner(self) -> None:
        self.assertEqual(401, self.guess("10.60.0.1", "one"))
        status, headers, body = self.sign_in("Alex", GOOD, ip="192.168.60.7")
        self.assertEqual(200, status, (headers, body))

    def test_two_bad_guesses_within_two_minutes_do_not_delay_the_owner_either(self) -> None:
        self.assertEqual(401, self.guess("10.60.0.1", "one"))
        self.assertEqual(401, self.guess("10.60.0.2", "two"))
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="192.168.60.7")[0])

    def test_a_guesser_repeating_one_bad_guess_after_each_wait_cannot_keep_the_owner_out(self) -> None:
        for index in range(9):                                                                    # the guesser first reaches its longest wait (the owner does not sign in meanwhile)
            status, _h, body = self.sign_in("Alex", f"warm-up wrong guess {index}", ip="10.60.0.9")
            self.mono.now += (int(body["message"].split("next ")[1].split(" second")[0]) if status == 429 else 0) + 1.0
        for round_number in range(6):                                                             # the attack in the finding: one guess every time the wait ends
            self.mono.now += 301.0
            self.sign_in("Alex", f"slow wrong guess {round_number}", ip="10.60.0.9")
            self.assertEqual(200, self.sign_in("Alex", GOOD, ip="192.168.60.7")[0], round_number)

    def test_three_bad_guesses_within_two_minutes_make_every_other_address_wait_until_two_quiet_minutes_pass(self) -> None:
        for index in range(3):
            self.guess(f"10.60.1.{index + 1}", str(index))
        with patch.object(cred, "scrypt_hash", wraps=cred.scrypt_hash) as hashed:
            status, headers, body = self.sign_in("Alex", GOOD, ip="192.168.60.7")
        self.assertEqual(429, status, body)
        self.assertEqual(0, hashed.call_count)                                                    # the wait is enforced before the password is looked at
        self.assertLessEqual(int(headers["retry-after"]), 120)
        self.assertEqual(1, len([row for row in self.audit("SIGN_IN_REPEATED_FAILURES") if json.loads(row["details_json"])["client"] == "the account Alex"]))
        self.mono.now += 121.0                                                                    # two quiet minutes: the rule no longer holds
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="192.168.60.7")[0])

    def test_three_guesses_spread_over_more_than_two_minutes_never_start_the_account_wait(self) -> None:
        for index in range(3):
            self.mono.now += 61.0
            self.sign_in("Alex", f"spread wrong guess {index}", ip=f"10.60.2.{index + 1}")
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="192.168.60.7")[0])

    def test_the_guessing_address_keeps_its_own_growing_wait(self) -> None:
        seen = []
        for index in range(9):
            self.mono.now += 61.0                                                                 # (61 s apart: never three within two minutes, so the account-wide wait stays out of it)
            status, _h, body = self.sign_in("Alex", f"own wrong guess {index}", ip="10.60.3.1")
            if status == 429:
                seen.append(int(body["message"].split("next ")[1].split(" second")[0]))
                self.mono.now += seen[-1]
        self.assertEqual([10, 30, 60, 120, 300], seen)

    def test_changing_a_password_with_a_session_follows_the_same_rule(self) -> None:
        session = self.log_in(ip="192.168.60.8")
        name = self.use(session)

        def change(new: str) -> tuple[int, dict]:
            _s, _h, reading = self.get("/api/v1/intents/precondition?type=account.password.change&target=password", self.people[name])
            envelope = self.service.new_envelope("account.password.change", "password", {"current_password": GOOD, "new_password": new}, precondition_digest=reading["precondition_digest"])
            status, _h, body = self.post(envelope, self.people[name])
            return status, body
        self.guess("10.60.4.1", "one")
        self.guess("10.60.4.2", "two")
        status, body = change(OTHER)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)


class AccountCapHoldsForEveryAddressTests(PasswordWorld):
    """Three bad attempts for an account every two minutes, from any addresses: once three failed within two minutes, every address waits for the account, the addresses that
    failed included, so rotating addresses never buys more guesses.  An address's own growing wait still applies on top."""

    def setUp(self) -> None:
        super().setUp()
        self.sign_up()

    def guess(self, ip: str, text: str) -> int:
        self.mono.now += 1.0
        return self.sign_in("Alex", f"wrong guess {text}", ip=ip)[0]

    def assert_waits_unchecked(self, ip: str, password: str) -> dict:
        with patch.object(cred, "scrypt_hash", wraps=cred.scrypt_hash) as hashed:
            status, headers, body = self.sign_in("Alex", password, ip=ip)
        self.assertEqual(429, status, body)
        self.assertEqual(0, hashed.call_count)                                                    # enforced before the password is looked at
        self.assertLessEqual(int(headers["retry-after"]), 120)
        return headers

    def test_an_address_that_failed_once_waits_after_two_other_addresses_failed_too(self) -> None:
        for ip in ("10.62.0.1", "10.62.0.2", "10.62.0.3"):                                        # X, Y and Z, one failure each within two minutes
            self.guess(ip, ip)
        self.mono.now += 1.0
        self.assert_waits_unchecked("10.62.0.1", "wrong guess from X again")

    def test_one_address_waits_for_the_account_after_three_failures_although_its_own_count_is_below_five(self) -> None:
        self.assertEqual([401, 401], [self.guess("10.62.1.1", "one"), self.guess("10.62.1.1", "two")])
        self.assertEqual(429, self.guess("10.62.1.1", "three"))                                   # the third failure within two minutes starts the account's wait
        self.mono.now += 1.0
        self.assert_waits_unchecked("10.62.1.1", "wrong guess four")

    def test_after_two_quiet_minutes_the_owner_signs_in_from_another_address(self) -> None:
        for ip in ("10.62.2.1", "10.62.2.2", "10.62.2.3"):
            self.guess(ip, ip)
        self.assert_waits_unchecked("192.168.62.7", GOOD)
        self.mono.now += 121.0
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="192.168.62.7")[0])

    def test_the_same_wrong_password_again_within_a_minute_counts_once(self) -> None:
        for ip in ("10.62.3.1", "10.62.3.2", "10.62.3.1"):
            self.mono.now += 5.0
            self.assertEqual(401, self.sign_in("Alex", "the same wrong guess", ip=ip)[0], ip)
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="10.62.3.1")[0])


class SessionAsDeviceTests(PasswordWorld):
    def test_a_session_is_a_device_of_the_account_and_owns_what_it_asks(self) -> None:
        mine = self.log_in_as_alex()
        name = self.use(mine)
        self.accounts.set_owner(REPOSITORY, "Alex", actor="test")   # D-042: asking in an existing project needs edit access, so the person is named its owner first
        asked = self.ask(name, "Tidy the docs")
        phone_ids = self.request_ids("alex-phone")                                  # another device of the same person sees it as the person's own
        self.assertIn(asked["request_id"], phone_ids)
        self.assertIn(asked["request_id"], self.request_ids(name))
        self.assertNotIn(asked["request_id"], self.request_ids("team-phone"))      # the other operator does not
        status, body = self.read("alex-phone", f"/api/v1/requests/{asked['request_id']}")
        self.assertEqual("Alex", body["request"]["asked_by_name"])
        self.assertEqual("Firefox on Linux", body["request"]["asked_from"])
        self.assertEqual(self.principal_of(mine), body["request"]["asked_by"])

    def log_in_as_alex(self) -> dict:
        self.sign_up()
        return self.log_in()

    def test_project_levels_apply_to_a_session_as_to_any_device(self) -> None:
        self.sign_up("team-reviewer")
        sam = self.log_in("team-reviewer")
        name = self.use(sam)
        asked = self.ask("alex-phone", "Alex's own work")
        self.assertNotIn(asked["request_id"], self.request_ids(name))               # no share yet
        self.accounts.grant(REPOSITORY, "team-reviewer", "read", actor="test")
        self.assertIn(asked["request_id"], self.request_ids(name))
        status, body = self.attempt(name, "request.cancel", asked["request_id"], {})
        self.assertEqual(403, status)
        self.assertIn("edit", body["message"])
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="test")
        status, body = self.attempt(name, "request.cancel", asked["request_id"], {"reason": "Canceled in the test"})      # (FC-31.2: a person who may cancel says why)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def test_the_read_only_restriction_applies_to_a_session_and_taking_it_away_gives_it_back(self) -> None:
        self.sign_up("team-reviewer")
        sam = self.log_in("team-reviewer")
        name = self.use(sam)
        self.assertEqual(sorted(["read", "task:review", "task:cancel", "control:switch", "work:submit", "fleet:requalify", "jobs:assign", "machine:approve", "machine:restart-service", "docs:write", "publication:approve", "adapter:lifecycle"]), self.get("/api/v1/session", sam["session"])[2]["scopes"])
        self.sign_up()
        alex = self.log_in()
        alex_name = self.use(alex)
        self.assertEqual(200, self.start_session(alex_name)[0])
        principal = self.principal_of(sam)
        shown = self.preview(alex_name, "admin.device.set_access", principal, {"mode": "read-only"})[1]["preview"]
        self.assertTrue(any("limits only this one sign-in" in line and "change their role or disable the account" in line for line in shown["changes"]))   # S3: said plainly
        self.must(alex_name, "admin.device.set_access", principal, {"mode": "read-only"})
        self.assertEqual(["read"], self.get("/api/v1/session", sam["session"])[2]["scopes"])
        self.assertEqual(403, self.post(self.service.new_envelope("work.submit", "work", {"request": "x"}), sam["session"])[0])
        self.must(alex_name, "admin.device.set_access", principal, {"mode": "full"})
        self.assertIn("work:submit", self.get("/api/v1/session", sam["session"])[2]["scopes"])

    def test_block_on_a_sign_in_disables_the_account_and_the_session_stops_at_once(self) -> None:
        self.sign_up("team-reviewer")
        sam = self.log_in("team-reviewer")
        self.sign_up()
        alex = self.log_in()
        alex_name = self.use(alex)
        self.assertEqual(200, self.start_session(alex_name)[0])
        row = next(item for item in self.audit("SIGN_IN") if item["actor"] == self.principal_of(sam))       # team-reviewer's sign-in
        self.assertEqual(self.principal_of(sam), row["actor"])
        self.must(alex_name, "admin.signin.block", str(row["audit_id"]))
        status, _h, body = self.get("/api/v1/session", sam["session"])
        self.assertEqual(403, status)
        self.assertIn("team-reviewer is disabled", body["message"])
        self.assertEqual("the account was disabled", self.db.query("SELECT ended_reason FROM password_sessions WHERE session_id=?", (self.session_id(sam),))[0][0])
        self.assertEqual(403, self.sign_in("team-reviewer", GOOD)[0])               # (it cannot sign in again either)

    def test_a_disabled_account_cannot_sign_in_and_says_so_only_with_the_right_password(self) -> None:
        self.sign_up("team-reviewer")
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        status, _h, body = self.sign_in("team-reviewer", GOOD)
        self.assertEqual(403, status)
        self.assertIn("disabled", body["message"])
        self.assertIn("forgecommand account enable", body["message"])
        status, _h, body = self.sign_in("team-reviewer", "not the password at all")
        self.assertEqual(401, status)
        self.assertNotIn("disabled", body["message"])

    def test_an_admin_session_can_be_started_on_a_password_sign_in_and_ends_with_it(self) -> None:
        self.sign_up()
        alex = self.log_in()
        name = self.use(alex)
        self.assertEqual(200, self.start_session(name)[0])
        self.assertEqual(200, self.overview(name)[0])
        self.assertEqual("Alex", self.get("/api/v1/session", alex["session"])[2]["admin_page"]["session"]["account"])
        self.mono.now += 15 * 60 + 1                                                  # admin sessions keep their own 15-minute idle rule on top
        self.assertEqual(403, self.overview(name)[0])
        self.assertEqual(200, self.get("/api/v1/session", alex["session"])[0])       # the sign-in itself carries on
        self.assertEqual(200, self.start_session(name)[0])
        self.service.credentials.end_session(self.session_id(alex), actor="x", reason="signed out")
        self.service.admin_sessions.revalidate_all()
        self.assertIn("the sign-in ended", [json.loads(row["details_json"])["ended_because"] for row in self.audit("ADMIN_SESSION_ENDED")])

    def test_an_operator_session_cannot_use_the_admin_page(self) -> None:
        self.sign_up("team-reviewer")
        sam = self.log_in("team-reviewer")
        name = self.use(sam)
        status, body = self.start_session(name)
        self.assertEqual(403, status)
        self.assertIn("operator", body["message"])

    def test_a_session_restricted_to_reading_cannot_start_an_admin_session(self) -> None:
        self.sign_up()
        alex = self.log_in()
        other = self.log_in()
        name, other_name = self.use(alex), self.use(other)
        self.assertEqual(200, self.start_session(name)[0])
        self.must(name, "admin.device.set_access", self.principal_of(other), {"mode": "read-only"})
        status, body = self.start_session(other_name)
        self.assertEqual(403, status)
        self.assertIn("read-only", body["message"])

    def test_admin_changes_name_the_sign_in_in_the_audit_trail_by_its_device(self) -> None:
        self.sign_up()
        alex = self.log_in()
        name = self.use(alex)
        self.start_session(name)
        self.must(name, "admin.account.create", "account", {"name": "team-ops", "role": "operator"})
        created = self.audit("ACCOUNT_CREATED")[-1]
        self.assertEqual(self.principal_of(alex), created["actor"])

    def test_sign_out_ends_the_session_and_only_a_session_can_be_signed_out(self) -> None:
        self.sign_up()
        alex = self.log_in()
        status, _h, body = self.post_json(SIGN_OUT, {}, Authorization="Bearer " + alex["session"])
        self.assertEqual((200, True), (status, body["signed_out"]))
        status, _h, body = self.get("/api/v1/session", alex["session"])
        self.assertEqual((401, "session_ended"), (status, body["error"]))
        self.assertEqual("signed out", self.db.query("SELECT ended_reason FROM password_sessions WHERE session_id=?", (self.session_id(alex),))[0][0])
        status, _h, body = self.post_json(SIGN_OUT, {}, Authorization="Bearer " + self.people["alex-phone"])
        self.assertEqual(400, status)
        self.assertIn("access token", body["message"])
        self.assertEqual(401, self.post_json(SIGN_OUT, {})[0])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alex-phone"])[0])        # a device token is untouched

    def test_device_tokens_and_the_emergency_administrator_keep_working(self) -> None:
        self.sign_up()
        for device in ("alex-phone", "alex-laptop", "team-phone"):
            self.assertEqual(200, self.get("/api/v1/session", self.people[device])[0], device)
        self.assertEqual(200, self.start_session("alex-phone")[0])
        passphrase = self.service.emergency.initialize(actor="local")["passphrase"]
        port = self.loopback()
        status, _h, body = self.lo(port, "POST", "/api/v1/admin/emergency/sign-in", {"passphrase": passphrase})
        self.assertEqual(200, status, body)

    def test_a_device_token_for_a_session_principal_name_cannot_be_issued(self) -> None:
        self.sign_up()
        alex = self.log_in()
        with self.assertRaises(Exception) as refused:
            self.tokens.issue(principal_id=self.principal_of(alex), kind="human", scopes=["read"], expires_in_seconds=3600, actor="x")
        self.assertIn(acc.RESERVED_NEW_DEVICE_WORDS, str(refused.exception))      # (the refusal a new device gets; it names the password sign-in prefix)
        self.assertEqual(200, self.start_session("alex-phone")[0])
        status, body = self.preview("alex-phone", "admin.token.issue", self.principal_of(alex), {"preset": "full", "days": 5, "account": "Alex"})
        self.assertEqual(400, status)
        self.assertIn("session:", body["message"])
        self.assertEqual([], [token for token in self.tokens.list() if token["principal_id"] == self.principal_of(alex)])


class ListenerTests(PasswordWorld):
    def test_the_two_paths_exist_on_the_private_network_listener_only(self) -> None:
        self.sign_up()
        socket_path = self.socket_path()
        self.start(build_control_socket_server(socket_path, database_path=str(self.db.path), safe_settings=None, intents=self.service, state_dir=self.state_dir), "test-socket")
        for path in (SIGN_IN, SIGN_OUT):
            connection = UnixConnection(socket_path)
            self.assertEqual(404, call(connection, "POST", path, body={"name": "Alex", "password": GOOD})[0], path)
        port = self.loopback(emergency=False)
        for path in (SIGN_IN, SIGN_OUT):
            status, _h, _b = self.lo(port, "POST", path, {"name": "Alex", "password": GOOD})
            self.assertEqual(405, status, path)
        port = self.loopback(emergency=True)
        for path in (SIGN_IN, SIGN_OUT):
            self.assertEqual(405, self.lo(port, "POST", path, {"name": "Alex", "password": GOOD})[0], path)

    def test_get_and_other_methods_on_the_sign_in_paths_are_not_found_or_refused(self) -> None:
        for method in ("GET", "PUT", "DELETE"):
            status, _h, _b = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), method, SIGN_IN, headers={"Authorization": "Bearer " + self.people["alex-phone"]})
            self.assertIn(status, {404, 405}, method)

    def test_only_json_small_bodies_and_the_listeners_own_origin_are_accepted(self) -> None:
        self.sign_up()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        status, _h, body = call(connection, "POST", SIGN_IN, headers={"Content-Type": "text/plain"}, body=b'{"name":"Alex","password":"x"}')
        self.assertEqual(400, status)
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", SIGN_IN, body={"name": "Alex", "password": "p" * 5000})
        self.assertEqual(413, status)
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", SIGN_IN, headers={"Origin": "https://evil.example"}, body={"name": "Alex", "password": GOOD})
        self.assertEqual(403, status)
        self.assertIn("Cross-origin", body["message"])
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", SIGN_IN, headers={"Host": "elsewhere.example:80"}, body={"name": "Alex", "password": GOOD})
        self.assertEqual(400, status)
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", SIGN_IN, body=b"{not json")
        self.assertEqual(400, status)

    def test_the_pages_are_static_shells_served_without_a_credential_under_the_strict_policy(self) -> None:
        for path, marker in (("/sign-in", "Sign in with your password"), ("/account", "Your account"), ("/assets/sign-in.js", "'use strict'"), ("/assets/account.js", "'use strict'")):
            status, headers, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path)
            self.assertEqual(200, status, path)
            self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
            self.assertEqual("no-store", headers["cache-control"])
            self.assertIn(marker, body.decode() if isinstance(body, bytes) else json.dumps(body))
        self.assertEqual(401, self.get("/api/v1/account", "")[0])


class AccountViewTests(PasswordWorld):
    def test_the_account_view_shows_the_persons_sign_in_facts_and_no_credential(self) -> None:
        self.sign_up()
        second = self.log_in(agent="Mozilla/5.0 (Linux; Android 14) AppleWebKit Chrome/120 Mobile Safari/537.36")
        status, _h, body = self.get("/api/v1/account", second["session"])
        self.assertEqual(200, status)
        self.assertEqual(("Alex", True, "none"), (body["account"]["name"], body["password"]["set"], body["authenticator"]))
        self.assertEqual({"Firefox on Linux", "Chrome on Android"}, {item["device"] for item in body["sessions"]})
        self.assertEqual(1, sum(1 for item in body["sessions"] if item["this_one"]))
        self.assertEqual("password", body["sign_in"]["kind"])
        text = json.dumps(body)
        for secret in (second["session"], second["session"].split(".")[2]):
            self.assertNotIn(secret, text)
        self.assertNotIn("hash", text)
        status, _h, token_view = self.get("/api/v1/account", self.people["alex-phone"])
        self.assertEqual(("token", 2), (token_view["sign_in"]["kind"], len(token_view["sessions"])))
        status, _h, loose = self.get("/api/v1/account", self.people["stray-phone"])
        self.assertIsNone(loose["account"])
        self.assertEqual([], loose["sessions"])


class TrackerTests(unittest.TestCase):
    """B3: failures live in a fixed array of buckets keyed by a per-process secret, so nothing can push a streak out or stop the counting."""

    def test_memory_is_fixed_and_a_flood_of_names_never_stops_the_counting(self) -> None:
        now = [100.0]
        tracker = acc.SignInTracker(lambda: now[0], sticky=True)
        slots = len(tracker._slots)
        for _ in range(5):
            now[0] += 1
            tracker.failed("account:alex", key=str(now[0]))
        self.assertGreater(tracker.waiting_seconds("account:alex"), 0)
        for index in range(5000):
            outcome = tracker.failed(f"account:flood-{index}", key="k")
            self.assertGreaterEqual(outcome["failures"], 1)                                      # it still counts, whatever else has failed
        self.assertEqual(slots, len(tracker._slots))
        self.assertGreater(tracker.waiting_seconds("account:alex"), 0)                           # the real streak is still there
        self.assertEqual(4096, slots)

    def test_a_collision_only_makes_a_wait_stricter(self) -> None:
        now = [100.0]
        tracker = acc.SignInTracker(lambda: now[0], sticky=True, buckets=1)                         # every key shares the one bucket
        for index in range(5):
            now[0] += 1
            tracker.failed(f"a{index}", key=str(index))
        self.assertGreater(tracker.waiting_seconds("somebody else entirely"), 0)

    def test_succeeded_clears_its_own_key_but_never_a_bucket_another_key_failed_in_last(self) -> None:
        now = [100.0]
        tracker = acc.SignInTracker(lambda: now[0], sticky=True, buckets=1)
        for index in range(5):
            now[0] += 1
            tracker.failed("account:alex", key=str(index))
        self.assertGreater(tracker.waiting_seconds("account:alex"), 0)
        tracker.succeeded("account:alex")
        self.assertEqual(0, tracker.waiting_seconds("account:alex"))
        self.assertEqual(1, tracker.failed("account:alex", key="fresh")["failures"])             # the count starts again from one
        tracker.failed("account:bob", key="b")                                                   # bob failed last in the shared bucket
        tracker.succeeded("account:alex")
        self.assertEqual(3, tracker.failed("account:bob", key="b2")["failures"])                 # nothing was cleared (alex 1 + bob 1 + this one)

    def test_the_index_is_keyed_per_process(self) -> None:
        one, two = acc.SignInTracker(lambda: 0.0), acc.SignInTracker(lambda: 0.0)
        names = [f"n{index}" for index in range(40)]
        self.assertNotEqual([one._index(name) for name in names], [two._index(name) for name in names])

    def test_a_sticky_streak_is_forgotten_one_step_at_a_time(self) -> None:
        now = [100.0]
        tracker = acc.SignInTracker(lambda: now[0], sticky=True)
        seen = []
        for _ in range(8):
            outcome = tracker.failed("a", key=str(now[0]))
            seen.append(outcome["wait_seconds"])
            now[0] += max(outcome["wait_seconds"], 1) + 1
        self.assertEqual([0, 0, 0, 0, 10, 30, 60, 120], seen)
        now[0] += 601                                                                               # one quiet window: the count is forgotten, one step of the level too
        self.assertEqual(120, tracker.failed("a", key="after")["wait_seconds"])                      # (the very next failure waits at once, one step lower: pausing buys no fresh attempts)
        now[0] += 301 + 600 * 6
        self.assertEqual(0, tracker.failed("a", key="much later")["wait_seconds"])                  # a long quiet spell starts again from nothing: nothing is blocked for good
        loose = acc.SignInTracker(lambda: now[0])                                                   # the token tracker (F-058) is unchanged: ten quiet minutes forget everything
        for _ in range(5):
            loose.failed("t", key=str(now[0]))
            now[0] += 1
        now[0] += 601
        self.assertEqual({"failures": 1, "wait_seconds": 0, "first_wait": False}, loose.failed("t", key="later"))


if __name__ == "__main__":
    unittest.main()
