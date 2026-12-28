"""Stage 17a.4 (D-035): the credential store without HTTP.

Password rules, the salted scrypt hash and its stored parameters, the constant-time and equal-work paths, setup codes (issue, replace, expiry, single use), sign-in sessions and
their lifetimes, authenticator codes (RFC 6238 vectors, the step tolerance, replay), and the controller key file and the seed encryption (every failure closes).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import stat
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import credentials as cred
from forgecommand.database import Database
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 10, 10, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: int) -> None:
        self.now += timedelta(**kwargs)


GOOD = "purple harbor lantern 47"
ACCOUNT = "ac-0123456789abcdef"
ALSO_GOOD = "tidal river copper window"


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.db = Database(self.state / "controller.sqlite3")
        self.db.migrate()
        self.clock = Clock()
        self.accounts = acc.Accounts(self.db, clock=self.clock)
        self.creds = cred.Credentials(self.db, clock=self.clock, scrypt_n=16)
        self.alex = self.accounts.create("Alex", "admin", actor="test")
        self.sam = self.accounts.create("team-reviewer", "operator", actor="test")

    def audit_text(self) -> str:
        return json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events")], default=str)

    def everything(self) -> str:
        parts = [self.audit_text()]
        for table in ("password_credentials", "setup_codes", "authenticators", "password_sessions", "operator_principals", "account_devices"):
            parts.append(json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str))
        return "\n".join(parts)

    def first_password(self, name: str = "Alex", password: str = GOOD, **kwargs) -> dict:
        code = self.creds.issue_setup_code(name, actor="test")["once"]["setup_code"]
        return self.creds.sign_in_with_setup_code(code, password, kwargs.pop("code", None), remember=kwargs.pop("remember", False), address="192.168.1.20", user_agent=kwargs.pop("user_agent", None))


class PasswordRuleTests(unittest.TestCase):
    def test_length_is_twelve_to_two_hundred_fifty_six(self) -> None:
        self.assertIn("at least 12", cred.password_problem("short one", "Alex"))
        self.assertIn("11 characters", cred.password_problem("elevenchars", "Alex") or "")
        self.assertIsNone(cred.password_problem("violet kettle sunrise", "Alex"))
        self.assertIn("longer than 256", cred.password_problem("violet-kettle-" * 20, "Alex"))
        self.assertIsNone(cred.password_problem("violet kettle sunrise " * 11 + "ab", "Alex"))   # 246 characters

    def test_not_the_account_name_in_any_case_or_spacing(self) -> None:
        self.assertIn("account name", cred.password_problem("Alex Example Name", "alexexamplename"))
        self.assertIn("account name", cred.password_problem("ALEX-EXAMPLE-NAME", "Alex Example Name"))
        self.assertIsNone(cred.password_problem("Alex Example Name2", "Alex Example Name"))

    def test_common_passwords_and_trivial_shapes_are_refused_with_a_reason(self) -> None:
        for weak in ("password1234", "Password12345", "qwertyuiop123", "iloveyou123456", "passwordpassword", "123456789012", "111111111111", "abababababab", "p@ssw0rd1234"):
            with self.subTest(weak):
                problem = cred.password_problem(weak, "Alex")
                self.assertTrue(problem, weak)
        self.assertIn("attackers try first", cred.password_problem("Password12345", "Alex"))
        self.assertIn("simple run of digits", cred.password_problem("345678901234", "Alex"))
        self.assertIn("repeats the same few characters", cred.password_problem("abababababab", "Alex"))

    def test_control_characters_and_non_text_are_refused(self) -> None:
        self.assertIn("control characters", cred.password_problem("violet kettle\tsunrise", "Alex"))
        self.assertTrue(cred.password_problem(None, "Alex"))
        self.assertTrue(cred.password_problem(123456789012, "Alex"))

    def test_the_common_list_is_a_bundled_file_of_a_few_thousand_entries_and_needs_no_network(self) -> None:
        listed = cred.common_passwords()
        self.assertGreaterEqual(len(listed), 2000)
        self.assertIn("password", listed)
        self.assertTrue(all(item == item.lower() for item in listed))

    def test_a_refusal_says_nothing_was_changed(self) -> None:
        with self.assertRaisesRegex(cred.CredentialError, "Nothing was changed"):
            cred.check_password("short", "Alex")


class HashingTests(World):
    def test_only_a_salted_scrypt_hash_with_its_parameters_is_stored_never_the_password(self) -> None:
        self.first_password()
        row = self.db.query("SELECT * FROM password_credentials")[0]
        self.assertEqual((16, 8, 1), (row["scrypt_n"], row["scrypt_r"], row["scrypt_p"]))
        self.assertEqual(64, len(row["hash_hex"]))
        self.assertEqual(32, len(row["salt_hex"]))
        self.assertEqual(bytes.fromhex(row["hash_hex"]), hashlib.scrypt(GOOD.encode(), salt=bytes.fromhex(row["salt_hex"]), n=16, r=8, p=1, dklen=32))
        for needle in (GOOD, GOOD.upper(), base64.b64encode(GOOD.encode()).decode(), hashlib.sha256(GOOD.encode()).hexdigest()):
            self.assertNotIn(needle, self.everything())

    def test_two_people_with_the_same_password_get_different_salts_and_hashes(self) -> None:
        self.first_password("Alex")
        self.first_password("team-reviewer")
        a, b = self.db.query("SELECT salt_hex,hash_hex FROM password_credentials ORDER BY account_id")
        self.assertNotEqual((a["salt_hex"], a["hash_hex"]), (b["salt_hex"], b["hash_hex"]))
        self.assertNotEqual(a["salt_hex"], b["salt_hex"])

    def test_the_production_cost_is_scrypt_n_2_15_r_8_p_1_with_a_16_byte_salt(self) -> None:
        self.assertEqual((2 ** 15, 8, 1), (cred.SCRYPT_N, cred.SCRYPT_R, cred.SCRYPT_P))
        fresh = cred.Credentials(self.db, clock=self.clock)
        self.assertEqual(2 ** 15, fresh._n)
        record = self.creds._hash_new(GOOD)
        self.assertEqual(16, len(bytes.fromhex(record["salt_hex"])))

    def test_a_row_made_with_other_parameters_still_verifies_and_a_damaged_row_fails_closed(self) -> None:
        self.first_password()
        account_id = self.alex["account_id"]
        salt = os.urandom(16)
        stronger = hashlib.scrypt(ALSO_GOOD.encode(), salt=salt, n=32, r=8, p=1, dklen=32, maxmem=128 * 32 * 8 * 4)
        with self.db.transaction() as connection:
            connection.execute("UPDATE password_credentials SET hash_hex=?,salt_hex=?,scrypt_n=32 WHERE account_id=?", (stronger.hex(), salt.hex(), account_id))
        self.assertTrue(self.creds.sign_in("Alex", ALSO_GOOD, None, remember=False, address="a")["session"])
        with self.assertRaises(cred.WrongCredentials):
            self.creds.sign_in("Alex", GOOD, None, remember=False, address="a")
        with self.db.transaction() as connection:
            connection.execute("UPDATE password_credentials SET hash_hex=? WHERE account_id=?", ("0" * 64, account_id))
        with self.assertRaises(cred.WrongCredentials):
            self.creds.sign_in("Alex", ALSO_GOOD, None, remember=False, address="a")

    def test_a_stored_row_asking_for_more_memory_than_the_limit_is_not_run(self) -> None:
        self.first_password()
        with self.db.transaction() as connection:
            connection.execute("UPDATE password_credentials SET scrypt_n=1048576,scrypt_r=32 WHERE account_id=?", (self.alex["account_id"],))
        with patch.object(cred, "scrypt_hash", wraps=cred.scrypt_hash) as hashed:
            with self.assertRaises(cred.WrongCredentials):
                self.creds.sign_in("Alex", GOOD, None, remember=False, address="a")
        self.assertEqual([self.creds._n], [call.args[2] for call in hashed.call_args_list])   # the work done is the standard cost, never the damaged row's

    def test_an_unknown_account_a_wrong_password_and_a_missing_password_each_run_exactly_one_scrypt_and_say_the_same_thing(self) -> None:
        self.first_password("Alex")
        messages = set()
        with patch.object(cred, "scrypt_hash", wraps=cred.scrypt_hash) as hashed, patch.object(cred.hmac, "compare_digest", wraps=hmac.compare_digest) as compared:
            for name, password in (("Alex", "a different password 1"), ("Nobody", GOOD), ("team-reviewer", GOOD), ("", GOOD)):
                before = hashed.call_count
                with self.assertRaises(cred.WrongCredentials) as caught:
                    self.creds.sign_in(name, password, None, remember=False, address="a")
                messages.add(str(caught.exception))
                self.assertEqual(1, hashed.call_count - before, name)
        self.assertEqual(1, len(messages))
        self.assertTrue(compared.call_count >= 1)   # the stored hash is compared in constant time

    def test_unusual_input_is_refused_the_same_way_not_with_an_error(self) -> None:
        for name, password in ((None, GOOD), ("Alex", None), (["Alex"], GOOD), ("Alex", "x" * 5000)):
            with self.subTest(repr(password)[:20]), self.assertRaises(cred.WrongCredentials):
                self.creds.sign_in(name, password, None, remember=False, address="a")


class SetupCodeTests(World):
    def test_a_code_is_shown_once_stored_only_as_a_digest_and_valid_for_24_hours(self) -> None:
        done = self.creds.issue_setup_code("Alex", actor="local-uid-1000", origin="https://forge.example.test")
        code = done["once"]["setup_code"]
        self.assertRegex(code, r"^(?:[A-Z2-7]{4}-){4}[A-Z2-7]{4}$")
        self.assertEqual(f"https://forge.example.test/sign-in#setup={code}", done["once"]["setup_code_link"])
        row = self.db.query("SELECT * FROM setup_codes")[0]
        self.assertEqual(cred.setup_code_digest(code), row["code_sha256"])
        self.assertEqual("2026-10-11T12:00:00+00:00", row["expires_at"])
        for needle in (code, code.replace("-", ""), code.lower()):
            self.assertNotIn(needle, self.everything())
        self.assertTrue(done["secret_shown_once"])
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='SETUP_CODE_ISSUED'")))

    def test_a_new_code_replaces_the_previous_one(self) -> None:
        first = self.creds.issue_setup_code("Alex", actor="a")["once"]["setup_code"]
        second = self.creds.issue_setup_code("Alex", actor="a")
        self.assertTrue(second["replaced_earlier_code"])
        self.assertEqual(1, len(self.db.query("SELECT * FROM setup_codes")))
        with self.assertRaisesRegex(cred.WrongCredentials, "not accepted"):
            self.creds.sign_in_with_setup_code(first, GOOD, None, remember=False, address="a")
        self.assertTrue(self.creds.sign_in_with_setup_code(second["once"]["setup_code"], GOOD, None, remember=False, address="a")["session"])

    def test_a_code_works_once_and_not_after_24_hours(self) -> None:
        code = self.creds.issue_setup_code("Alex", actor="a")["once"]["setup_code"]
        self.creds.sign_in_with_setup_code(code, GOOD, None, remember=False, address="a")
        with self.assertRaises(cred.WrongCredentials):
            self.creds.sign_in_with_setup_code(code, ALSO_GOOD, None, remember=False, address="a")
        self.assertEqual([], self.db.query("SELECT * FROM setup_codes"))
        late = self.creds.issue_setup_code("team-reviewer", actor="a")["once"]["setup_code"]
        self.clock.advance(hours=24, seconds=1)
        with self.assertRaises(cred.WrongCredentials):
            self.creds.sign_in_with_setup_code(late, GOOD, None, remember=False, address="a")
        self.assertTrue(self.creds.status_of(self.sam["account_id"])["setup_code_expired"])

    def test_the_code_may_be_typed_in_any_case_with_or_without_dashes(self) -> None:
        code = self.creds.issue_setup_code("Alex", actor="a")["once"]["setup_code"]
        self.assertTrue(self.creds.sign_in_with_setup_code(code.lower().replace("-", " "), GOOD, None, remember=False, address="a")["session"])

    def test_a_weak_password_does_not_use_up_the_code(self) -> None:
        code = self.creds.issue_setup_code("Alex", actor="a")["once"]["setup_code"]
        with self.assertRaisesRegex(cred.CredentialError, "at least 12"):
            self.creds.sign_in_with_setup_code(code, "short", None, remember=False, address="a")
        self.assertEqual(1, len(self.db.query("SELECT * FROM setup_codes")))
        self.assertTrue(self.creds.sign_in_with_setup_code(code, GOOD, None, remember=False, address="a")["session"])

    def test_a_disabled_or_removed_account_gets_no_code(self) -> None:
        self.accounts.set_state("team-reviewer", "disabled", actor="a")
        with self.assertRaisesRegex(cred.CredentialError, "disabled"):
            self.creds.issue_setup_code("team-reviewer", actor="a")
        with self.assertRaisesRegex(cred.CredentialError, "no account called"):
            self.creds.issue_setup_code("Nobody", actor="a")
        self.assertEqual([], self.db.query("SELECT * FROM setup_codes"))

    def test_the_first_sign_in_by_code_sets_the_password_ends_nothing_else_and_signs_in(self) -> None:
        result = self.first_password()
        self.assertEqual("password", result["method"])
        self.assertTrue(self.creds.sign_in("alex", GOOD, None, remember=False, address="a")["session"])   # names are not case sensitive
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='SETUP_CODE_USED'")))
        self.assertTrue(json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='SIGN_IN' ORDER BY audit_id LIMIT 1")[0][0])["first_password"])


class SessionTests(World):
    def test_the_credential_is_returned_once_hashed_at_rest_and_the_session_is_a_device_of_the_account(self) -> None:
        result = self.first_password(user_agent="Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0")
        credential = result["session"]
        self.assertRegex(credential, r"^fcs1\.[0-9a-f]{16}\.[0-9a-f]{64}$")
        row = self.db.query("SELECT * FROM password_sessions")[0]
        self.assertEqual(hashlib.sha256(credential.encode()).hexdigest(), row["secret_sha256"])
        self.assertEqual("Firefox on Linux", row["device_label"])
        self.assertEqual("session:" + row["session_id"], row["principal_id"])
        self.assertEqual(self.alex["account_id"], acc.account_of_principal(self.db, row["principal_id"])["account_id"])
        self.assertEqual("human", self.db.query("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (row["principal_id"],))[0][0])
        self.assertNotIn(credential, self.everything())
        self.assertNotIn(credential.split(".")[2], self.everything())

    def test_twelve_hours_absolute_two_hours_idle(self) -> None:
        credential = self.first_password()["session"]
        header = "Bearer " + credential
        for _ in range(6):                                          # used every 1 h 59 min, so the idle limit never ends it ...
            self.clock.advance(hours=1, minutes=59)
            self.assertTrue(self.creds.authenticate(header))
        self.clock.advance(hours=1, minutes=59)                     # ... but twelve hours in all is the end (13 h 53 min)
        with self.assertRaises(cred.SessionInvalid) as caught:
            self.creds.authenticate(header)
        self.assertEqual("expired", caught.exception.kind)

    def test_idle_for_two_hours_ends_it(self) -> None:
        header = "Bearer " + self.first_password()["session"]
        self.clock.advance(hours=2, seconds=1)
        with self.assertRaises(cred.SessionInvalid) as caught:
            self.creds.authenticate(header)
        self.assertEqual("idle", caught.exception.kind)
        with self.assertRaises(cred.SessionInvalid) as again:
            self.creds.authenticate(header)
        self.assertEqual("ended", again.exception.kind)
        self.assertEqual("it was idle too long", self.db.query("SELECT ended_reason FROM password_sessions")[0][0])

    def test_remembered_is_thirty_days_absolute_and_seven_days_idle(self) -> None:
        result = self.first_password(remember=True)
        header = "Bearer " + result["session"]
        self.assertEqual(7 * 86400, result["idle_limit_seconds"])
        for _week in range(4):
            self.clock.advance(days=6)
            self.assertTrue(self.creds.authenticate(header))          # used within a week each time ...
        self.clock.advance(days=6)
        with self.assertRaises(cred.SessionInvalid):                  # ... yet thirty days in all is the end
            self.creds.authenticate(header)

    def test_a_remembered_sign_in_unused_for_a_week_ends(self) -> None:
        header = "Bearer " + self.first_password(remember=True)["session"]
        self.clock.advance(days=8)
        with self.assertRaises(cred.SessionInvalid) as caught:
            self.creds.authenticate(header)
        self.assertEqual("idle", caught.exception.kind)

    def test_a_wrong_secret_or_unknown_id_is_the_same_unknown_refusal(self) -> None:
        credential = self.first_password()["session"]
        head, session_id, secret = credential.split(".")
        for bad in (f"{head}.{session_id}.{'0' * 64}", f"{head}.{'1' * 16}.{secret}", "Bearer x", "fcs1.short"):
            with self.subTest(bad), self.assertRaises(cred.SessionInvalid) as caught:
                self.creds.authenticate(bad if bad.startswith("Bearer") else "Bearer " + bad)
            self.assertEqual("unknown", caught.exception.kind)
        with self.assertRaises(cred.SessionInvalid):
            self.creds.authenticate(None)

    def test_a_device_token_credential_is_not_a_session_credential(self) -> None:
        with self.assertRaises(cred.SessionInvalid):
            self.creds.authenticate("Bearer fct1." + "a" * 16 + "." + "b" * 64)

    def test_sign_out_and_ending_one_or_all_other_sessions(self) -> None:
        one, two, three = (self.creds.sign_in("Alex", GOOD, None, remember=False, address="a") if i else self.first_password() for i in range(3))
        self.assertEqual(3, len(self.creds.sessions_of(self.alex["account_id"])))
        self.creds.end_session(one["session_id"], actor="x", reason="signed out", account_id=self.alex["account_id"])
        with self.assertRaises(cred.SessionInvalid) as caught:
            self.creds.authenticate("Bearer " + one["session"])
        self.assertEqual("ended", caught.exception.kind)
        with self.db.transaction() as connection:
            self.assertEqual(1, self.creds.end_sessions_in(connection, self.alex["account_id"], actor="x", reason="others", keep=two["session_id"]))
        self.assertTrue(self.creds.authenticate("Bearer " + two["session"]))
        with self.assertRaises(cred.SessionInvalid):
            self.creds.authenticate("Bearer " + three["session"])
        with self.assertRaisesRegex(cred.CredentialError, "no such sign-in session"):
            self.creds.end_session(two["session_id"], actor="x", reason="r", account_id=self.sam["account_id"])   # a person ends only their own

    def test_disabling_removing_or_resetting_ends_the_sessions(self) -> None:
        a = self.first_password("Alex")["session"]
        s = self.first_password("team-reviewer")["session"]
        self.accounts.set_state("team-reviewer", "disabled", actor="x")
        with self.assertRaises(cred.SessionInvalid) as caught:
            self.creds.authenticate("Bearer " + s)
        self.assertIn(caught.exception.kind, {"ended", "disabled"})
        self.assertEqual("the account was disabled", self.db.query("SELECT ended_reason FROM password_sessions WHERE account_id=?", (self.sam["account_id"],))[0][0])
        self.creds.issue_setup_code("Alex", actor="x", reset=True)
        with self.assertRaises(cred.SessionInvalid):
            self.creds.authenticate("Bearer " + a)
        self.assertEqual([], self.db.query("SELECT * FROM password_credentials WHERE account_id=?", (self.alex["account_id"],)))   # the old password stopped working at once

    def test_a_disabled_account_with_a_live_session_is_refused_at_the_next_request_with_a_plain_message(self) -> None:
        header = "Bearer " + self.first_password("team-reviewer")["session"]
        with self.db.transaction() as connection:   # (a change made by another process, not through Accounts.set_state)
            connection.execute("UPDATE accounts SET state='disabled' WHERE name='team-reviewer'")
        with self.assertRaisesRegex(cred.SessionInvalid, "team-reviewer is disabled") as caught:
            self.creds.authenticate(header)
        self.assertEqual("disabled", caught.exception.kind)

    def test_the_sweep_ends_what_ran_out_and_audits_it_once(self) -> None:
        self.first_password("Alex")
        self.clock.advance(hours=3)
        self.assertEqual(1, self.creds.sweep())
        self.assertEqual(0, self.creds.sweep())
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='PASSWORD_SESSION_ENDED'")))

    def test_at_most_ten_active_sessions_per_account_the_oldest_ends(self) -> None:
        results = [self.first_password()]
        for _ in range(10):
            self.clock.advance(seconds=1)
            results.append(self.creds.sign_in("Alex", GOOD, None, remember=False, address="a"))
        live = {item["session_id"] for item in self.creds.sessions_of(self.alex["account_id"])}
        self.assertEqual(10, len(live))
        self.assertNotIn(results[0]["session_id"], live)

    def test_the_session_view_names_the_device_and_address_but_holds_no_credential(self) -> None:
        self.first_password(user_agent="Mozilla/5.0 (Linux; Android 14) AppleWebKit Chrome/120 Mobile Safari/537.36")
        (view,) = self.creds.sessions_of(self.alex["account_id"])
        self.assertEqual("Chrome on Android", view["device"])
        self.assertEqual("192.168.1.20", view["address"])
        self.assertNotIn("secret", json.dumps(view).lower())
        self.assertNotIn("fcs1", json.dumps(view))

    def test_device_labels_from_user_agents(self) -> None:
        cases = {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36 Edg/120": "Edge on Windows",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605 Version/17 Safari/605.1.15": "Safari on macOS",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605 Version/17 Mobile Safari/604.1": "Safari on iOS",
            "curl/8": "A browser", None: "A browser", "": "A browser"}
        for agent, label in cases.items():
            self.assertEqual(label, cred.device_label_from_agent(agent), agent)


# RFC 6238 appendix B (SHA-1): the secret is the ASCII string "12345678901234567890"
RFC_SEED = b"12345678901234567890"
RFC_VECTORS = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471", 1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"}


class AuthenticatorTests(World):
    def enrol(self, name: str = "Alex") -> tuple[bytes, dict]:
        self.first_password(name)
        account = self.alex if name == "Alex" else self.sam
        begun = self.creds.authenticator_begin(account["account_id"], GOOD, actor="x")
        seed = self.seed_of(account["account_id"])
        self.creds.authenticator_confirm(account["account_id"], cred.totp_code(seed, cred.totp_step(self.clock())), actor="x")
        return seed, begun

    def seed_of(self, account_id: str) -> bytes:
        return cred.decrypt_seed(self.creds.key_file.load(), dict(self.db.query("SELECT * FROM authenticators WHERE account_id=?", (account_id,))[0]), account_id)

    def test_the_rfc_6238_vectors(self) -> None:
        for timestamp, eight in RFC_VECTORS.items():
            self.assertEqual(eight[-6:], cred.totp_code(RFC_SEED, timestamp // 30), timestamp)
            self.assertEqual(timestamp // 30, cred.totp_step(datetime.fromtimestamp(timestamp, UTC)))

    def test_one_step_either_side_is_accepted_two_is_not(self) -> None:
        now = datetime.fromtimestamp(1111111109, UTC)
        step = cred.totp_step(now)
        for offset, accepted in ((-2, False), (-1, True), (0, True), (1, True), (2, False)):
            code = cred.totp_code(RFC_SEED, step + offset)
            self.assertEqual(step + offset if accepted else None, cred.matching_step(RFC_SEED, code, now, -1), offset)

    def test_a_used_step_is_not_accepted_again_and_an_older_one_neither(self) -> None:
        now = datetime.fromtimestamp(1111111109, UTC)
        step = cred.totp_step(now)
        code = cred.totp_code(RFC_SEED, step)
        self.assertEqual(step, cred.matching_step(RFC_SEED, code, now, step - 1))
        self.assertIsNone(cred.matching_step(RFC_SEED, code, now, step))
        self.assertIsNone(cred.matching_step(RFC_SEED, cred.totp_code(RFC_SEED, step - 1), now, step))
        for bad in ("", "12345", "1234567", "abcdef", None, "12 34 5"):
            self.assertIsNone(cred.matching_step(RFC_SEED, bad, now, -1), bad)
        self.assertEqual(step, cred.matching_step(RFC_SEED, " " + code[:3] + " " + code[3:] + " ", now, -1))   # a code may be typed with a space

    def test_enrolment_shows_the_seed_once_as_key_uri_and_qr_and_keeps_it_encrypted(self) -> None:
        self.first_password()
        begun = self.creds.authenticator_begin(self.alex["account_id"], GOOD, actor="x")
        once = begun["once"]
        self.assertTrue(begun["secret_shown_once"])
        uri = once["authenticator_uri"]
        self.assertRegex(uri, r"^otpauth://totp/ForgeCommand:Alex\?secret=[A-Z2-7]{32}&issuer=ForgeCommand$")
        self.assertTrue(once["qr_svg"].startswith("<svg"))
        secret = uri.split("secret=")[1].split("&")[0]
        seed = base64.b32decode(secret)
        self.assertEqual(cred.SEED_BYTES, len(seed))
        self.assertEqual(once["authenticator_key"].replace(" ", ""), secret)
        for needle in (secret, seed.hex(), once["authenticator_key"], base64.b64encode(seed).decode()):
            self.assertNotIn(needle, self.everything())
        row = dict(self.db.query("SELECT * FROM authenticators")[0])
        self.assertEqual("pending", row["state"])
        self.assertEqual(seed, cred.decrypt_seed(self.creds.key_file.load(), row, str(self.alex["account_id"])))
        self.assertNotEqual(seed.hex(), row["ciphertext_hex"])

    def test_the_qr_link_for_a_name_too_long_for_the_largest_code_is_a_plain_error(self) -> None:
        with self.assertRaisesRegex(cred.CredentialError, "too long to draw as a QR code"):
            cred.provisioning_qr("a b " * 30 + "x" * 40, RFC_SEED)
        self.assertEqual("otpauth://totp/ForgeCommand:Alex%20Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ForgeCommand", cred.provisioning_uri("Alex Example", RFC_SEED))

    def test_a_pending_authenticator_does_not_change_sign_in_until_confirmed(self) -> None:
        self.first_password()
        self.creds.authenticator_begin(self.alex["account_id"], GOOD, actor="x")
        self.assertTrue(self.creds.sign_in("Alex", GOOD, None, remember=False, address="a")["session"])
        with self.assertRaises(cred.WrongCredentials):
            self.creds.authenticator_confirm(self.alex["account_id"], "000000", actor="x")
        self.assertEqual("pending", self.creds.status_of(self.alex["account_id"])["authenticator"])

    def test_once_on_sign_in_needs_the_code_and_the_method_says_so(self) -> None:
        seed, _ = self.enrol()
        with self.assertRaises(cred.CodeNeeded):
            self.creds.sign_in("Alex", GOOD, None, remember=False, address="a")
        with self.assertRaises(cred.WrongCredentials) as caught:
            self.creds.sign_in("Alex", GOOD, "000000", remember=False, address="a")
        self.assertEqual(self.creds.refusal_words(), str(caught.exception))                                   # a wrong code reads like a wrong password
        self.clock.advance(seconds=30)
        code = cred.totp_code(seed, cred.totp_step(self.clock()))
        result = self.creds.sign_in("Alex", GOOD, code, remember=False, address="a")
        self.assertEqual("password+authenticator", result["method"])
        with self.assertRaises(cred.WrongCredentials):                                                        # the same code again: replay
            self.creds.sign_in("Alex", GOOD, code, remember=False, address="a")
        self.assertEqual("password+authenticator", json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='SIGN_IN' ORDER BY audit_id DESC LIMIT 1")[0][0])["method"])

    def test_a_wrong_password_never_reveals_that_there_is_an_authenticator(self) -> None:
        self.enrol()
        with self.assertRaises(cred.WrongCredentials):
            self.creds.sign_in("Alex", "not the password 1", None, remember=False, address="a")

    def test_a_missing_key_file_fails_closed_and_says_what_to_do(self) -> None:
        seed, _ = self.enrol()
        self.creds.key_file.path.unlink()
        code = cred.totp_code(seed, cred.totp_step(self.clock()) + 1)
        with self.assertRaises(cred.SignInUnavailable) as caught:
            self.creds.sign_in("Alex", GOOD, code, remember=False, address="a")
        self.assertEqual(cred.KEY_PUBLIC_WORDS, str(caught.exception))                                   # a person on the network is told no path and no command (S2)
        self.assertNotIn(str(self.creds.key_file.path), str(caught.exception))
        self.assertRegex(caught.exception.detail, "controller key file .* is missing.*reset-password Alex --clear-authenticator")   # the log and the workstation keep the detail
        self.assertEqual([], [row for row in self.db.query("SELECT * FROM password_sessions") if row["created_at"] > "2026-10-10T12:00:01+00:00"])
        with self.assertRaises(cred.WrongCredentials):   # a wrong password is still just a wrong password
            self.creds.sign_in("Alex", "not the password 1", code, remember=False, address="a")

    def test_a_lost_key_file_is_not_silently_replaced_while_authenticators_exist(self) -> None:
        self.enrol()
        self.first_password("team-reviewer")
        self.creds.key_file.path.unlink()
        with self.assertRaisesRegex(cred.KeyUnavailable, "would leave them unusable for good.*reset-password Alex --clear-authenticator"):
            self.creds.authenticator_begin(self.sam["account_id"], GOOD, actor="x")
        self.assertFalse(self.creds.key_file.path.exists())                       # no new key was made
        self.assertEqual("none", self.creds.status_of(self.sam["account_id"])["authenticator"])
        self.creds.clear_authenticator("Alex", actor="local")                       # once the orphans are cleared, a new key may be made
        self.creds.authenticator_begin(self.sam["account_id"], GOOD, actor="x")
        self.assertTrue(self.creds.key_file.path.exists())

    def test_a_replaced_key_file_fails_closed(self) -> None:
        seed, _ = self.enrol()
        path = self.creds.key_file.path
        path.unlink()
        path.write_text(os.urandom(32).hex() + "\n")
        os.chmod(path, 0o600)
        code = cred.totp_code(seed, cred.totp_step(self.clock()) + 1)
        with self.assertRaises(cred.SignInUnavailable) as caught:
            self.creds.sign_in("Alex", GOOD, code, remember=False, address="a")
        self.assertEqual(cred.KEY_PUBLIC_WORDS, str(caught.exception))
        self.assertIn("does not match this controller's key", caught.exception.detail)

    def test_an_administrator_clearing_the_authenticator_lets_the_person_in_with_the_password_alone(self) -> None:
        self.enrol()
        self.creds.key_file.path.unlink()
        self.creds.clear_authenticator("Alex", actor="local")
        self.assertEqual("none", self.creds.status_of(self.alex["account_id"])["authenticator"])
        self.assertEqual("password", self.creds.sign_in("Alex", GOOD, None, remember=False, address="a")["method"])
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='AUTHENTICATOR_CLEARED'")))

    def test_a_reset_with_clear_authenticator_clears_it_and_without_it_keeps_it(self) -> None:
        seed, _ = self.enrol()
        done = self.creds.issue_setup_code("Alex", actor="a", reset=True)
        self.assertFalse(done["authenticator_cleared"])
        self.assertEqual("active", self.creds.status_of(self.alex["account_id"])["authenticator"])
        with self.assertRaises(cred.CodeNeeded):                                    # the setup code also needs the code: possession of the code alone is not enough
            self.creds.sign_in_with_setup_code(done["once"]["setup_code"], GOOD, None, remember=False, address="a")
        self.assertEqual(1, len(self.db.query("SELECT * FROM setup_codes")))        # and a refused try does not spend the setup code
        again = self.creds.issue_setup_code("Alex", actor="a", reset=True, clear_authenticator=True)
        self.assertTrue(again["authenticator_cleared"])
        self.assertEqual("password", self.creds.sign_in_with_setup_code(again["once"]["setup_code"], GOOD, None, remember=False, address="a")["method"])

    def test_turning_it_off_needs_the_password_and_wrong_ones_count_as_wrong_credentials(self) -> None:
        self.enrol()
        with self.assertRaises(cred.WrongCredentials):
            self.creds.authenticator_disable(self.alex["account_id"], "not the password 1", actor="x")
        self.assertEqual("active", self.creds.status_of(self.alex["account_id"])["authenticator"])
        self.assertTrue(self.creds.authenticator_disable(self.alex["account_id"], GOOD, actor="x")["was_set_up"])
        self.assertEqual("none", self.creds.status_of(self.alex["account_id"])["authenticator"])

    def test_starting_needs_the_password_and_an_account_with_one_cannot_start_a_second(self) -> None:
        with self.assertRaisesRegex(cred.WrongCredentials, "no password yet"):
            self.creds.authenticator_begin(self.alex["account_id"], GOOD, actor="x")
        self.enrol()
        with self.assertRaisesRegex(cred.CredentialError, "already has an authenticator"):
            self.creds.authenticator_begin(self.alex["account_id"], GOOD, actor="x")


class KeyFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.key = cred.ControllerKey(self.dir)

    def test_it_is_not_created_by_reading_and_is_created_0600_with_32_random_bytes_when_needed(self) -> None:
        with self.assertRaises(cred.KeyUnavailable):
            self.key.load()
        self.assertFalse(self.key.path.exists())
        first = self.key.load(create=True)
        self.assertEqual(32, len(first))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.key.path).st_mode))
        self.assertEqual(first, self.key.load())
        self.assertEqual("credential-key", self.key.path.name)
        self.assertEqual([], [path.name for path in self.dir.iterdir() if path.name.endswith(".tmp")])

    def test_a_symlink_wrong_permissions_a_directory_or_garbage_are_refused(self) -> None:
        target = self.dir / "elsewhere"
        target.write_text(os.urandom(32).hex() + "\n")
        os.chmod(target, 0o600)
        os.symlink(target, self.key.path)
        with self.assertRaisesRegex(cred.KeyUnavailable, "regular file"):
            self.key.load()
        with self.assertRaisesRegex(cred.KeyUnavailable, "regular file"):
            self.key.load(create=True)
        self.key.path.unlink()
        self.key.path.write_text(os.urandom(32).hex() + "\n")
        os.chmod(self.key.path, 0o640)
        with self.assertRaisesRegex(cred.KeyUnavailable, "mode 0600"):
            self.key.load()
        os.chmod(self.key.path, 0o600)
        self.key.path.write_text("not hex at all\n")
        with self.assertRaisesRegex(cred.KeyUnavailable, "damaged"):
            self.key.load()
        self.key.path.write_text("ab" * 8 + "\n")
        with self.assertRaisesRegex(cred.KeyUnavailable, "damaged"):
            self.key.load()

    def test_two_creators_end_up_with_the_same_key(self) -> None:
        one = cred.ControllerKey(self.dir).load(create=True)
        two = cred.ControllerKey(self.dir).load(create=True)
        self.assertEqual(one, two)


class KeyFileSafetyTests(unittest.TestCase):
    def test_a_pipe_or_a_directory_in_place_of_the_key_file_is_refused_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            key = cred.ControllerKey(temporary)
            os.mkfifo(key.path)
            with self.assertRaisesRegex(cred.KeyUnavailable, "regular file"):     # (opened without blocking and judged on the open file, not on a name that could be swapped)
                key.load()
            key.path.unlink()
            key.path.mkdir()
            with self.assertRaisesRegex(cred.KeyUnavailable, "regular file"):
                key.load()

    def test_the_checks_are_made_on_the_opened_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            key = cred.ControllerKey(temporary)
            key.load(create=True)
            with patch.object(cred.os, "lstat", side_effect=AssertionError("the name must not be trusted")):
                self.assertEqual(32, len(key.load()))


class SeedEncryptionTests(unittest.TestCase):
    KEY = bytes(range(32))
    SEED = bytes(range(100, 120))

    def test_the_documented_construction_exactly(self) -> None:
        nonce = bytes(range(16))
        sealed = cred.encrypt_seed(self.KEY, self.SEED, ACCOUNT, nonce=nonce)
        enc = hmac.new(self.KEY, b"forgecommand-totp-enc", hashlib.sha256).digest()
        mac = hmac.new(self.KEY, b"forgecommand-totp-mac", hashlib.sha256).digest()
        stream = hmac.new(enc, nonce + (0).to_bytes(4, "big"), hashlib.sha256).digest()[:20]
        ciphertext = bytes(a ^ b for a, b in zip(self.SEED, stream))
        self.assertEqual(ciphertext.hex(), sealed["ciphertext_hex"])
        self.assertEqual(hmac.new(mac, b"v2" + ACCOUNT.encode() + b"\0" + nonce + ciphertext, hashlib.sha256).hexdigest(), sealed["tag_hex"])   # the tag covers the account (N1)
        self.assertEqual((2, nonce.hex()), (sealed["version"], sealed["nonce_hex"]))
        self.assertEqual(self.SEED, cred.decrypt_seed(self.KEY, sealed, ACCOUNT))

    def test_a_sealed_seed_cannot_be_moved_to_another_account(self) -> None:
        sealed = cred.encrypt_seed(self.KEY, self.SEED, ACCOUNT)
        with self.assertRaisesRegex(cred.KeyUnavailable, "does not match"):
            cred.decrypt_seed(self.KEY, sealed, "ac-fedcba9876543210")
        with self.assertRaisesRegex(cred.KeyUnavailable, "does not match"):
            cred.decrypt_seed(self.KEY, {**sealed, "account_id": "ac-fedcba9876543210"})        # (a database row of another account carries its own account column)
        self.assertEqual(self.SEED, cred.decrypt_seed(self.KEY, {**sealed, "account_id": ACCOUNT}))
        with self.assertRaisesRegex(cred.KeyUnavailable, "unreadable"):
            cred.decrypt_seed(self.KEY, {**sealed, "version": 1}, ACCOUNT)                       # the first construction (no account in the tag) is no longer read

    def test_a_fresh_random_nonce_each_time(self) -> None:
        a, b = cred.encrypt_seed(self.KEY, self.SEED, ACCOUNT), cred.encrypt_seed(self.KEY, self.SEED, ACCOUNT)
        self.assertNotEqual(a["nonce_hex"], b["nonce_hex"])
        self.assertNotEqual(a["ciphertext_hex"], b["ciphertext_hex"])
        self.assertEqual(16, len(bytes.fromhex(a["nonce_hex"])))

    def test_any_change_a_wrong_key_or_a_malformed_record_fails_closed_before_decrypting(self) -> None:
        sealed = cred.encrypt_seed(self.KEY, self.SEED, ACCOUNT)
        for field in ("nonce_hex", "ciphertext_hex", "tag_hex"):
            changed = dict(sealed)
            raw = bytearray(bytes.fromhex(changed[field]))
            raw[0] ^= 1
            changed[field] = raw.hex()
            with self.subTest(field), self.assertRaises(cred.KeyUnavailable):
                cred.decrypt_seed(self.KEY, changed, ACCOUNT)
        with self.assertRaises(cred.KeyUnavailable):
            cred.decrypt_seed(bytes(32), sealed, ACCOUNT)
        for broken in ({**sealed, "version": 3}, {**sealed, "nonce_hex": "00"}, {**sealed, "ciphertext_hex": "zz"}, {k: v for k, v in sealed.items() if k != "tag_hex"}):
            with self.subTest(str(broken)[:40]), self.assertRaises(cred.KeyUnavailable):
                cred.decrypt_seed(self.KEY, broken, ACCOUNT)

    def test_the_tag_is_checked_in_constant_time_before_anything_is_decrypted(self) -> None:
        sealed = cred.encrypt_seed(self.KEY, self.SEED, ACCOUNT)
        with patch.object(cred.hmac, "compare_digest", wraps=hmac.compare_digest) as compared, patch.object(cred, "_keystream", wraps=cred._keystream) as stream:
            cred.decrypt_seed(self.KEY, sealed, ACCOUNT)
        self.assertGreaterEqual(compared.call_count, 1)
        sealed["tag_hex"] = "00" * 32
        with patch.object(cred, "_keystream", wraps=cred._keystream) as stream:
            with self.assertRaises(cred.KeyUnavailable):
                cred.decrypt_seed(self.KEY, sealed, ACCOUNT)
        self.assertEqual(0, stream.call_count)


class RedactionTests(unittest.TestCase):
    def test_the_log_and_evidence_redaction_knows_the_new_secrets(self) -> None:
        from forgecommand.security import REDACTION_MARKER, redact_text, sensitive_key
        for name in ("setup_code", "setup_code_link", "setup_code_qr", "authenticator_key", "authenticator_uri", "session", "password", "current_password", "new_password"):
            self.assertTrue(sensitive_key(name), name)
        for name in ("session_id", "sessions_ended", "device_label", "authenticator"):
            self.assertFalse(sensitive_key(name), name)
        credential = "fcs1." + "0123456789abcdef." + "ab" * 32
        uri = "otpauth://totp/ForgeCommand:Alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ForgeCommand"
        text = redact_text(f"the browser sent Authorization: Bearer {credential} and scanned {uri} then {credential}")
        self.assertNotIn("0123456789abcdef", text)
        self.assertNotIn("GEZDGNBVGY3TQOJQ", text)
        self.assertIn(REDACTION_MARKER, text)
        self.assertEqual("the setup code is " + REDACTION_MARKER, redact_text("the setup code is otpauth://totp/x?secret=ABC"))


class TimelineWordsTests(unittest.TestCase):
    def test_the_new_events_are_fixed_phrases_that_hold_no_name_code_or_address_beyond_the_known_parts(self) -> None:
        from forgecommand import timeline
        for event, kind in (("SETUP_CODE_ISSUED", "account"), ("SETUP_CODE_USED", "account"), ("PASSWORD_RESET", "account"), ("PASSWORD_CHANGED", "account"),
                            ("AUTHENTICATOR_ENABLED", "account"), ("AUTHENTICATOR_DISABLED", "account"), ("AUTHENTICATOR_CLEARED", "account"), ("AUTHENTICATOR_SETUP_STARTED", "account"),
                            ("PASSWORD_SIGN_IN_FAILED", "signin"), ("PASSWORD_SESSION_ENDED", "signin"), ("PASSWORD_SESSIONS_ENDED", "signin")):
            row = {"audit_id": 1, "occurred_at": "t", "event_type": event, "reason": "secret words ABCD-EFGH", "details_json": json.dumps({"setup_code": "ABCD-EFGH", "client": "10.0.0.5"})}
            described = timeline.describe(row)
            self.assertEqual(kind, described["kind"], event)
            self.assertNotIn("ABCD", described["sentence"])
            self.assertNotIn("secret words", described["sentence"])
        failed = timeline.describe({"audit_id": 1, "occurred_at": "t", "event_type": "PASSWORD_SIGN_IN_FAILED", "reason": "x", "details_json": json.dumps({"client": "10.0.0.5"})})
        self.assertEqual("A password sign-in was refused at 10.0.0.5.", failed["sentence"])
        signed = timeline.describe({"audit_id": 2, "occurred_at": "t", "event_type": "SIGN_IN", "reason": "x",
                                    "details_json": json.dumps({"account_name": "Alex", "device": "session:0123456789abcdef", "device_label": "Firefox on Linux", "address": "10.0.0.5"})})
        self.assertEqual("Alex signed in from Firefox on Linux at 10.0.0.5.", signed["sentence"])


class OwnPasswordTests(World):
    def test_changing_it_needs_the_current_one_and_ends_the_other_sessions_only(self) -> None:
        mine = self.first_password()
        other = self.creds.sign_in("Alex", GOOD, None, remember=False, address="b")
        with self.assertRaises(cred.WrongCredentials):
            self.creds.change_password(self.alex["account_id"], "not the password 1", ALSO_GOOD, actor="x", keep_session=mine["session_id"])
        self.assertTrue(self.creds.authenticate("Bearer " + other["session"]))
        done = self.creds.change_password(self.alex["account_id"], GOOD, ALSO_GOOD, actor="x", keep_session=mine["session_id"])
        self.assertEqual(1, done["other_sessions_ended"])
        self.assertTrue(self.creds.authenticate("Bearer " + mine["session"]))
        with self.assertRaises(cred.SessionInvalid):
            self.creds.authenticate("Bearer " + other["session"])
        with self.assertRaises(cred.WrongCredentials):
            self.creds.sign_in("Alex", GOOD, None, remember=False, address="a")
        self.assertTrue(self.creds.sign_in("Alex", ALSO_GOOD, None, remember=False, address="a")["session"])
        for needle in (GOOD, ALSO_GOOD):
            self.assertNotIn(needle, self.everything())

    def test_the_new_password_follows_the_rules_and_must_differ(self) -> None:
        self.first_password()
        with self.assertRaisesRegex(cred.CredentialError, "at least 12"):
            self.creds.change_password(self.alex["account_id"], GOOD, "short", actor="x", keep_session=None)
        with self.assertRaisesRegex(cred.CredentialError, "same as the current"):
            self.creds.change_password(self.alex["account_id"], GOOD, GOOD, actor="x", keep_session=None)

    def test_an_account_with_no_password_is_told_to_ask_for_a_setup_code(self) -> None:
        with self.assertRaisesRegex(cred.WrongCredentials, "no password yet"):
            self.creds.change_password(self.sam["account_id"], GOOD, ALSO_GOOD, actor="x", keep_session=None)


if __name__ == "__main__":
    unittest.main()
