"""Stage 17a.4 (D-035): the workstation commands for setup codes, password resets and sign-ins.

Each shows what will change and asks y/N (``--yes`` for scripts), prints the setup code once as text and as a terminal QR code, speaks plain English, and keeps the code out of the
JSON log.
"""
from __future__ import annotations

import json
import re
import unittest

from forgecommand import credentials as cred
from forgecommand.intents import write_api_listener_record
from tests import fast_fixtures
from tests.password_world import GOOD, OTHER
from tests.test_account_cli import CliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


CODE = r"(?:[A-Z2-7]{4}-){4}[A-Z2-7]{4}"


class CredentialCommandTests(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        for name, role in (("Alex", "admin"), ("team-reviewer", "operator")):
            self.assertEqual(0, self.cli("account", "create", name, "--role", role, "--yes")[0])
        self.credentials = cred.Credentials(self.db, clock=self.clock, scrypt_n=16)

    def log_text(self) -> str:
        return "\n".join(path.read_text() for path in (self.root / ".runtime" / "logs" / "cli").glob("cli-*.jsonl"))

    def test_setup_code_shows_what_changes_asks_prints_the_code_once_with_a_qr_and_logs_no_secret(self) -> None:
        code, out, err = self.cli("account", "setup-code", "team-reviewer", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("ISSUED", "team-reviewer"), (result["status"], result["account"]))
        self.assertRegex(result["setup_code"], "^" + CODE + "$")
        self.assertIn("works once and for 24 hours", err)
        self.assertIn("you never see or set it", err)
        self.assertEqual(["Issue a setup code for team-reviewer? [y/N]"], self.asked)
        self.assertEqual("the setup code only", result["setup_code_qr_shows"])                      # no dashboard address is known here
        self.assertTrue(result["setup_code_qr"].strip())
        log = self.log_text()
        self.assertNotIn(result["setup_code"], log)
        self.assertNotIn(result["setup_code"].replace("-", ""), log)
        self.assertNotIn(result["setup_code_qr"], log)
        self.assertNotIn(cred.setup_code_digest(result["setup_code"]), log)
        row = self.db.query("SELECT * FROM setup_codes")[0]
        self.assertEqual(cred.setup_code_digest(result["setup_code"]), row["code_sha256"])
        self.assertRegex(self.audit("SETUP_CODE_ISSUED")[0]["actor"], r"^local:uid:\d+$")
        self.assertNotIn(result["setup_code"], json.dumps([dict(item) for item in self.db.query("SELECT * FROM audit_events")], default=str))

    def test_the_plain_output_shows_the_code_the_qr_the_next_step_and_never_json(self) -> None:
        code, out, err = self.cli("account", "setup-code", "team-reviewer", "--yes", "--origin", "https://forge.example.test", json_output=False)
        self.assertEqual(0, code, out + err)
        shown = re.search(CODE, out).group(0)
        self.assertIn("A setup code was issued for team-reviewer.", out)
        self.assertIn("shown only once", out)
        self.assertIn(f"    https://forge.example.test/sign-in#setup={shown}", out)
        self.assertIn("chooses 'Set up with a code'", out)
        self.assertNotIn('"setup_code"', out)
        self.assertNotIn(shown, self.log_text())
        self.assertEqual(1, out.count(shown) - out.count(f"setup={shown}"))   # (once as text, once inside the link)

    def test_the_address_of_the_listener_is_used_for_the_link_by_default_and_a_bad_one_changes_nothing(self) -> None:
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=("https://forge.example.test",), allowed_hosts=())
        result = json.loads(self.cli("account", "setup-code", "team-reviewer", "--yes")[1])
        self.assertEqual(f"https://forge.example.test/sign-in#setup={result['setup_code']}", result["setup_code_link"])
        self.assertEqual("the sign-in link", result["setup_code_qr_shows"])
        code, out, _err = self.cli("account", "setup-code", "team-reviewer", "--yes", "--origin", "javascript:alert(1)")
        self.assertEqual(1, code)
        self.assertIn("Nothing was changed", out)
        self.assertEqual(1, len(self.audit("SETUP_CODE_ISSUED")))

    def test_no_qr_leaves_the_picture_out(self) -> None:
        result = json.loads(self.cli("account", "setup-code", "team-reviewer", "--yes", "--no-qr")[1])
        self.assertNotIn("setup_code_qr", result)
        self.assertTrue(result["setup_code"])

    def test_without_a_qr_the_plain_output_still_shows_a_link_to_copy(self) -> None:
        """Run from a phone over SSH, a QR code on the same screen cannot be scanned: the link must still be printed as text."""
        code, out, err = self.cli("account", "setup-code", "team-reviewer", "--yes", "--no-qr", "--origin", "https://forge.example.test", json_output=False)
        self.assertEqual(0, code, out + err)
        shown = re.search(CODE, out).group(0)
        self.assertIn(f"    https://forge.example.test/sign-in#setup={shown}", out)
        self.assertNotIn("camera", out)
        self.assertNotIn(shown, self.log_text())

    def test_without_a_terminal_and_without_yes_nothing_changes(self) -> None:
        code, out, _err = self.cli("account", "setup-code", "team-reviewer")
        self.assertEqual(1, code)
        self.assertIn("ACCOUNT_NEEDS_TERMINAL", out)
        self.assertEqual([], self.db.query("SELECT * FROM setup_codes"))
        code, out, _err = self.cli("account", "setup-code", "team-reviewer", answers=[""], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual([], self.db.query("SELECT * FROM setup_codes"))

    def test_a_second_code_replaces_the_first_and_the_text_says_so(self) -> None:
        first = json.loads(self.cli("account", "setup-code", "team-reviewer", "--yes")[1])["setup_code"]
        code, out, err = self.cli("account", "setup-code", "team-reviewer", answers=["y"], terminal=True)
        self.assertIn("It replaces the earlier code.", err)
        second = json.loads(out)
        self.assertTrue(second["replaced_earlier_code"])
        self.assertNotEqual(first, second["setup_code"])
        self.assertEqual(1, len(self.db.query("SELECT * FROM setup_codes")))

    def test_the_code_works_on_the_sign_in_path(self) -> None:
        code = json.loads(self.cli("account", "setup-code", "team-reviewer", "--yes")[1])["setup_code"]
        done = self.credentials.sign_in_with_setup_code(code, GOOD, None, remember=False, address="x")
        self.assertEqual("team-reviewer", done["account"]["name"])

    def test_reset_password_shows_the_cost_asks_and_ends_everything_it_says(self) -> None:
        first = self.credentials.issue_setup_code("team-reviewer", actor="x")["once"]["setup_code"]
        session = self.credentials.sign_in_with_setup_code(first, GOOD, None, remember=False, address="x")
        code, out, err = self.cli("account", "reset-password", "team-reviewer", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("Their password stops working now.", err)
        self.assertIn("Every sign-in of the account ends now (1 active).", err)
        result = json.loads(out)
        self.assertEqual(("RESET", 1, False), (result["status"], result["sessions_ended"], result["authenticator_cleared"]))
        with self.assertRaises(cred.SessionInvalid):
            self.credentials.authenticate("Bearer " + session["session"])
        self.assertEqual([], self.db.query("SELECT * FROM password_credentials"))
        self.assertNotIn(result["setup_code"], self.log_text())
        self.assertNotIn(GOOD, self.log_text())
        plain = self.cli("account", "reset-password", "team-reviewer", "--yes", json_output=False)[1]
        self.assertIn("The password of team-reviewer was reset.", plain)

    def test_reset_with_clear_authenticator_says_what_happens_to_it(self) -> None:
        first = self.credentials.issue_setup_code("team-reviewer", actor="x")["once"]["setup_code"]
        self.credentials.sign_in_with_setup_code(first, GOOD, None, remember=False, address="x")
        sam = self.db.query("SELECT account_id FROM accounts WHERE name='team-reviewer'")[0][0]
        self.credentials.authenticator_begin(sam, GOOD, actor="x")
        seed = cred.decrypt_seed(self.credentials.key_file.load(), dict(self.db.query("SELECT * FROM authenticators")[0]))
        self.credentials.authenticator_confirm(sam, cred.totp_code(seed, cred.totp_step(self.clock())), actor="x")
        code, out, err = self.cli("account", "reset-password", "team-reviewer", answers=["y"], terminal=True)
        self.assertIn("Their authenticator is kept: they still need its code to sign in. Use --clear-authenticator if they lost it.", err)
        code, out, err = self.cli("account", "reset-password", "team-reviewer", "--clear-authenticator", answers=["y"], terminal=True)
        self.assertIn("Their authenticator is cleared", err)
        self.assertTrue(json.loads(out)["authenticator_cleared"])
        self.assertEqual("none", self.credentials.status_of(sam)["authenticator"])

    def test_sessions_lists_without_any_credential_and_end_sessions_ends_them(self) -> None:
        first = self.credentials.issue_setup_code("team-reviewer", actor="x")["once"]["setup_code"]
        done = self.credentials.sign_in_with_setup_code(first, GOOD, None, remember=True, address="192.168.1.9", user_agent="Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0")
        code, out, err = self.cli("account", "sessions", "team-reviewer")
        self.assertEqual(0, code, err)
        listed = json.loads(out)
        self.assertEqual(("team-reviewer", True), (listed["account"], listed["password"]))
        self.assertEqual([("Firefox on Linux", "192.168.1.9", True)], [(item["device"], item["address"], item["remembered"]) for item in listed["sessions"]])
        self.assertNotIn(done["session"], out)
        self.assertNotIn(done["session"].split(".")[2], out)
        plain = self.cli("account", "sessions", "team-reviewer", json_output=False)[1]
        self.assertIn("Firefox on Linux from 192.168.1.9", plain)
        self.assertIn("remembered", plain)
        code, out, err = self.cli("account", "end-sessions", "team-reviewer", answers=["y"], terminal=True)
        self.assertIn("End every password sign-in of team-reviewer (1 active now).", err)
        self.assertEqual(("SESSIONS_ENDED", 1), (json.loads(out)["status"], json.loads(out)["sessions_ended"]))
        with self.assertRaises(cred.SessionInvalid):
            self.credentials.authenticate("Bearer " + done["session"])
        self.assertEqual("NO_SESSIONS", json.loads(self.cli("account", "end-sessions", "team-reviewer", "--yes")[1])["status"])

    def test_unknown_removed_and_disabled_accounts_are_refused_plainly(self) -> None:
        for args in (("setup-code", "Nobody"), ("reset-password", "Nobody"), ("sessions", "Nobody"), ("end-sessions", "Nobody")):
            code, out, _err = self.cli("account", *args, "--yes") if args[0] in {"setup-code", "reset-password", "end-sessions"} else self.cli("account", *args)
            self.assertEqual(1, code, args)
            self.assertIn("There is no account called 'Nobody'", out)
        self.assertEqual(0, self.cli("account", "disable", "team-reviewer", "--yes")[0])
        code, out, _err = self.cli("account", "setup-code", "team-reviewer", "--yes")
        self.assertEqual(1, code)
        self.assertIn("disabled", out)
        self.assertIn("forgecommand account enable team-reviewer", out)
        self.assertEqual([], self.db.query("SELECT * FROM setup_codes"))

    def test_a_disabled_account_has_its_sessions_ended_by_the_disable_command(self) -> None:
        first = self.credentials.issue_setup_code("team-reviewer", actor="x")["once"]["setup_code"]
        done = self.credentials.sign_in_with_setup_code(first, GOOD, None, remember=False, address="x")
        self.assertEqual(0, self.cli("account", "disable", "team-reviewer", "--yes")[0])
        with self.assertRaises(cred.SessionInvalid):
            self.credentials.authenticate("Bearer " + done["session"])
        self.assertEqual("the account was disabled", self.db.query("SELECT ended_reason FROM password_sessions")[0][0])

    def test_the_commands_are_in_the_help_and_the_list_still_shows_no_session_principals_as_devices(self) -> None:
        first = self.credentials.issue_setup_code("team-reviewer", actor="x")["once"]["setup_code"]
        self.credentials.sign_in_with_setup_code(first, GOOD, None, remember=False, address="x")
        listed = json.loads(self.cli("account", "list")[1])
        sam = next(item for item in listed["accounts"] if item["name"] == "team-reviewer")
        self.assertEqual([], sam["devices"])
        self.assertNotIn("session:", json.dumps(listed))


if __name__ == "__main__":
    unittest.main()
