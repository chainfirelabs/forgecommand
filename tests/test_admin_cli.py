"""Stage 17a.2: `forgecommand admin emergency ...` and the QR code of `forgecommand token issue`.

Each emergency change shows what will change and asks y/N (`--yes` for scripts); the output is plain English; the passphrase is shown once and never
recorded; the JSON is only logged (with the secrets redacted) or opted into.
"""
from __future__ import annotations

import json
import re
import unittest

from forgecommand import cli, intents, qr
from forgecommand import operator_commands as oc
from forgecommand.admin import EmergencyAdmin, normalise_passphrase
from tests import fast_fixtures
from tests.test_account_cli import CliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EmergencyCommandTests(CliWorld):
    def emergency(self) -> EmergencyAdmin:
        return self.service.emergency

    def test_init_shows_what_it_does_asks_then_shows_the_passphrase_once_as_text_and_a_qr_code(self) -> None:
        code, out, err = self.cli("admin", "emergency", "init", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertIsNone(result["address"])                                  # no running controller has recorded its port: no guessed address in --json

        passphrase = result["passphrase"]
        self.assertRegex(passphrase, r"^(?:[A-Z2-7]{4}-){7}[A-Z2-7]{4}$")
        self.assertEqual("CREATED", result["status"])
        self.assertIn("Store it offline", err)
        self.assertEqual(["Set up the emergency administrator? [y/N]"], self.asked)
        self.assertEqual(qr.encode(passphrase).terminal(), result["passphrase_qr"])        # the QR code holds exactly the passphrase
        row = self.emergency().row()
        self.assertEqual("ready", row["state"])
        everything = json.dumps([dict(r) for r in self.db.query("SELECT * FROM audit_events")]) + json.dumps(dict(row))
        self.assertNotIn(passphrase, everything)
        self.assertNotIn(normalise_passphrase(passphrase), everything)
        (audited,) = self.audit("EMERGENCY_ADMIN_INITIALIZED")
        self.assertRegex(audited["actor"], r"^local:uid:\d+$")

    def test_the_plain_output_has_the_passphrase_the_qr_a_clear_explanation_and_runnable_next_steps(self) -> None:
        intents.write_loopback_record(self.state_dir, port=8765)               # what a running controller records
        code, out, err = self.cli("admin", "emergency", "init", "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("The emergency administrator is set up.", out)
        self.assertIn("it is shown only once", out)
        self.assertRegex(out, r"\n    (?:[A-Z2-7]{4}-){7}[A-Z2-7]{4}\n")
        self.assertRegex(out, "[▀▄█]")                                       # the QR code
        self.assertIn("http://127.0.0.1:8765/admin", out)
        self.assertIn("What to do next:", out)
        self.assertIn("forgecommand admin emergency rotate", out)
        self.assertNotIn('"passphrase"', out)

    def test_no_qr_leaves_the_picture_out(self) -> None:
        code, out, _err = self.cli("admin", "emergency", "init", "--yes", "--no-qr", json_output=False)
        self.assertEqual(0, code)
        self.assertNotRegex(out, "[▀▄█]")
        self.assertRegex(out, r"(?:[A-Z2-7]{4}-){7}[A-Z2-7]{4}")

    def test_without_a_terminal_and_without_yes_nothing_changes(self) -> None:
        code, out, _err = self.cli("admin", "emergency", "init")
        self.assertEqual(1, code)
        self.assertIn("ACCOUNT_NEEDS_TERMINAL", out)
        self.assertIn("emergency administrator is a decision for a person at a terminal", out)
        self.assertIsNone(self.emergency().row())

    def test_answering_no_changes_nothing(self) -> None:
        code, out, _err = self.cli("admin", "emergency", "init", answers=[""], terminal=True)
        self.assertEqual(0, code)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertIsNone(self.emergency().row())

    def test_init_refuses_when_one_exists_and_rotate_refuses_when_none_exists(self) -> None:
        code, out, _err = self.cli("admin", "emergency", "rotate", "--yes")
        self.assertEqual(1, code)
        self.assertIn("No emergency administrator is set up yet", out)
        self.assertEqual(0, self.cli("admin", "emergency", "init", "--yes")[0])
        code, out, _err = self.cli("admin", "emergency", "init", "--yes")
        self.assertEqual(1, code)
        self.assertIn("already set up", out)
        self.assertIn("forgecommand admin emergency rotate", out)

    def test_rotate_replaces_the_passphrase_and_the_old_one_stops_working(self) -> None:
        old = json.loads(self.cli("admin", "emergency", "init", "--yes")[1])["passphrase"]
        code, out, err = self.cli("admin", "emergency", "rotate", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        new = json.loads(out)["passphrase"]
        self.assertNotEqual(old, new)
        self.assertIn("The old passphrase stops working at once", err)
        self.assertEqual(1, len(self.audit("EMERGENCY_ADMIN_ROTATED")))
        self.assertNotIn(new, json.dumps([dict(r) for r in self.db.query("SELECT * FROM audit_events")]))
        from forgecommand.admin import PassphraseRejected
        with self.assertRaises(PassphraseRejected):
            self.emergency().sign_in(old, address="127.0.0.1")

    def test_status_says_where_things_stand_in_words_and_changes_nothing(self) -> None:
        code, out, _err = self.cli("admin", "emergency", "status", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("The emergency administrator is not set up.", out)
        self.assertIn("forgecommand admin emergency init", out)
        self.cli("admin", "emergency", "init", "--yes")
        code, out, _err = self.cli("admin", "emergency", "status", json_output=False)
        self.assertIn("Its passphrase is ready to use.", out)
        self.assertIn("It has never been used.", out)
        self.assertNotRegex(out, r"(?:[A-Z2-7]{4}-){7}")
        passphrase = self.emergency().rotate(actor="x")["passphrase"]
        self.emergency().sign_in(passphrase, address="127.0.0.1")
        code, out, _err = self.cli("admin", "emergency", "status", json_output=False)
        self.assertIn("spent", out)
        self.assertIn("has not been acknowledged yet", out)
        self.assertIn("forgecommand admin emergency acknowledge", out)
        self.assertIn("forgecommand admin emergency rotate", out)
        status = json.loads(self.cli("admin", "emergency", "status")[1])
        self.assertEqual((True, True, True), (status["set_up"], status["spent"], status["waiting_for_acknowledgement"]))

    def test_acknowledge_asks_clears_the_notice_and_is_audited(self) -> None:
        self.cli("admin", "emergency", "init", "--yes")
        self.emergency().sign_in(self.emergency().rotate(actor="x")["passphrase"], address="127.0.0.1")
        code, out, err = self.cli("admin", "emergency", "acknowledge", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("ACKNOWLEDGED", json.loads(out)["status"])
        self.assertEqual(["Acknowledge it? [y/N]"], self.asked)
        self.assertFalse(self.emergency().status()["waiting_for_acknowledgement"])
        self.assertRegex(self.audit("EMERGENCY_ADMIN_ACKNOWLEDGED")[0]["actor"], r"^local:uid:\d+$")
        code, out, _err = self.cli("admin", "emergency", "acknowledge", "--yes", json_output=False)
        self.assertIn("nothing changed", out)

    def test_the_cli_log_redacts_the_passphrase_and_its_qr(self) -> None:
        result = {"status": "CREATED", "passphrase": "ABCD-EFGH", "passphrase_qr": "▀▄", "token": "fct1.x", "token_qr": "█", "token_link": "https://x.test/#token=fct1.x", "created_at": "t"}
        logged = cli._redacted([{"result": result}])
        text = json.dumps(logged)
        for secret in ("ABCD-EFGH", "▀", "fct1.x", "█"):
            self.assertNotIn(secret, text)
        self.assertEqual("t", logged[0]["result"]["created_at"])


class TokenQrTests(CliWorld):
    def issue(self, *extra: str, json_output: bool = True) -> tuple[int, str, str]:
        return self.cli("token", "issue", "--principal", "alex-phone", "--kind", "human", "--preset", "dashboard-actions", "--expires-in", "30d", *extra, json_output=json_output)

    def test_a_token_is_followed_by_a_qr_code_of_the_token_when_the_dashboard_address_is_not_known(self) -> None:
        code, out, err = self.issue()
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertIsNone(result["token_link"])
        self.assertEqual("the token only", result["token_qr_shows"])
        self.assertEqual(qr.encode(result["token"]).terminal(), result["token_qr"])

    def test_with_an_origin_the_qr_code_holds_a_sign_in_link_a_phone_camera_opens(self) -> None:
        code, out, err = self.issue("--origin", "https://forge.example.test")
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(f"https://forge.example.test/#token={result['token']}", result["token_link"])
        self.assertEqual(qr.encode(result["token_link"]).terminal(), result["token_qr"])
        self.assertEqual("the sign-in link", result["token_qr_shows"])

    def test_the_plain_output_shows_the_picture_and_explains_what_it_holds(self) -> None:
        code, out, _err = self.issue("--origin", "https://forge.example.test", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Or scan this with the device's camera to sign in (the code holds the sign-in link)", out)
        self.assertRegex(out, "[▀▄█]")
        self.assertIn("Sign-in link: https://forge.example.test/#token=fct1.", out)
        code, out, _err = self.issue(json_output=False)
        self.assertIn("The code holds the token only", out)
        self.assertIn("--origin https://your-dashboard-address", out)
        for line in (line for line in out.splitlines() if "forgecommand" in line):
            self.assertEqual([], oc.placeholder_tokens(line.split("curl")[0]) if "curl" not in line else [], line)

    def test_without_a_qr_the_sign_in_link_is_still_printed_to_copy(self) -> None:
        """Run from a phone over SSH, a QR code on the same screen cannot be scanned: the link must still be printed as text."""
        code, out, _err = self.issue("--no-qr", "--origin", "https://forge.example.test", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Sign-in link: https://forge.example.test/#token=fct1.", out)
        self.assertNotRegex(out, "[▀▄█]")

    def test_no_qr_omits_it_and_a_bad_origin_issues_nothing(self) -> None:
        code, out, _err = self.issue("--no-qr")
        self.assertEqual(0, code)
        self.assertNotIn("token_qr", json.loads(out))
        before = len(self.tokens.list())
        code, out, _err = self.issue("--origin", "javascript:alert(1)")
        self.assertEqual(1, code)
        self.assertIn("Nothing was issued", out)
        self.assertEqual(before, len(self.tokens.list()))

    def test_the_reserved_emergency_name_is_refused_for_a_token_and_for_an_attachment(self) -> None:
        code, out, _err = self.cli("token", "issue", "--principal", "emergency-admin", "--kind", "human", "--preset", "dashboard-read", "--expires-in", "1d")
        self.assertEqual(1, code)
        self.assertIn("reserved for the emergency administrator", out)
        self.assertEqual([], self.db.query("SELECT 1 FROM operator_principals WHERE principal_id='emergency-admin'"))
        self.cli("account", "create", "Alex", "--role", "admin", "--yes")
        code, out, _err = self.cli("account", "attach", "Emergency-phone", "--account", "Alex", "--yes")
        self.assertEqual(1, code)
        self.assertIn("cannot start with", out)

    def test_the_cli_log_never_holds_the_token_or_its_picture(self) -> None:
        code, out, _err = self.issue("--origin", "https://forge.example.test")
        token = json.loads(out)["token"]
        logged = json.dumps(cli._redacted([{"result": json.loads(out)}]))
        self.assertNotIn(token, logged)
        self.assertNotIn(token.split(".")[2], logged)


class EmergencyLinkCommandTests(CliWorld):
    """FC-EMERGENCY-EXEC: `forgecommand admin emergency link` (run with docker compose exec or kubectl exec)."""

    ORIGIN = "https://forge.example.test"

    def setUp(self) -> None:
        super().setUp()
        intents.write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(self.ORIGIN,), allowed_hosts=())   # the dashboard address is a listed one

    def link(self, *args: str, **kwargs):
        return self.cli("admin", "emergency", "link", *args, **kwargs)

    def test_it_shows_a_plan_asks_then_prints_the_link_once_and_the_passphrase_is_untouched(self) -> None:
        code, out, err = self.link("--origin", self.ORIGIN, answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(["Issue the emergency link? [y/N]"], self.asked)
        self.assertIn("works for 10 minutes and once", err)
        self.assertIn("The emergency passphrase is not needed and not changed.", err)
        result = json.loads(out)
        link = result["emergency_link_secret"]
        self.assertRegex(link, r"^https://forge\.example\.test/sign-in#emergency=[A-Za-z0-9_-]{43}$")
        self.assertEqual(("ISSUED", "link", True, False, 10), (result["status"], result["link_form"], result["works_once"], result["replaced_earlier_link"], result["minutes"]))
        self.assertIsNone(self.emergency_row())
        secret = link.split("=", 1)[1]
        self.assertNotIn(secret, json.dumps([dict(r) for r in self.db.query("SELECT * FROM audit_events")]))
        self.assertNotIn(secret, json.dumps([dict(r) for r in self.db.query("SELECT * FROM controller_metadata")]))
        (audited,) = self.audit("EMERGENCY_LINK_ISSUED")
        self.assertRegex(audited["actor"], r"^local:uid:\d+$")
        self.assertEqual("forge.example.test", json.loads(audited["details_json"])["origin_host"])
        self.assertNotIn(secret, json.dumps(cli._redacted([{"result": result}])))           # the CLI log redacts it
        self.assertEqual(200, self.redeem(secret))                                          # and it is redeemable once
        self.assertEqual(401, self.redeem(secret))

    def emergency_row(self):
        return self.service.emergency.row()

    def redeem(self, secret: str) -> int:
        from forgecommand.admin import EmergencyLinkRejected
        try:
            self.service.emergency.redeem_link(secret, address="203.0.113.7")
        except EmergencyLinkRejected:
            return 401
        return 200

    def test_a_declined_plan_or_no_terminal_changes_nothing_and_yes_skips_the_question(self) -> None:
        code, out, _err = self.link("--origin", self.ORIGIN, answers=[""], terminal=True)
        self.assertEqual(("DECLINED", 0), (json.loads(out)["status"], code))
        code, out, _err = self.link("--origin", self.ORIGIN)
        self.assertEqual(1, code)
        self.assertIn("decision for a person at a terminal", out)
        self.assertFalse(self.service.emergency.status()["link_outstanding"])
        self.assertEqual(0, self.link("--origin", self.ORIGIN, "--yes")[0])
        self.assertTrue(self.service.emergency.status()["link_outstanding"])

    def test_a_second_link_replaces_the_first_and_the_plan_says_so(self) -> None:
        first = json.loads(self.link("--origin", self.ORIGIN, "--yes")[1])["emergency_link_secret"].split("=", 1)[1]
        code, out, err = self.link("--origin", self.ORIGIN, answers=["y"], terminal=True)
        self.assertIn("It replaces the link issued earlier", err)
        second = json.loads(out)
        self.assertTrue(second["replaced_earlier_link"])
        self.assertEqual(401, self.redeem(first))
        self.assertEqual(200, self.redeem(second["emergency_link_secret"].split("=", 1)[1]))

    def test_minutes_are_one_to_thirty(self) -> None:
        for bad in ("0", "31", "-5"):
            code, out, _err = self.link("--origin", self.ORIGIN, "--minutes", bad, "--yes")
            self.assertEqual(1, code, bad)
            self.assertIn("--minutes is 1 to 30", out)
        result = json.loads(self.link("--origin", self.ORIGIN, "--minutes", "30", "--yes")[1])
        self.assertEqual(30, result["minutes"])
        self.assertEqual([], self.audit("EMERGENCY_LINK_ISSUED")[1:])

    def test_plain_http_to_another_machine_is_refused_and_loopback_http_is_allowed(self) -> None:
        code, out, _err = self.link("--origin", "http://forge.example.test:8766", "--yes")
        self.assertEqual(1, code)
        self.assertIn("plain http to another machine", out)
        self.assertIn("port-forward to 127.0.0.1", out)
        self.assertEqual([], self.audit("EMERGENCY_LINK_ISSUED"))
        code, out, _err = self.link("--origin", "http://127.0.0.1:8795", "--yes")
        self.assertEqual(0, code, out)
        self.assertTrue(json.loads(out)["emergency_link_secret"].startswith("http://127.0.0.1:8795/sign-in#emergency="))

    def test_an_address_the_controller_does_not_list_is_refused_and_the_outstanding_link_is_unchanged(self) -> None:
        first = json.loads(self.link("--origin", self.ORIGIN, "--yes")[1])["emergency_link_secret"].split("=", 1)[1]
        code, out, _err = self.link("--origin", "https://unlisted.example.test", "--yes")
        self.assertEqual(1, code)
        self.assertIn("api_allow_origins --add https://unlisted.example.test", out)
        self.assertIn("port-forward", out)
        self.assertNotIn(first, out)
        self.assertEqual(1, len(self.audit("EMERGENCY_LINK_ISSUED")))
        self.assertEqual(200, self.redeem(first))                              # still good: nothing was replaced
        self.assertEqual(0, self.link("--origin", "http://localhost:8795", "--yes")[0])
        self.assertEqual(0, self.link("--origin", "https://[::1]:8795", "--yes")[0])

    def test_with_no_origin_the_started_address_is_used_else_the_secret_alone(self) -> None:
        intents.clear_api_listener_record(self.state_dir)
        result = json.loads(self.link("--yes")[1])
        self.assertEqual(("secret_only", None), (result["link_form"], result["origin"]))
        self.assertRegex(result["emergency_link_secret"], r"^[A-Za-z0-9_-]{43}$")
        code, out, _err = self.link("--yes", json_output=False)
        self.assertIn("secret alone", out)
        self.assertIn("Emergency link", out)
        intents.write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=("http://forge.example.test", self.ORIGIN), allowed_hosts=())
        result = json.loads(self.link("--yes")[1])
        self.assertEqual(("link", self.ORIGIN), (result["link_form"], result["origin"]))   # the plain-http origin is skipped

    def test_status_says_whether_a_link_is_outstanding_and_never_shows_it(self) -> None:
        code, out, _err = self.cli("admin", "emergency", "status", json_output=False)
        self.assertIn("No one-time emergency link is outstanding.", out)
        made = json.loads(self.link("--origin", self.ORIGIN, "--yes")[1])
        code, out, _err = self.cli("admin", "emergency", "status", json_output=False)
        self.assertIn("A one-time emergency link is outstanding until", out)
        self.assertNotIn(made["emergency_link_secret"].split("=", 1)[1], out)
        status = json.loads(self.cli("admin", "emergency", "status")[1])
        self.assertEqual((True, made["expires_at"]), (status["link_outstanding"], status["link_expires_at"]))

    def test_acknowledge_clears_the_notice_after_a_link_was_used(self) -> None:
        secret = json.loads(self.link("--origin", self.ORIGIN, "--yes")[1])["emergency_link_secret"].split("=", 1)[1]
        self.assertEqual(200, self.redeem(secret))
        self.assertTrue(json.loads(self.cli("admin", "emergency", "status")[1])["waiting_for_acknowledgement"])
        code, out, _err = self.cli("admin", "emergency", "status", json_output=False)
        self.assertIn("A use of an emergency link has not been acknowledged yet", out)
        self.assertIn("forgecommand admin emergency acknowledge", out)
        code, out, err = self.cli("admin", "emergency", "acknowledge", "--yes")
        self.assertEqual(("ACKNOWLEDGED", 0), (json.loads(out)["status"], code), out + err)
        self.assertFalse(json.loads(self.cli("admin", "emergency", "status")[1])["waiting_for_acknowledgement"])


if __name__ == "__main__":
    unittest.main()
