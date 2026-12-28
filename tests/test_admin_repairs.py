"""Stage 17a.2 repair cycle (F-060, F-061 and the review notes): what the admin page may hand out, who may acknowledge the emergency use, reserved names, sharing as an
administrator, QR addresses, and the smaller fixes (no audit write inside the pipeline's transaction, removed accounts, session-ending words)."""
from __future__ import annotations

import json
import unittest

from forgecommand import accounts as acc
from forgecommand import timeline
from forgecommand.intents import IntentError, TOKEN_PRESETS
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_admin_emergency import EMERGENCY_SESSION_HEADER, SIGN_IN
from tests.test_admin_changes import ChangeWorld

PROJECT = "example/forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ReissueTests(ChangeWorld):
    """F-060: the page replaces a person's token with a preset, never with scopes the workstation granted for something else."""

    def refused_reissue(self, token_id: str) -> str:
        shown = self.preview("alex-phone", "admin.token.reissue", token_id, {"days": 5})
        self.assertEqual(200, shown[0], shown)
        self.assertTrue(shown[1]["preview"]["blocked"], shown)
        error = self.refused("alex-phone", "admin.token.reissue", token_id, {"days": 5})["message"]
        self.assertTrue(error.endswith("Nothing was changed."), error)
        return shown[1]["preview"]["blocked"]

    def count(self) -> int:
        return len(self.tokens.list())

    def test_an_automation_token_is_never_reissued_on_the_page_and_gets_no_secret(self) -> None:
        issued = self.tokens.issue(principal_id="team-robot", kind="automation", scopes=["read", "publication:approve", "admin:tokens"], expires_in_seconds=3600, actor="test")
        before = self.count()
        words = self.refused_reissue(issued["token_id"])
        self.assertIn("automation token", words)
        self.assertIn("at the workstation", words)
        self.assertEqual(before, self.count())
        self.assertEqual("ACTIVE", next(item for item in self.tokens.list() if item["token_id"] == issued["token_id"])["status"])
        item = next(entry for entry in self.overview("alex-phone")[1]["devices"] if entry["token_id"] == issued["token_id"])
        self.assertEqual(("automation", False), (item["kind"], item["can_reissue"]))
        self.assertIn("automation token", item["reissue_note"])
        self.must("alex-phone", "admin.token.revoke", issued["token_id"])                  # revoking one is fine

    def test_a_persons_token_with_scopes_outside_the_presets_is_not_reissued_here(self) -> None:
        for number, scope in enumerate(("publication:approve", "admin:tokens", "machine:abandon", "adapter:lifecycle")):
            with self.subTest(scope):
                device = f"team-ops-{number}"
                issued = self.tokens.issue(principal_id=device, kind="human", scopes=["read", scope], expires_in_seconds=3600, actor="test")
                self.accounts.attach(device, "Alex", actor="test")
                words = self.refused_reissue(issued["token_id"])
                self.assertIn(scope, words)
                self.assertIn("at the workstation", words)
                self.assertEqual("ACTIVE", next(item for item in self.tokens.list() if item["token_id"] == issued["token_id"])["status"])

    def test_a_token_whose_device_has_no_active_account_is_not_reissued_here(self) -> None:
        stray = self.token_id("stray-phone")                                                # belongs to nobody
        self.assertIn("does not belong to an active account", self.refused_reissue(stray))
        reviewer = self.token_id("team-phone")
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertIn("does not belong to an active account", self.refused_reissue(reviewer))

    def test_a_removed_accounts_token_is_not_reissued_and_cannot_even_be_found_active(self) -> None:
        reviewer = self.account_id("team-reviewer")
        old = self.token_id("team-phone")
        self.must("alex-phone", "admin.account.remove", reviewer)
        self.assertIn("revoked", self.refused_reissue(old))

    def test_the_replacement_carries_exactly_the_old_tokens_permissions(self) -> None:
        old = self.token_id("team-phone")
        held = sorted(next(item for item in self.tokens.list() if item["token_id"] == old)["scopes"])
        again = self.must("alex-phone", "admin.token.reissue", old, {"days": 5})
        self.assertEqual(held, again["result"]["scopes"])
        self.assertEqual("full", again["result"]["access"])
        read = self.must("alex-phone", "admin.token.reissue", self.token_id("alex-reader"), {"days": 5})
        self.assertEqual((["read"], "read-only"), (read["result"]["scopes"], read["result"]["access"]))

    def test_a_token_with_only_a_later_grant_inside_the_actions_preset_is_still_reissued(self) -> None:
        issued = self.tokens.issue(principal_id="team-ops", kind="human", scopes=["read"], expires_in_seconds=3600, actor="test")
        self.accounts.attach("team-ops", "Alex", actor="test")
        self.tokens.grant_scope(issued["token_id"], "fleet:requalify", actor="test", reason="the phone may requalify")
        again = self.must("alex-phone", "admin.token.reissue", issued["token_id"], {"days": 5})
        self.assertEqual(["fleet:requalify", "read"], again["result"]["scopes"])  # never widened to the whole preset

    def test_issuing_refuses_every_device_the_page_may_not_mint_for(self) -> None:
        params = {"preset": "full", "days": 5, "account": "Alex"}
        robot = self.tokens.issue(principal_id="team-robot", kind="automation", scopes=["read"], expires_in_seconds=3600, actor="test")
        self.assertIn("automation principal", self.preview("alex-phone", "admin.token.issue", "team-robot", params)[1]["preview"]["blocked"])
        self.assertIn("automation principal", self.refused("alex-phone", "admin.token.issue", "team-robot", params)["message"])
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertIn("not active", self.preview("alex-phone", "admin.token.issue", "team-phone", {"preset": "full", "days": 5})[1]["preview"]["blocked"])
        self.assertIn("not active", self.refused("alex-phone", "admin.token.issue", "team-phone", {"preset": "full", "days": 5})["message"])
        self.assertIn("not active", self.refused("alex-phone", "admin.token.issue", "team-tablet", {"preset": "full", "days": 5, "account": "team-reviewer"})["message"])
        self.assertEqual("ACTIVE", next(item for item in self.tokens.list() if item["token_id"] == robot["token_id"])["status"])


class EmergencyAcknowledgeAndNamesTests(ChangeWorld):
    def test_the_emergency_principal_cannot_acknowledge_even_if_the_pipeline_is_called_directly(self) -> None:
        from forgecommand.intents import Principal
        self.service.emergency.initialize(actor="local")
        self.service.emergency.sign_in(self.service.emergency.rotate(actor="local")["passphrase"], address="127.0.0.1")
        key = "k" * 64
        self.service.emergency._sessions[key] = {"last": self.mono(), "started": self.mono(), "mark": self.service.emergency._mark()}
        emergency = Principal("emergency-admin", "human", frozenset({"read"}), "emergency", key)
        shown = self.service.preview(emergency, "admin.emergency.acknowledge", "emergency", {})
        self.assertIn("not by the emergency session itself", shown["preview"]["blocked"])
        envelope = self.service.new_envelope("admin.emergency.acknowledge", "emergency", {}, precondition_digest=shown["precondition_digest"])
        outcome = self.service.submit(emergency, envelope)
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("not by the emergency session itself", outcome["error"]["message"])
        self.assertTrue(self.service.emergency.status()["waiting_for_acknowledgement"])

    def test_emergency_is_a_reserved_name_everywhere_a_device_or_principal_is_named(self) -> None:
        for name in ("emergency-admin", "Emergency-Admin", "emergency", "emergency-phone"):
            with self.subTest(name):
                self.assertEqual(400, self.preview("alex-phone", "admin.token.issue", name, {"preset": "full", "days": 5, "account": "Alex"})[0])
                for intent, params in (("admin.device.set_access", {"mode": "read-only"}), ("admin.device.detach", {}), ("admin.device.attach", {"account": "Alex"})):
                    status, body = self.preview("alex-phone", intent, name, params)
                    self.assertEqual(400, status, (intent, body))
                    self.assertIn("cannot start with 'local:'", body["message"])
                with self.assertRaisesRegex(Exception, "reserved for the emergency administrator"):
                    self.tokens.issue(principal_id=name, kind="human", scopes=["read"], expires_in_seconds=3600, actor="test")
                with self.assertRaisesRegex(acc.AccountError, "cannot start with"):
                    self.accounts.attach(name, "Alex", actor="test")
        self.assertEqual([], [row for row in self.db.query("SELECT principal_id FROM operator_principals WHERE principal_id LIKE 'emergency%' COLLATE NOCASE")])

    def test_the_reserved_names_are_judged_in_any_case_and_only_by_their_start(self) -> None:
        self.assertTrue(acc.reserved_device_name("EMERGENCY-x"))
        self.assertTrue(acc.reserved_device_name("local:uid:1"))
        self.assertFalse(acc.reserved_device_name("alex-emergency"))


class SharingAsAdministratorTests(ChangeWorld):
    def share(self, device: str, intent: str, params: dict) -> tuple[int, dict]:
        digest = self.service.precondition_digest(intent, PROJECT, params)
        envelope = self.service.new_envelope(intent, PROJECT, params, precondition_digest=digest)
        status, _h, body = self.post(envelope, self.people[device])
        return status, body

    def test_an_administrator_sharing_a_project_they_do_not_own_needs_a_live_admin_session(self) -> None:
        self.service.admin_sessions.end(self.token_id("alex-phone"), "test")
        status, body = self.share("alex-phone", "share.grant", {"to": "team-reviewer", "level": "read"})
        self.assertEqual(422, status)
        self.assertIn("Start an admin session first", body["error"]["message"])
        self.assertEqual([], self.accounts.shares(PROJECT))
        self.assertEqual(200, self.start_session()[0])
        status, body = self.share("alex-phone", "share.grant", {"to": "team-reviewer", "level": "read"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.service.admin_sessions.end(self.token_id("alex-phone"), "test")
        status, body = self.share("alex-phone", "share.revoke", {"to": "team-reviewer"})
        self.assertEqual(422, status)
        self.assertIn("Start an admin session first", body["error"]["message"])
        self.assertEqual(1, len(self.accounts.shares(PROJECT)))

    def test_the_owner_sharing_their_own_project_needs_no_session(self) -> None:
        self.accounts.set_owner(PROJECT, "team-reviewer", actor="test")
        status, body = self.share("team-phone", "share.grant", {"to": "Alex", "level": "read"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        status, body = self.share("team-phone", "share.revoke", {"to": "Alex"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_an_administrator_who_owns_the_project_needs_no_session_either(self) -> None:
        self.accounts.set_owner(PROJECT, "Alex", actor="test")
        self.service.admin_sessions.end(self.token_id("alex-phone"), "test")
        status, body = self.share("alex-phone", "share.grant", {"to": "team-reviewer", "level": "read"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_the_emergency_administrator_cannot_share_and_is_told_why(self) -> None:
        self.service.emergency.initialize(actor="local")
        passphrase = self.service.emergency.rotate(actor="local")["passphrase"]
        port = self.loopback()
        status, _h, body = self.lo(port, "POST", SIGN_IN, {"passphrase": passphrase})
        headers = {EMERGENCY_SESSION_HEADER: body["session"]}
        import urllib.parse
        query = f"/api/v1/admin/preview?type=share.grant&target={urllib.parse.quote(PROJECT)}&params={urllib.parse.quote(json.dumps({'to': 'team-reviewer', 'level': 'read'}))}"
        status, _h, shown = self.lo(port, "GET", query, headers=headers)
        self.assertEqual(403, status)
        self.assertIn("cannot share projects", shown["message"])
        envelope = self.service.new_envelope("share.grant", PROJECT, {"to": "team-reviewer", "level": "read"}, precondition_digest="0" * 64)
        status, _h, refused = self.lo(port, "POST", "/api/v1/intents", envelope, headers=headers)
        self.assertEqual(403, status)
        self.assertIn("admin changes only", refused["message"])
        self.assertEqual([], self.accounts.shares(PROJECT))


class SmallFixesTests(ChangeWorld):
    def test_the_facts_of_a_session_change_write_nothing_inside_the_pipeline(self) -> None:
        self.service.admin_sessions.end(self.token_id("alex-phone"), "test")                  # (the session the fixture started is not part of this check)
        self.assertEqual(200, self.start_session("alex-laptop")[0])
        self.mono.now += 16 * 60                                                          # the session is idle now, and nobody has asked about it
        principal = self.principal("alex-laptop")
        ended_before = len(self.audit("ADMIN_SESSION_ENDED"))
        self.service._local.principal = principal
        try:
            self.assertFalse(self.service._f_session("session", {})["session_active"])
        finally:
            self.service._local.principal = None
        self.assertEqual(ended_before, len(self.audit("ADMIN_SESSION_ENDED")))            # reading the facts neither ends the session nor writes an audit row
        self.assertEqual(200, self.start_session("alex-laptop")[0])                       # starting again works, and the idle end is recorded once, outside the transaction
        self.assertEqual(ended_before + 1, len(self.audit("ADMIN_SESSION_ENDED")))
        self.assertEqual(200, self.overview("alex-laptop")[0])

    def test_a_removed_account_cannot_be_renamed(self) -> None:
        reviewer = self.account_id("team-reviewer")
        self.must("alex-phone", "admin.account.remove", reviewer)
        self.assertIn("was removed", self.preview("alex-phone", "admin.account.rename", reviewer, {"to": "team-reviewer-two"})[1]["preview"]["blocked"])
        status, body = self.change("alex-phone", "admin.account.rename", reviewer, {"to": "team-reviewer-two"})
        self.assertEqual(422, status)
        self.assertIn("was removed", body["error"]["message"])
        with self.assertRaisesRegex(acc.AccountError, "was removed"):
            self.accounts.rename("team-reviewer", "team-reviewer-two", actor="x")
        self.assertEqual("team-reviewer", next(person["name"] for person in self.accounts.list() if person["account_id"] == reviewer))

    def test_the_timeline_says_why_an_admin_session_ended_in_fixed_words(self) -> None:
        cases = {"idle for 15 minutes": "idle for 15 minutes", "the token was revoked": "access token was revoked", "it was ended by the administrator": "the person ended it",
                 "the account is no longer an administrator": "no longer an administrator", "the passphrase was replaced": "passphrase was replaced",
                 "reached the 60-minute limit": "60-minute limit", "<script>alert(1)</script>": "it ended"}
        for reason, words in cases.items():
            with self.subTest(reason):
                row = {"audit_id": 1, "occurred_at": "t", "event_type": "ADMIN_SESSION_ENDED", "details_json": json.dumps({"account_name": "Alex", "device": "alex-phone", "ended_because": reason})}
                sentence = timeline.describe(row)["sentence"]
                self.assertIn(words, sentence)
                self.assertNotIn("<script>", sentence)
                self.assertTrue(sentence.startswith("Alex's admin session from alex-phone ended: "), sentence)

    def test_a_qr_sign_in_link_may_only_name_an_address_the_listener_was_started_for(self) -> None:
        params = {"preset": "read-only", "days": 3, "account": "Alex"}
        status, body = self.preview("alex-phone", "admin.token.issue", "alex-tablet", {**params, "origin": "https://other.example.test"})
        self.assertEqual(400, status)
        self.assertIn("not one of the dashboard addresses this controller was started for (https://forge.example.test)", body["message"])
        self.assertIn("--api-allow-origin", body["message"])
        status, _h, refused = self.post(self.service.new_envelope("admin.token.issue", "alex-tablet", {**params, "origin": "https://other.example.test"}, precondition_digest="0" * 64), self.people["alex-phone"])
        self.assertEqual(400, status)
        status, body = self.preview("alex-phone", "admin.token.reissue", self.token_id("alex-laptop"), {"origin": "https://other.example.test"})
        self.assertEqual(400, status)
        good = self.must("alex-phone", "admin.token.issue", "alex-tablet", {**params, "origin": "https://forge.example.test"})
        self.assertTrue(good["once"]["sign_in_link"].startswith("https://forge.example.test/#token="))
        self.assertEqual(["https://forge.example.test"], self.overview("alex-phone")[1]["allowed_origins"])
        plain = self.must("alex-phone", "admin.token.issue", "alex-watch", params)
        self.assertEqual((None, "the token only"), (plain["once"]["sign_in_link"], plain["once"]["qr_encodes"]))

    def test_with_no_listener_address_recorded_no_link_is_made(self) -> None:
        (self.state_dir / "api-listener.json").unlink()
        status, body = self.preview("alex-phone", "admin.token.issue", "alex-tablet", {"preset": "read-only", "days": 3, "account": "Alex", "origin": "https://forge.example.test"})
        self.assertEqual(400, status)
        self.assertIn("(none)", body["message"])


if __name__ == "__main__":
    unittest.main()
