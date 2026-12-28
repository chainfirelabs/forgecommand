"""Stage 17a.2 (D-028 addendum): every admin change is previewed, bound to the state it was computed from, confirmed, audited and kept free of secrets.

All of it goes over HTTP with a device token holding a live admin session, as the admin page does.
"""
from __future__ import annotations

import json
import os
import re
import unittest

from forgecommand import accounts as acc
from tests import fast_fixtures
from tests.admin_world import AdminWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ChangeWorld(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])

    def refused(self, device: str, intent: str, target: str, params: dict | None = None) -> dict:
        status, body = self.change(device, intent, target, params)
        self.assertEqual(422, status, body)
        self.assertEqual("FAILED", body["outcome"])
        return body["error"]

    def audit_details(self, event_type: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.audit(event_type)]


class PreviewAndDigestTests(ChangeWorld):
    def test_every_change_has_a_plain_preview_with_before_and_after_and_a_digest(self) -> None:
        member = self.account_id("team-reviewer")
        samples = (
            ("admin.account.create", "account", {"name": "team-admin", "role": "admin"}, "Create the account team-admin"),
            ("admin.account.rename", member, {"to": "team-reviewer Two"}, "Name: team-reviewer → team-reviewer Two"),
            ("admin.account.set_role", member, {"role": "admin"}, "Role: Operator → Admin"),
            ("admin.account.disable", member, {}, "State: active → disabled"),
            ("admin.account.remove", member, {}, "State: active → removed"),
            ("admin.token.issue", "team-tablet", {"preset": "read-only", "days": 30, "account": "team-reviewer"}, "Valid for 30 day(s)"),
            ("admin.token.revoke", self.token_id("team-phone"), {}, "active → revoked"),
            ("admin.token.reissue", self.token_id("team-phone"), {"days": 10}, "valid for 10 day(s)"),
            ("admin.device.set_access", "team-phone", {"mode": "read-only"}, "Access of team-phone: full → read-only"),
            ("admin.device.detach", "team-phone", {}, "belongs to nobody"),
            ("admin.device.attach", "stray-phone", {"account": "team-reviewer"}, "belongs to nobody → belongs to team-reviewer"),
        )
        for intent, target, params, words in samples:
            with self.subTest(intent):
                status, body = self.preview("alex-phone", intent, target, params)
                self.assertEqual(200, status, body)
                self.assertRegex(body["precondition_digest"], r"^[0-9a-f]{64}$")
                preview = body["preview"]
                self.assertIn(words, " | ".join([preview["title"], *preview["changes"]]))
                self.assertIsNone(preview["blocked"], preview)
                self.assertIn("confirm_label", preview)

    def test_every_admin_change_is_bound_to_its_digest_and_refuses_a_wrong_one_without_doing_anything(self) -> None:
        reviewer = self.account_id("team-reviewer")
        sign_in = SignInBlockTests.sign_in_row(self, "team-phone")
        self.service.emergency.initialize(actor="local")
        samples = (
            ("admin.account.create", "account", {"name": "team-admin", "role": "operator"}), ("admin.account.rename", reviewer, {"to": "team-reviewer Two"}),
            ("admin.account.set_role", reviewer, {"role": "admin"}), ("admin.account.disable", reviewer, {}), ("admin.account.enable", reviewer, {}), ("admin.account.remove", reviewer, {}),
            ("admin.token.issue", "team-tablet", {"preset": "read-only", "days": 3, "account": "team-reviewer"}), ("admin.token.revoke", self.token_id("team-phone"), {}),
            ("admin.token.reissue", self.token_id("team-phone"), {"days": 3}), ("admin.device.set_access", "team-phone", {"mode": "read-only"}),
            ("admin.device.attach", "stray-phone", {"account": "team-reviewer"}), ("admin.device.detach", "team-phone", {}), ("admin.signin.block", str(sign_in), {}),
            ("admin.emergency.acknowledge", "emergency", {}), ("admin.session.end", "session", {}), ("share.grant", "example/forgecommand", {"to": "team-reviewer", "level": "read"}),
        )
        before = {table: len(self.db.query(f"SELECT 1 FROM {table}")) for table in ("accounts", "operator_tokens", "account_devices", "device_restrictions", "project_grants")}
        for intent, target, params in samples:
            with self.subTest(intent):
                envelope = self.service.new_envelope(intent, target, params, precondition_digest="0" * 64)
                status, _h, body = self.post(envelope, self.people["alex-phone"])
                self.assertEqual(412, status, body)
                self.assertIn("changed since this request was prepared", body["message"])
        self.assertEqual(before, {table: len(self.db.query(f"SELECT 1 FROM {table}")) for table in before})
        self.assertEqual(200, self.overview("alex-phone")[0])                      # the session was not ended by the refused `admin.session.end`

    def test_a_change_without_a_digest_is_refused_and_a_stale_one_says_to_look_again(self) -> None:
        envelope = self.service.new_envelope("admin.account.create", "account", {"name": "team-admin", "role": "operator"})
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(400, status)
        self.assertIn("needs a precondition_digest", body["message"])
        self.assertEqual(2, len(self.accounts.list()))
        status, shown = self.preview("alex-phone", "admin.account.create", "account", {"name": "team-admin", "role": "operator"})
        self.accounts.create("team-admin", "operator", actor="someone else")         # the state moved after the preview
        envelope = self.service.new_envelope("admin.account.create", "account", {"name": "team-admin", "role": "operator"}, precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(412, status)
        self.assertIn("changed since this request was prepared", body["message"])
        self.assertEqual(3, len(self.accounts.list()))                         # nothing more was created

    def test_a_stale_digest_refuses_a_role_change_after_the_account_changed(self) -> None:
        target = self.account_id("team-reviewer")
        _status, shown = self.preview("alex-phone", "admin.account.set_role", target, {"role": "admin"})
        self.accounts.set_state("team-reviewer", "disabled", actor="elsewhere")
        envelope = self.service.new_envelope("admin.account.set_role", target, {"role": "admin"}, precondition_digest=shown["precondition_digest"])
        self.assertEqual(412, self.post(envelope, self.people["alex-phone"])[0])
        self.assertEqual("operator", self.accounts.list()[1]["role"])

    def test_the_preview_changes_nothing_and_a_bad_request_is_a_plain_error(self) -> None:
        before = len(self.audit("ACCOUNT_CREATED"))
        self.preview("alex-phone", "admin.account.create", "account", {"name": "team-admin", "role": "operator"})
        self.assertEqual(before, len(self.audit("ACCOUNT_CREATED")))
        status, body = self.preview("alex-phone", "admin.account.create", "account", {"name": "bad/name", "role": "operator"})
        self.assertEqual((400, "invalid_intent"), (status, body["error"]))
        self.assertIn("1 to 40 characters", body["message"])
        self.assertEqual(400, self.preview("alex-phone", "task.approve", "T1")[0])
        self.assertEqual(400, self.preview("alex-phone", "admin.token.revoke", "nope")[0])
        status, _h, body = self.get("/api/v1/admin/preview?type=admin.account.create&target=account&params=%7Bnot-json", self.people["alex-phone"])
        self.assertEqual(400, status)


class AccountChangeTests(ChangeWorld):
    def test_create_rename_role_disable_and_enable_are_audited_and_do_what_they_say(self) -> None:
        made = self.must("alex-phone", "admin.account.create", "account", {"name": "team-admin", "role": "operator"})["result"]["account"]
        self.assertEqual(("team-admin", "operator", "active"), (made["name"], made["role"], made["state"]))
        self.assertEqual("team-admin", self.audit_details("ACCOUNT_CREATED")[-1]["account_name"])
        self.must("alex-phone", "admin.account.rename", made["account_id"], {"to": "team-admin Two"})
        self.assertEqual("team-admin Two", self.audit_details("ACCOUNT_RENAMED")[-1]["account_name"])
        self.must("alex-phone", "admin.account.set_role", made["account_id"], {"role": "admin"})
        self.assertEqual(("operator", "admin"), (self.audit_details("ACCOUNT_ROLE_CHANGED")[-1]["old_role"], self.audit_details("ACCOUNT_ROLE_CHANGED")[-1]["role"]))
        self.must("alex-phone", "admin.account.disable", made["account_id"])
        self.assertEqual(1, len(self.audit("ACCOUNT_DISABLED")))
        self.must("alex-phone", "admin.account.enable", made["account_id"])
        self.assertEqual(1, len(self.audit("ACCOUNT_ENABLED")))
        for row in self.audit("INTENT_COMPLETED")[-5:]:                         # each change is also an intent record with the administrator as actor
            self.assertEqual("alex-phone", row["actor"])

    def test_a_name_already_taken_is_refused_in_the_preview_and_again_at_the_server(self) -> None:
        _status, shown = self.preview("alex-phone", "admin.account.create", "account", {"name": "TEAM-REVIEWER", "role": "operator"})
        self.assertIn("already an account called TEAM-REVIEWER", shown["preview"]["blocked"])
        error = self.refused("alex-phone", "admin.account.create", "account", {"name": "TEAM-REVIEWER", "role": "operator"})
        self.assertIn("already an account called", error["message"])

    def test_removing_an_account_revokes_every_token_of_its_devices_and_it_can_never_be_used_again(self) -> None:
        reviewer = self.account_id("team-reviewer")
        self.accounts.attach("stray-phone", "team-reviewer", actor="test")
        shown = self.preview("alex-phone", "admin.account.remove", reviewer)[1]["preview"]
        self.assertTrue(any("2 active access token(s)" in line for line in shown["changes"]))
        self.assertIn("This cannot be undone.", shown["warnings"])
        result = self.must("alex-phone", "admin.account.remove", reviewer)["result"]
        self.assertEqual(("removed", 2), (result["account"]["state"], result["tokens_revoked"]))
        for device in ("team-phone", "stray-phone"):
            self.assertEqual(401, self.get("/api/v1/session", self.people[device])[0], device)
        self.assertEqual(2, len(self.audit("OPERATOR_TOKEN_REVOKED")))
        details = self.audit_details("ACCOUNT_REMOVED")[0]
        self.assertEqual(("team-reviewer", 2), (details["account_name"], details["tokens_revoked"]))
        row = self.db.query("SELECT state FROM accounts WHERE account_id=?", (reviewer,))[0]
        self.assertEqual("disabled", row["state"])                               # history stays
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM account_removals")[0][0])
        # it cannot come back: not from the admin page, and not from the command line either
        self.assertIn("was removed", self.preview("alex-phone", "admin.account.enable", reviewer)[1]["preview"]["blocked"])
        self.assertIn("removed", self.refused("alex-phone", "admin.account.enable", reviewer)["message"])
        for call in (lambda: self.accounts.set_state("team-reviewer", "active", actor="x"), lambda: self.accounts.set_role("team-reviewer", "admin", actor="x"),
                     lambda: self.accounts.attach("alex-laptop", "team-reviewer", actor="x"), lambda: self.accounts.grant("example/forgecommand", "team-reviewer", "read", actor="x")):
            with self.assertRaisesRegex(acc.AccountError, "was removed"):
                call()
        self.assertTrue(next(person for person in self.accounts.list() if person["name"] == "team-reviewer")["removed"])
        removed_view = self.overview("alex-phone")[1]["people"]
        self.assertEqual("removed", next(person for person in removed_view if person["name"] == "team-reviewer")["state"])


class LastAdministratorTests(ChangeWorld):
    def test_the_last_active_administrator_cannot_be_demoted_disabled_or_removed(self) -> None:
        alex = self.account_id("Alex")
        for intent, params in (("admin.account.set_role", {"role": "operator"}), ("admin.account.disable", {}), ("admin.account.remove", {})):
            with self.subTest(intent):
                shown = self.preview("alex-phone", intent, alex, params)[1]["preview"]
                self.assertIn("last active administrator", shown["blocked"])
                self.assertIn("emergency administrator", shown["blocked"])
                self.assertIn("last active administrator", self.refused("alex-phone", intent, alex, params)["message"])
        self.assertEqual(("admin", "active"), tuple(self.db.query("SELECT role,state FROM accounts WHERE name='Alex'")[0]))

    def test_with_a_second_administrator_the_first_may_be_demoted_but_the_second_is_then_the_last(self) -> None:
        self.accounts.create("team-admin", "admin", actor="test")
        alex, teamadmin = self.account_id("Alex"), self.account_id("team-admin")
        self.accounts.attach("stray-phone", "team-admin", actor="test")
        # Alex demotes himself: allowed, and his session ends at once
        self.must("alex-phone", "admin.account.set_role", alex, {"role": "operator"})
        self.assertEqual(403, self.overview("alex-phone")[0])
        self.assertIn("no longer an administrator", json.loads(self.audit("ADMIN_SESSION_ENDED")[0]["details_json"])["ended_because"])
        # team-admin is now the last one
        self.assertIn("last active administrator", self.preview_as_workstation("admin.account.disable", teamadmin))

    def preview_as_workstation(self, intent: str, target: str) -> str:
        return self.service.preview(self.local, intent, target, {})["preview"]["blocked"]

    def test_the_last_full_device_of_the_last_administrator_cannot_be_revoked_restricted_or_detached(self) -> None:
        self.must("alex-phone", "admin.token.revoke", self.token_id("alex-laptop"))     # a second full device exists: fine
        phone = self.token_id("alex-phone")
        shown = self.preview("alex-phone", "admin.token.revoke", phone)[1]["preview"]
        self.assertIn("last full device of Alex", shown["blocked"])
        self.assertIn("last full device", self.refused("alex-phone", "admin.token.revoke", phone)["message"])
        self.assertIn("last full device", self.refused("alex-phone", "admin.device.set_access", "alex-phone", {"mode": "read-only"})["message"])
        self.assertIn("last full device", self.refused("alex-phone", "admin.device.detach", "alex-phone")["message"])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alex-phone"])[0])
        # the read-only device is not a full device: revoking it is always allowed
        self.must("alex-phone", "admin.token.revoke", self.token_id("alex-reader"))
        # re-issue replaces the last full device in one step and is allowed (the session was bound to the old token, so it ends)
        again = self.must("alex-phone", "admin.token.reissue", phone, {"days": 30})["result"]
        self.assertNotEqual(phone, again["token_id"])
        self.assertEqual(401, self.overview("alex-phone")[0])


class OwnDeviceTests(ChangeWorld):
    def test_revoking_the_token_you_are_using_warns_first_and_ends_your_session(self) -> None:
        mine = self.token_id("alex-phone")
        shown = self.preview("alex-phone", "admin.token.revoke", mine)[1]["preview"]
        self.assertTrue(shown["ends_your_session"])
        self.assertTrue(any("token you are using" in warning for warning in shown["warnings"]), shown)
        self.assertIsNone(shown["blocked"])                                       # the laptop is another full device
        self.must("alex-phone", "admin.token.revoke", mine)
        self.assertEqual(401, self.overview("alex-phone")[0])
        self.service.admin_sessions.revalidate_all()
        self.assertIn("token was revoked", json.loads(self.audit("ADMIN_SESSION_ENDED")[-1]["details_json"])["ended_because"])

    def test_restricting_the_device_you_are_using_warns_first_and_ends_your_session(self) -> None:
        shown = self.preview("alex-phone", "admin.device.set_access", "alex-phone", {"mode": "read-only"})[1]["preview"]
        self.assertTrue(shown["ends_your_session"])
        self.assertTrue(any("device you are using" in warning for warning in shown["warnings"]), shown)
        self.must("alex-phone", "admin.device.set_access", "alex-phone", {"mode": "read-only"})
        status, body = self.overview("alex-phone")
        self.assertEqual(403, status)
        self.assertIn("read-only", body["message"])
        self.assertIn("restricted to reading", json.loads(self.audit("ADMIN_SESSION_ENDED")[-1]["details_json"])["ended_because"])
        # the other full device of the same person is not affected
        self.assertEqual(200, self.start_session("alex-laptop")[0])
        self.assertEqual(200, self.overview("alex-laptop")[0])

    def test_changing_your_own_account_warns_and_a_device_of_someone_else_does_not(self) -> None:
        self.accounts.create("team-admin", "admin", actor="test")
        alex = self.account_id("Alex")
        shown = self.preview("alex-phone", "admin.account.set_role", alex, {"role": "operator"})[1]["preview"]
        self.assertTrue(shown["ends_your_session"])
        self.assertTrue(any("your own account" in warning for warning in shown["warnings"]))
        other = self.preview("alex-phone", "admin.account.set_role", self.account_id("team-admin"), {"role": "operator"})[1]["preview"]
        self.assertFalse(other["ends_your_session"])


class TokenChangeTests(ChangeWorld):
    def issue(self, device: str, **params: object) -> dict:
        return self.must("alex-phone", "admin.token.issue", device, {"preset": "full", "days": 90, "account": "team-reviewer", **params})

    def test_issuing_a_token_shows_the_secret_once_as_text_a_qr_picture_and_a_sign_in_link(self) -> None:
        body = self.issue("team-tablet", origin="https://forge.example.test")
        once, result = body["once"], body["result"]
        token = once["token"]
        self.assertRegex(token, r"^fct1\.[0-9a-f]{16}\.[0-9a-f]{64}$")
        self.assertEqual(f"https://forge.example.test/#token={token}", once["sign_in_link"])
        self.assertTrue(once["qr_svg"].startswith("<svg "))
        self.assertEqual("the sign-in link", once["qr_encodes"])
        self.assertNotIn(token, json.dumps(result))
        self.assertEqual(("team-tablet", "team-reviewer", "full"), (result["device"], result["account"], result["access"]))
        self.assertEqual(sorted(["read", "task:review", "task:cancel", "control:switch", "work:submit", "fleet:requalify", "jobs:assign", "machine:approve", "machine:restart-service", "docs:write"]), result["scopes"])
        principal = self.tokens.authenticate("Bearer " + token)                    # it works, as a human token of the account
        self.assertEqual(("team-tablet", "human"), (principal.principal_id, principal.kind))
        self.assertEqual("team-reviewer", acc.account_of_principal(self.db, "team-tablet")["name"])

    def test_a_read_only_token_holds_only_the_read_scope_and_a_token_without_an_origin_encodes_just_the_token(self) -> None:
        body = self.issue("team-reader", preset="read-only", days=1)
        self.assertEqual(["read"], body["result"]["scopes"])
        self.assertEqual((None, "the token only"), (body["once"]["sign_in_link"], body["once"]["qr_encodes"]))
        principal = self.tokens.authenticate("Bearer " + body["once"]["token"])
        self.assertEqual(frozenset({"read"}), principal.scopes)

    def test_the_secret_is_in_the_issuing_response_only_never_in_audit_outcome_replay_or_the_state(self) -> None:
        key = "ui-issue-once"
        issued_before = len(self.audit("OPERATOR_TOKEN_ISSUED"))
        status, shown = self.preview("alex-phone", "admin.token.issue", "team-tablet", {"preset": "full", "days": 5, "account": "team-reviewer"})
        envelope = self.service.new_envelope("admin.token.issue", "team-tablet", {"preset": "full", "days": 5, "account": "team-reviewer"}, idempotency_key=key, precondition_digest=shown["precondition_digest"])
        status, _h, first = self.post(envelope, self.people["alex-phone"])
        token = first["once"]["token"]
        secret = token.split(".")[2]
        everything = self.everything_recorded()
        self.assertNotIn(token, everything)
        self.assertNotIn(secret, everything)
        self.assertNotIn("qr_svg", everything)
        # an idempotent replay returns the outcome without the secret
        status, _h, replay = self.post(envelope, self.people["alex-phone"])
        self.assertEqual((200, True), (status, replay["idempotent_replay"]))
        self.assertNotIn("once", replay)
        self.assertNotIn(secret, json.dumps(replay))
        self.assertIn("cannot be shown again", replay["secret_note"])
        self.assertEqual(first["result"], replay["result"])
        self.assertEqual(issued_before + 1, len(self.audit("OPERATOR_TOKEN_ISSUED")))   # exactly one new token
        # the responses are never cached
        self.assertEqual("no-store", self.post(envelope, self.people["alex-phone"])[1]["cache-control"])

    def test_issuing_is_checked_on_the_server(self) -> None:
        cases = (
            ({"account": None}, "Choose the account"),                         # a new device needs an account
            ({"account": "Nobody"}, "There is no account called"),
            ({"days": 0}, "1 to 366 days"), ({"days": 400}, "1 to 366 days"), ({"preset": "root"}, "'read-only' or 'full'"),
            ({"origin": "javascript:alert(1)"}, "params.origin"), ({"origin": "https://x.test/" + "a" * 120}, "params.origin"),
        )
        for params, words in cases:
            with self.subTest(params):
                merged = {"preset": "full", "days": 90, "account": "team-reviewer", **params}
                status, body = self.preview("alex-phone", "admin.token.issue", "team-tablet", merged)
                message = body["message"] if status != 200 else body["preview"]["blocked"]
                self.assertIn(words, message)
        self.assertEqual(400, self.preview("alex-phone", "admin.token.issue", "local:uid:1", {"preset": "full", "days": 5, "account": "team-reviewer"})[0])
        self.assertIn("belongs to team-reviewer", self.preview("alex-phone", "admin.token.issue", "team-phone", {"preset": "full", "days": 5, "account": "Alex"})[1]["preview"]["blocked"])
        self.assertEqual(0, len([token for token in self.tokens.list() if token["principal_id"] == "team-tablet"]))
        robot, _ = self.token_principal("robot", "automation", "read")
        self.assertIn("automation principal", self.preview("alex-phone", "admin.token.issue", "robot", {"preset": "full", "days": 5, "account": "team-reviewer"})[1]["preview"]["blocked"])

    def test_a_second_token_for_an_existing_device_needs_no_account(self) -> None:
        body = self.must("alex-phone", "admin.token.issue", "team-phone", {"preset": "read-only", "days": 7})
        self.assertEqual("team-reviewer", body["result"]["account"])

    def test_revoke_and_reissue(self) -> None:
        old = self.token_id("team-phone")
        old_token = self.people["team-phone"]
        again = self.must("alex-phone", "admin.token.reissue", old, {"days": 20})
        self.assertEqual(401, self.get("/api/v1/session", old_token)[0])                  # the old one stopped working
        new_token = again["once"]["token"]
        principal = self.tokens.authenticate("Bearer " + new_token)
        self.assertEqual(("team-phone", "full"), (principal.principal_id, "full" if principal.scopes - {"read"} else "read-only"))
        self.assertEqual(old, again["result"]["replaced_token_id"])
        self.assertEqual(1, len(self.audit_details("OPERATOR_TOKEN_REVOKED")) - 0)
        self.assertEqual(old, self.audit_details("OPERATOR_TOKEN_ISSUED")[-1]["replaces_token_id"])
        self.assertNotIn(new_token, self.everything_recorded())
        self.assertIn("revoked", self.preview("alex-phone", "admin.token.reissue", old, {})[1]["preview"]["blocked"])
        self.assertIn("revoked", self.refused("alex-phone", "admin.token.reissue", old, {"days": 5})["message"])
        revoked = self.must("alex-phone", "admin.token.revoke", self.token_id("team-phone"))["result"]
        self.assertEqual("REVOKED", revoked["status"])
        self.assertEqual(401, self.get("/api/v1/session", new_token)[0])

    def test_making_a_device_read_only_and_full_again_is_a_restriction_audited_with_the_scopes_before_and_after(self) -> None:
        before = sorted(self.principal("team-phone").scopes)
        self.must("alex-phone", "admin.device.set_access", "team-phone", {"mode": "read-only"})
        self.assertEqual(frozenset({"read"}), self.principal("team-phone").scopes)
        self.assertEqual(403, self.post(self.service.new_envelope("task.cancel", "T1", {}), self.people["team-phone"])[0])
        details = self.audit_details("TOKEN_SCOPES_CHANGED")[-1]
        self.assertEqual(("team-phone", "read-only"), (details["device"], details["mode"]))
        self.assertEqual(before, details["scopes_before"][0]["scopes"])
        self.assertEqual(["read"], details["scopes_after"][0]["scopes"])
        listing = {item["token_id"]: item for item in self.overview("alex-phone")[1]["devices"]}[self.token_id("team-phone")]
        self.assertEqual(("read-only", True, True), (listing["access"], listing["restricted"], listing["can_make_full"]))
        self.assertIn("already read-only", self.refused("alex-phone", "admin.device.set_access", "team-phone", {"mode": "read-only"})["message"])
        self.must("alex-phone", "admin.device.set_access", "team-phone", {"mode": "full"})
        self.assertEqual(before, sorted(self.principal("team-phone").scopes))
        self.assertEqual("full", self.audit_details("TOKEN_SCOPES_CHANGED")[-1]["mode"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM device_restrictions")[0][0])
        # a token that was issued read-only stays read-only: it is not a restriction that can be lifted
        self.assertIn("issued read-only", self.refused("alex-phone", "admin.device.set_access", "alex-reader", {"mode": "full"})["message"])

    def test_attach_and_detach(self) -> None:
        self.must("alex-phone", "admin.device.attach", "stray-phone", {"account": "team-reviewer"})
        self.assertEqual("team-reviewer", acc.account_of_principal(self.db, "stray-phone")["name"])
        self.assertIn("already belongs to team-reviewer", self.preview("alex-phone", "admin.device.attach", "stray-phone", {"account": "Alex"})[1]["preview"]["blocked"])
        self.assertEqual("stray-phone", self.audit_details("ACCOUNT_DEVICE_ATTACHED")[-1]["device"])
        self.must("alex-phone", "admin.device.detach", "stray-phone")
        self.assertIsNone(acc.account_of_principal(self.db, "stray-phone"))
        self.assertEqual("stray-phone", self.audit_details("ACCOUNT_DEVICE_DETACHED")[-1]["device"])

    def test_a_token_issued_from_the_page_is_never_automation(self) -> None:
        self.issue("team-tablet")
        self.assertEqual("human", self.db.query("SELECT principal_kind FROM operator_principals WHERE principal_id='team-tablet'")[0][0])


class SignInBlockTests(ChangeWorld):
    def sign_in_row(self, device: str) -> int:
        self.service.tracker._seen.clear()
        self.service.note_request(self.principal(device), "10.0.0.5")
        return int(self.db.query("SELECT audit_id FROM audit_events WHERE event_type='SIGN_IN' ORDER BY audit_id DESC LIMIT 1")[0][0])

    def test_blocking_a_sign_in_disables_the_account_after_a_confirmation(self) -> None:
        row = self.sign_in_row("team-phone")
        activity = {item["audit_id"]: item for item in self.overview("alex-phone")[1]["sign_in_activity"]}[row]
        self.assertEqual(("team-reviewer", "team-phone", "10.0.0.5", True), (activity["account"], activity["device"], activity["address"], activity["can_block"]))
        shown = self.preview("alex-phone", "admin.signin.block", str(row))[1]["preview"]
        self.assertIn("active → disabled", " ".join(shown["changes"]))
        self.must("alex-phone", "admin.signin.block", str(row))
        self.assertEqual("disabled", self.db.query("SELECT state FROM accounts WHERE name='team-reviewer'")[0][0])
        self.assertEqual(403, self.get("/api/v1/session", self.people["team-phone"])[0])
        self.assertEqual(1, len(self.audit("ACCOUNT_DISABLED")))

    def test_blocking_a_device_with_no_account_revokes_its_tokens(self) -> None:
        row = self.sign_in_row("stray-phone")
        shown = self.preview("alex-phone", "admin.signin.block", str(row))[1]["preview"]
        self.assertIn("The device has no account", " ".join(shown["changes"]))
        body = self.must("alex-phone", "admin.signin.block", str(row))
        self.assertEqual("device", body["result"]["blocked"])
        self.assertEqual(401, self.get("/api/v1/session", self.people["stray-phone"])[0])

    def test_only_a_successful_sign_in_can_be_blocked_and_the_last_administrator_is_protected(self) -> None:
        self.service.record_auth_failure("203.0.113.9", "wrong token")
        failure = int(self.db.query("SELECT audit_id FROM audit_events WHERE event_type='AUTHENTICATION_FAILED' ORDER BY audit_id DESC LIMIT 1")[0][0])
        self.assertEqual(200, self.preview("alex-phone", "admin.account.create", "account", {"name": "team-admin", "role": "operator"})[0])
        status, body = self.preview("alex-phone", "admin.signin.block", str(failure))
        self.assertEqual(422, status)
        self.assertIn("only a successful sign-in", body["message"].lower().replace("that row is not a sign-in that can be blocked. ", ""))
        activity = {item["audit_id"]: item for item in self.overview("alex-phone")[1]["sign_in_activity"]}[failure]
        self.assertFalse(activity["can_block"])
        self.service.tracker._seen.clear()
        row = self.sign_in_row("alex-laptop")
        self.assertIn("last active administrator", self.preview("alex-phone", "admin.signin.block", str(row))[1]["preview"]["blocked"])
        self.assertIn("last active administrator", self.refused("alex-phone", "admin.signin.block", str(row))["message"])


class EmergencyAcknowledgeTests(ChangeWorld):
    def test_acknowledging_needs_a_waiting_use_and_clears_the_notice(self) -> None:
        self.assertIn("no use", self.preview("alex-phone", "admin.emergency.acknowledge", "emergency")[1]["preview"]["blocked"])
        self.service.emergency.initialize(actor="local")
        used = self.service.emergency.sign_in(self.service.emergency.rotate(actor="local")["passphrase"], address="127.0.0.1")
        self.assertTrue(used["session"])
        self.assertTrue(self.overview("alex-phone")[1]["emergency"]["waiting_for_acknowledgement"])
        self.must("alex-phone", "admin.emergency.acknowledge", "emergency")
        self.assertFalse(self.overview("alex-phone")[1]["emergency"]["waiting_for_acknowledgement"])
        self.assertEqual(1, len(self.audit("EMERGENCY_ADMIN_ACKNOWLEDGED")))


class OverviewTests(ChangeWorld):
    def test_the_overview_lists_people_devices_sharing_and_activity_without_a_secret(self) -> None:
        self.grant("team-reviewer", "review")
        view = self.overview("alex-phone")[1]
        people = {person["name"]: person for person in view["people"]}
        self.assertEqual(("admin", "active", True), (people["Alex"]["role"], people["Alex"]["state"], people["Alex"]["last_admin"]))
        self.assertEqual(["alex-laptop", "alex-phone", "alex-reader"], people["Alex"]["devices"])
        devices = {item["device"]: item for item in view["devices"]}
        self.assertEqual(("read-only", "Alex"), (devices["alex-reader"]["access"], devices["alex-reader"]["account"]))
        self.assertEqual("full", devices["alex-phone"]["access"])
        self.assertTrue(devices["alex-phone"]["you"])
        self.assertFalse(devices["alex-laptop"]["you"])
        self.assertEqual(["stray-phone"], [device for device in view["unattached_devices"] if device.startswith("stray")])
        project = next(item for item in view["sharing"]["projects"] if item["project"] == "example/forgecommand")
        self.assertEqual([("team-reviewer", "review")], [(grant["account"], grant["level"]) for grant in project["grants"]])
        text = json.dumps(view)
        for token in self.people.values():
            self.assertNotIn(token.split(".")[2], text)
        self.assertNotIn("token_sha256", text)
        for field in ("issued_at", "expires_at", "status", "last_sign_in"):
            self.assertIn(field, devices["alex-phone"])

    def test_sharing_reuses_the_existing_share_intents_with_a_preview_and_a_digest(self) -> None:
        shown = self.preview("alex-phone", "share.grant", "example/forgecommand", {"to": "team-reviewer", "level": "edit"})[1]["preview"]
        self.assertIn("none → edit", " ".join(shown["changes"]))
        body = self.must("alex-phone", "share.grant", "example/forgecommand", {"to": "team-reviewer", "level": "edit"})
        self.assertEqual("edit", body["result"]["level"])
        self.assertEqual(1, len(self.audit("PROJECT_SHARED")))
        self.assertIn("edit → review", " ".join(self.preview("alex-phone", "share.grant", "example/forgecommand", {"to": "team-reviewer", "level": "review"})[1]["preview"]["changes"]))
        shown = self.preview("alex-phone", "share.revoke", "example/forgecommand", {"to": "team-reviewer"})[1]["preview"]
        self.assertIn("edit → none", " ".join(shown["changes"]))
        self.must("alex-phone", "share.revoke", "example/forgecommand", {"to": "team-reviewer"})
        self.assertEqual(1, len(self.audit("PROJECT_SHARING_REVOKED")))


if __name__ == "__main__":
    unittest.main()
