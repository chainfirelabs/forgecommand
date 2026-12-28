"""Stage 17a.2 (D-028 addendum): who may use the admin page, and the admin session that every admin action needs.

The server enforces every rule: these tests go over HTTP with device tokens, exactly as the page does, and read the audit trail.
"""
from __future__ import annotations

import json
import unittest

from forgecommand import accounts as acc
from forgecommand.admin import SESSION_IDLE_SECONDS
from forgecommand.intents import IntentService
from tests import fast_fixtures
from tests.account_world import SharingWorld
from tests.admin_world import AdminWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WhoMayUseTheAdminPageTests(AdminWorld):
    def test_an_administrators_full_device_may_start_a_session_and_is_told_so_in_the_session_view(self) -> None:
        page = self.get("/api/v1/session", self.people["alex-phone"])[2]["admin_page"]
        self.assertEqual((True, None, True, None), (page["available"], page["reason"], page["needs_session"], page["session"]))

    def test_everyone_else_is_refused_by_the_server_with_a_plain_reason(self) -> None:
        cases = {
            "team-phone": "Only an administrator can use the admin page",       # an operator
            "alex-reader": "This device is read-only",                             # an administrator's device that can only read
            "stray-phone": "does not belong to a person's account",                # a device that belongs to nobody
        }
        for device, words in cases.items():
            with self.subTest(device):
                page = self.get("/api/v1/session", self.people[device])[2]["admin_page"]
                self.assertFalse(page["available"])
                self.assertIn(words, page["reason"])
                self.assertIn(words, self.start_session(device)[1]["message"])      # starting a session is refused
                status, body = self.overview(device)
                self.assertEqual(403, status)
                self.assertIn(words, body["message"])
                status, body = self.preview(device, "admin.account.create", "account", {"name": "Zed", "role": "operator"})
                self.assertEqual(403, status)
        self.assertEqual([], [row for row in self.audit("ADMIN_SESSION_STARTED")])
        self.assertEqual(2, len(self.accounts.list()))                                # nothing was created

    def test_an_operators_read_only_device_is_told_the_token_too_not_only_the_role(self) -> None:
        self.people["team-reader"], _ = self.token_principal("team-reader", "human", "read")
        self.accounts.attach("team-reader", "team-reviewer", actor="test")
        reason = self.get("/api/v1/session", self.people["team-reader"])[2]["admin_page"]["reason"]
        self.assertIn("This device is read-only", reason)
        self.assertIn("team-reviewer is an operator", reason)
        self.assertIn("changing the role alone would not", reason)
        self.assertNotIn("set-role", reason)                                          # no command that would not help
        self.assertEqual(403, self.overview("team-reader")[0])

    def test_a_read_only_token_cannot_even_post_and_an_automation_token_is_refused(self) -> None:
        status, _h, body = self.post(self.service.new_envelope("admin.session.start", "session", {}, precondition_digest="0" * 64), self.people["alex-reader"])
        self.assertEqual(403, status)
        self.assertIn("only the 'read' scope", body["message"])
        robot, _ = self.token_principal("robot-admin", "automation", "read", "task:cancel")
        self.assertIn("Only a person's device", self.get("/api/v1/session", robot)[2]["admin_page"]["reason"])
        self.assertEqual(403, self.get("/api/v1/admin/overview", robot)[0])

    def test_a_disabled_account_is_refused_before_anything_else(self) -> None:
        self.start_session("team-phone")
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertEqual(403, self.overview("team-phone")[0])
        self.assertEqual(403, self.get("/api/v1/session", self.people["team-phone"])[0])

    def test_the_workstation_is_an_administrator_without_a_session(self) -> None:
        page = self.service.admin_page(self.local)
        self.assertEqual((True, False), (page["available"], page["needs_session"]))
        overview = self.service.admin_overview(self.local)
        self.assertEqual("workstation", overview["mode"])
        self.assertEqual({"Alex", "team-reviewer"}, {person["name"] for person in overview["people"]})


class BeforeAccountsTests(SharingWorld):
    def test_with_no_accounts_the_page_explains_how_to_create_the_first_administrator_with_runnable_commands(self) -> None:
        page = self.get("/api/v1/session", self.people["alice-phone"])[2]["admin_page"]
        self.assertFalse(page["available"])
        self.assertIn("none yet", page["reason"])
        self.assertIn("forgecommand account create Alex --role admin", page["reason"])
        self.assertIn("forgecommand account attach alice-phone --account Alex", page["reason"])
        self.assertEqual(403, self.get("/api/v1/admin/overview", self.people["alice-phone"])[0])


class SessionLifecycleTests(AdminWorld):
    def test_data_and_changes_need_a_live_session_and_starting_one_is_audited(self) -> None:
        status, body = self.overview("alex-phone")
        self.assertEqual(403, status)
        self.assertIn("Start an admin session first", body["message"])
        self.assertEqual(403, self.preview("alex-phone", "admin.account.create", "account", {"name": "Zed", "role": "operator"})[0])
        envelope = self.service.new_envelope("admin.account.create", "account", {"name": "Zed", "role": "operator"}, precondition_digest="0" * 64)
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(403, status)
        self.assertIn("Start an admin session first", body["message"])
        status, body = self.start_session()
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        self.assertEqual({"active": True, "account": "Alex", "idle_limit_seconds": SESSION_IDLE_SECONDS}, {key: body["result"]["session"][key] for key in ("active", "account", "idle_limit_seconds")})
        (row,) = self.audit("ADMIN_SESSION_STARTED")
        details = json.loads(row["details_json"])
        self.assertEqual(("alex-phone", "Alex"), (details["device"], details["account_name"]))
        self.assertEqual(200, self.overview("alex-phone")[0])
        self.assertTrue(self.get("/api/v1/session", self.people["alex-phone"])[2]["admin_page"]["session"]["active"])

    def test_starting_is_bound_to_the_precondition_so_it_cannot_be_sent_blind(self) -> None:
        envelope = self.service.new_envelope("admin.session.start", "session", {})
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(400, status)
        self.assertIn("precondition_digest", body["message"])

    def test_the_session_is_bound_to_the_token_that_started_it(self) -> None:
        self.start_session("alex-phone")
        self.assertEqual(200, self.overview("alex-phone")[0])
        status, body = self.overview("alex-laptop")          # the same person's other device has no session
        self.assertEqual(403, status)
        self.assertIn("Start an admin session first", body["message"])
        self.assertEqual(403, self.overview("team-phone")[0])

    def test_fifteen_idle_minutes_end_the_session_and_use_keeps_it_alive(self) -> None:
        self.start_session()
        self.mono.now += SESSION_IDLE_SECONDS - 60
        self.assertEqual(200, self.overview("alex-phone")[0])                 # an admin request counts as use
        self.mono.now += SESSION_IDLE_SECONDS - 60
        self.assertEqual(200, self.overview("alex-phone")[0])
        self.mono.now += SESSION_IDLE_SECONDS
        status, body = self.overview("alex-phone")
        self.assertEqual(403, status)
        self.assertIn("Start an admin session first", body["message"])
        (row,) = self.audit("ADMIN_SESSION_ENDED")
        self.assertIn("idle for 15 minutes", json.loads(row["details_json"])["ended_because"])
        self.assertEqual(200, self.start_session()[0])                         # a new one can be started
        self.assertEqual(200, self.overview("alex-phone")[0])

    def test_other_requests_do_not_keep_a_session_alive(self) -> None:
        self.start_session()
        self.mono.now += SESSION_IDLE_SECONDS - 30
        self.assertEqual(200, self.get("/api/v1/session", self.people["alex-phone"])[0])    # reading the page's own session view is not an admin request
        self.mono.now += 60
        self.assertEqual(403, self.overview("alex-phone")[0])

    def test_ending_a_session_is_a_confirmed_change_and_audited_with_its_reason(self) -> None:
        self.start_session()
        body = self.must("alex-phone", "admin.session.end", "session")
        self.assertTrue(body["result"]["ended"])
        self.assertEqual(403, self.overview("alex-phone")[0])
        (row,) = self.audit("ADMIN_SESSION_ENDED")
        self.assertIn("ended by the administrator", json.loads(row["details_json"])["ended_because"])

    def test_a_restart_ends_every_session_because_none_is_stored(self) -> None:
        self.start_session()
        self.assertEqual(200, self.overview("alex-phone")[0])
        restarted = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, monotonic=self.mono)
        principal = self.principal("alex-phone")
        self.assertIn("Start an admin session first", restarted.admin_refusal(principal, need_session=True))
        self.assertEqual(0, restarted.admin_sessions.count())

    def test_the_session_ends_when_its_token_is_revoked(self) -> None:
        self.start_session()
        self.tokens.revoke(self.token_id("alex-phone"), actor="test", reason="lost")
        self.assertEqual(401, self.overview("alex-phone")[0])
        self.assertEqual(1, self.service.admin_sessions.revalidate_all())
        (row,) = self.audit("ADMIN_SESSION_ENDED")
        self.assertIn("token was revoked", json.loads(row["details_json"])["ended_because"])

    def test_the_session_ends_when_the_device_is_restricted_to_reading_even_from_the_command_line(self) -> None:
        self.start_session()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES('alex-phone','t','test')")
        status, body = self.overview("alex-phone")
        self.assertEqual(403, status)
        self.assertIn("read-only", body["message"])
        self.assertIn("restricted to reading", json.loads(self.audit("ADMIN_SESSION_ENDED")[0]["details_json"])["ended_because"])

    def test_the_session_ends_when_the_account_is_demoted_or_disabled(self) -> None:
        self.accounts.create("team-admin", "admin", actor="test")             # so Alex is not the last administrator
        self.start_session()
        self.accounts.set_role("Alex", "operator", actor="test")
        status, body = self.overview("alex-phone")
        self.assertEqual(403, status)
        self.assertIn("Only an administrator", body["message"])
        self.assertIn("no longer an administrator", json.loads(self.audit("ADMIN_SESSION_ENDED")[0]["details_json"])["ended_because"])
        self.accounts.set_role("Alex", "admin", actor="test")
        self.start_session()
        self.accounts.set_state("Alex", "disabled", actor="test")
        self.assertEqual(403, self.overview("alex-phone")[0])
        self.assertEqual(1, len(self.audit("ADMIN_SESSION_STARTED")) - 1)  # (two sessions were started; the first ended above)
        self.service.admin_sessions.revalidate_all()
        self.assertIn("account was disabled", json.loads(self.audit("ADMIN_SESSION_ENDED")[-1]["details_json"])["ended_because"])

    def test_the_session_view_never_holds_a_secret(self) -> None:
        self.start_session()
        text = json.dumps(self.get("/api/v1/session", self.people["alex-phone"])[2]) + json.dumps(self.overview("alex-phone")[1])
        for token in self.people.values():
            self.assertNotIn(token, text)
            self.assertNotIn(token.split(".")[2], text)

    def test_every_admin_change_type_is_listed_with_its_kind_in_the_one_access_table(self) -> None:
        from forgecommand import request_authority
        admin_names = {name for name in self.service.specs if name.startswith("admin.")}
        self.assertTrue(admin_names)
        for name in admin_names:
            self.assertIn(request_authority.INTENT_ACCESS[name][0], {"admin", "admin_session"}, name)
            self.assertTrue(self.service.specs[name].human_only, name)          # no admin change is automation's
        self.assertTrue(all(self.service.specs[name].admin for name in admin_names - {"admin.session.start"}))
        self.assertFalse(self.service.specs["admin.session.start"].admin)


if __name__ == "__main__":
    unittest.main()
