"""Stage 17a.5 (D-028, D-035): optional sign-in with an identity provider (OpenID Connect), against an in-process stand-in provider over TLS with a test certificate authority.

Discovery, start, callback, the token exchange (client secret, PKCE S256, redirect address), claim validation (issuer, audience, authorized party, expiry, issued-at, nonce, subject,
groups), the single-use ten-minute state bound to its address, account creation and linking, the role from the groups at each sign-in, sessions ending, Block, the last-admin rules,
the outbound-host and redirect restrictions, the client secret sources, and that no secret, code, token or state is stored, audited, logged or returned.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
import urllib.parse
from datetime import datetime, timedelta
from typing import Any
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import oidc
from tests import fast_fixtures
from tests.oidc_world import CLIENT_SECRET, OidcWorld, START, b64, certificates


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    certificates()


class StartTests(OidcWorld):
    def test_it_is_off_by_default_and_nothing_about_a_provider_is_shown(self) -> None:
        status, _h, body = self.anonymous_get(START + "?check=true")
        self.assertEqual((200, False, None), (status, body["configured"], body["label"]))
        status, _h, body = self.anonymous_get(START)
        self.assertEqual(404, status)
        self.assertIn("not turned on", body["message"])
        status, _h, body = self.post_json("/api/v1/sign-in", {"oidc": {"code": "abc", "state": "s" * 43, "binding": "b" * 48}})
        self.assertEqual(404, status)
        self.assertEqual([], self.db.query("SELECT * FROM oidc_pending_states"))
        self.assertEqual([], self.provider.requests)                         # nothing was fetched: no provider is assumed

    def test_check_says_only_whether_the_button_is_shown_and_its_label(self) -> None:
        self.turn_on()
        status, _h, body = self.anonymous_get(START + "?check=true")
        self.assertEqual((200, True, "Example ID"), (status, body["configured"], body["label"]))
        self.assertEqual({"schema_version", "configured", "label", "remember_days"}, set(body))       # (remember_days: how long Remember this device lasts, 0 when not offered)
        for query in ("?check=false", "?check=true&x=1", "?other=1"):
            self.assertEqual(400, self.anonymous_get(START + query)[0], query)

    def test_start_returns_the_authorization_address_with_pkce_a_nonce_and_a_state(self) -> None:
        self.turn_on()
        status, body = self.begin()
        self.assertEqual(200, status, body)
        url = urllib.parse.urlsplit(body["authorization_url"])
        query = {key: values[0] for key, values in urllib.parse.parse_qs(url.query, strict_parsing=True).items()}
        self.assertEqual(self.provider.issuer + "/authorize", f"{url.scheme}://{url.netloc}{url.path}")
        self.assertEqual(("code", "forgecommand", "S256", self.dashboard_origin + "/sign-in", "openid email profile groups"),
                         (query["response_type"], query["client_id"], query["code_challenge_method"], query["redirect_uri"], query["scope"]))
        self.assertGreaterEqual(len(query["state"]), 43)                      # 256 random bits
        self.assertEqual(600, body["expires_in_seconds"])
        (row,) = [dict(item) for item in self.db.query("SELECT * FROM oidc_pending_states")]
        self.assertEqual(hashlib.sha256(query["state"].encode()).hexdigest(), row["state_sha256"])
        self.assertNotIn(query["state"], json.dumps(row))                     # only the digest of the state is kept
        self.assertEqual(b64(hashlib.sha256(row["code_verifier"].encode()).digest()), query["code_challenge"])
        self.assertEqual(row["nonce"], query["nonce"])
        self.assertEqual("192.168.1.70", row["address"])
        self.assertEqual(timedelta(minutes=10), self.clock_value(row["expires_at"]) - self.clock_value(row["created_at"]))
        self.assertNotIn(row["code_verifier"], body["authorization_url"])     # the verifier never leaves the server

    def clock_value(self, text: str):
        from datetime import datetime
        return datetime.fromisoformat(text)

    def test_start_is_throttled_per_address_and_old_states_are_dropped(self) -> None:
        self.turn_on()
        for _ in range(oidc.PENDING_PER_ADDRESS + 3):
            self.assertEqual(200, self.begin(ip="192.168.1.71")[0])
        self.assertEqual(oidc.PENDING_PER_ADDRESS, len(self.db.query("SELECT * FROM oidc_pending_states WHERE address='192.168.1.71'")))
        for _ in range(oidc.START_BURST):
            self.begin(ip="192.168.1.72")
        status, body = self.begin(ip="192.168.1.72")
        self.assertEqual(429, status)
        self.assertIn("Wait a few minutes", body["message"])
        self.assertEqual(200, self.begin(ip="192.168.1.73")[0])               # another address is not held up

    def test_a_listener_without_a_dashboard_address_says_so_plainly(self) -> None:
        self.turn_on()
        with patch.object(self.service, "_listener_origins", return_value=[]):
            status, body = self.begin()
        self.assertEqual(503, status)
        self.assertIn("--api-allow-origin", body["message"])


class SignInTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.turn_on()

    def test_a_person_in_an_operator_group_signs_in_and_gets_the_same_session_as_a_password(self) -> None:
        status, headers, body = self.sign_in_with_provider("team-sam", [self.OPERATOR_GROUP])
        self.assertEqual(200, status, body)
        self.assertEqual("no-store", headers["cache-control"])
        self.assertRegex(body["session"], r"^fcs1\.[0-9a-f]{16}\.[0-9a-f]{64}$")
        self.assertEqual(("team-sam", "operator", "oidc", False), (body["account"]["name"], body["account"]["role"], body["method"], body["remembered"]))
        self.assertEqual(7200, body["idle_limit_seconds"])
        status, _h, session = self.get("/api/v1/session", body["session"])
        self.assertEqual((200, "team-sam", "operator", "oidc"), (status, session["account"]["name"], session["account"]["role"], session["sign_in"]["kind"]))
        self.assertEqual("session:" + self.session_id(body), session["principal_id"])
        self.assertIn("work.submit", session["actions"])
        self.assertFalse(session["admin"])
        account = self.db.query("SELECT * FROM accounts WHERE name='team-sam'")[0]
        link = self.db.query("SELECT * FROM oidc_identities WHERE account_id=?", (account["account_id"],))[0]
        self.assertEqual((self.provider.issuer, "sub-team-sam"), (link["issuer"], link["subject"]))
        self.assertEqual([], self.db.query("SELECT * FROM password_credentials WHERE account_id=?", (account["account_id"],)))

    def test_a_person_in_an_admin_group_becomes_an_admin_and_a_provider_sign_in_is_never_remembered(self) -> None:
        status, _h, body = self.sign_in_with_provider("team-lee", [self.OPERATOR_GROUP, self.ADMIN_GROUP], remember=True)       # (the page does not offer it; a request that asks is ignored)
        self.assertEqual(200, status, body)
        self.assertEqual(("admin", False), (body["account"]["role"], body["remembered"]))
        self.assertEqual(7200, body["idle_limit_seconds"])
        self.assertLessEqual(abs(12 * 3600 - (datetime.fromisoformat(body["expires_at"]) - self.clock()).total_seconds()), 2)
        self.assertTrue(self.get("/api/v1/session", body["session"])[2]["admin"])

    def test_the_sign_in_is_recorded_with_the_method_and_no_secret(self) -> None:
        _s, _h, body = self.sign_in_with_provider("team-sam")
        (row,) = [dict(item) for item in self.audit("SIGN_IN")][-1:]
        details = json.loads(row["details_json"])
        self.assertEqual(("team-sam", "oidc", "192.168.1.70", "Firefox on Linux"), (details["account_name"], details["method"], details["address"], details["device_label"]))
        self.assertEqual("session:" + self.session_id(body), row["actor"])
        created = self.audit_details("ACCOUNT_CREATED")[-1]
        self.assertEqual(("team-sam", "operator", "identity provider"), (created["account_name"], created["role"], created["source"]))
        from forgecommand import timeline
        self.assertIn("team-sam signed in", timeline.describe(dict(self.audit("SIGN_IN")[-1]))["sentence"])
        overview = self.overview("alex-phone")[1] if self.start_session("alex-phone")[0] == 200 else {}
        activity = [item for item in overview.get("sign_in_activity", []) if item["account"] == "team-sam"]
        self.assertEqual(("A person signed in through the identity provider", "oidc", True), (activity[0]["what"], activity[0]["method"], activity[0]["can_block"]))

    def test_no_code_token_state_verifier_nonce_or_client_secret_is_kept_logged_or_returned(self) -> None:
        with self.assertLogs("forgecommand", level=logging.DEBUG) as logged:
            logging.getLogger("forgecommand").debug("capture started")
            status, started = self.begin()
            code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
            pending = dict(self.db.query("SELECT * FROM oidc_pending_states")[0])
            status, _h, body = self.finish(code, state)
            self.assertEqual(200, status, body)
        id_token = self.provider.id_token({"nonce": pending["nonce"], "claims": self.user("team-sam"), "change": {}})
        access_token = next(iter(self.provider.access_tokens))
        recorded = self.everything_recorded() + "\n".join(logged.output) + json.dumps(body)
        for secret in (code, CLIENT_SECRET, pending["code_verifier"], pending["nonce"], access_token, id_token.split(".")[1]):
            self.assertNotIn(secret, recorded, secret[:10])
        settings = json.dumps([dict(row) for row in self.db.query("SELECT * FROM controller_settings_versions")])
        self.assertNotIn(CLIENT_SECRET, settings)
        self.assertIn(f"file:{self.secret_file}", settings)                   # the setting names where the secret is read from, never the secret
        self.assertEqual([], self.db.query("SELECT * FROM oidc_pending_states"))   # single use: gone

    def test_the_client_secret_and_pkce_verifier_reach_the_token_endpoint_and_nothing_else_does(self) -> None:
        self.sign_in_with_provider("team-sam")
        token_calls = [item for item in self.provider.requests if item["path"] == "/token"]
        self.assertEqual(1, len(token_calls))                                  # (the saved setting's own test was forgotten by turn_on)
        self.assertEqual("basic", token_calls[0]["auth"])
        self.assertIn("code_verifier", token_calls[0]["form_keys"])
        self.assertNotIn("client_secret", token_calls[0]["form_keys"])
        self.assertEqual({"localhost:%d" % self.provider.port}, {item["host"] for item in self.provider.requests})

    def test_a_provider_that_wants_the_secret_in_the_body_gets_it_there(self) -> None:
        self.provider.discovery_changes["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
        self.service.oidc._discovery_cache.clear()
        self.assertEqual(200, self.sign_in_with_provider("team-sam")[0])
        token_call = [item for item in self.provider.requests if item["path"] == "/token"][-1]
        self.assertEqual("post", token_call["auth"])

    def test_the_second_sign_in_is_the_same_person_and_the_role_follows_the_groups_each_time(self) -> None:
        first = self.sign_in_with_provider("team-sam", [self.OPERATOR_GROUP])[2]
        self.assertEqual("operator", first["account"]["role"])
        second = self.sign_in_with_provider("team-sam-renamed", [self.OPERATOR_GROUP, self.ADMIN_GROUP], sub="sub-team-sam")[2]    # same subject: same account, not a new one
        self.assertEqual(("team-sam", "admin"), (second["account"]["name"], second["account"]["role"]))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM oidc_identities")[0][0])
        self.assertEqual("admin", self.get("/api/v1/session", first["session"])[2]["account"]["role"])           # the earlier session sees the new role at once
        self.assertEqual("ACCOUNT_ROLE_CHANGED", self.audit("ACCOUNT_ROLE_CHANGED")[-1]["event_type"])
        third = self.sign_in_with_provider("team-sam", [self.OPERATOR_GROUP], sub="sub-team-sam")[2]
        self.assertEqual("operator", third["account"]["role"])
        self.assertEqual(2, len(self.audit("ACCOUNT_ROLE_CHANGED")))

    def test_a_new_person_never_takes_over_an_account_that_already_has_their_name(self) -> None:
        status, _h, body = self.sign_in_with_provider("Alex", [self.OPERATOR_GROUP])            # Alex is a local administrator
        self.assertEqual(200, status, body)
        self.assertEqual(("Alex-2", "operator"), (body["account"]["name"], body["account"]["role"]))
        self.assertEqual("admin", self.db.query("SELECT role FROM accounts WHERE name='Alex'")[0][0])
        self.assertEqual([], self.db.query("SELECT * FROM oidc_identities WHERE account_id=?", (self.account_id("Alex"),)))

    def test_names_are_made_from_the_username_the_email_or_the_subject_and_are_always_valid(self) -> None:
        for claims, expected in (({"preferred_username": "sam.o'brien/x"}, "sam.o-brien-x"), ({"preferred_username": None, "email": "robin@id.example.test"}, "robin-id.example.test"),
                                 ({"preferred_username": None, "email": None}, "person-"), ({"preferred_username": "x" * 80}, "x" * 34)):
            name = oidc.account_name_from({**claims}, "subject-1")
            self.assertTrue(name.startswith(expected), (claims, name))
            self.assertTrue(acc._NAME.fullmatch(name), name)

    def test_the_first_account_is_never_created_by_a_provider_sign_in(self) -> None:
        with patch.object(acc, "accounts_exist", return_value=False):
            status, _h, body = self.sign_in_with_provider("team-sam")
        self.assertEqual(401, status)
        self.assertIn("first account must be created by an administrator", body["message"])
        self.assertEqual([], self.db.query("SELECT * FROM oidc_identities"))
        self.assertEqual([], self.db.query("SELECT * FROM accounts WHERE name='team-sam'"))

    def test_provider_accounts_have_no_password_no_setup_code_and_no_role_to_change_here(self) -> None:
        self.sign_in_with_provider("team-sam")
        account_id = self.account_id("team-sam")
        self.assertEqual(401, self.sign_in("team-sam", "purple harbor lantern 47")[0])
        from forgecommand.credentials import CredentialError
        with self.assertRaises(CredentialError) as raised:
            self.service.credentials.issue_setup_code("team-sam", actor="test")
        self.assertIn("identity provider", str(raised.exception))
        from forgecommand.accounts import AccountError
        with self.assertRaises(AccountError) as raised:
            self.accounts.set_role("team-sam", "admin", actor="test")
        self.assertIn("groups there at every sign-in", str(raised.exception))
        self.assertEqual("operator", self.db.query("SELECT role FROM accounts WHERE account_id=?", (account_id,))[0][0])
        self.start_session("alex-phone")
        status, shown = self.preview("alex-phone", "admin.account.issue_setup_code", account_id)
        self.assertEqual(200, status, shown)
        self.assertIn("no password and no setup code", shown["preview"]["blocked"])
        status, shown = self.preview("alex-phone", "admin.account.set_role", account_id, {"role": "admin"})
        self.assertIn("groups there at every sign-in", shown["preview"]["blocked"])
        person = [item for item in self.overview("alex-phone")[1]["people"] if item["name"] == "team-sam"][0]
        self.assertTrue(person["provider"])

    def test_a_provider_admin_counts_for_the_last_administrator_rules(self) -> None:
        self.start_session("alex-phone")
        status, shown = self.preview("alex-phone", "admin.account.disable", self.account_id("Alex"))
        self.assertIn("last active administrator", shown["preview"]["blocked"])           # Alex is the only administrator so far
        self.sign_in_with_provider("team-lee", [self.ADMIN_GROUP])
        admins = [row["name"] for row in self.db.query("SELECT name FROM accounts WHERE role='admin' AND state='active' ORDER BY name")]
        self.assertEqual(["Alex", "team-lee"], admins)
        status, shown = self.preview("alex-phone", "admin.account.disable", self.account_id("Alex"))
        self.assertIsNone(shown["preview"]["blocked"])                                    # team-lee, from the provider, is another administrator
        self.must("alex-phone", "admin.account.disable", self.account_id("team-lee"))       # Alex remains
        status, shown = self.preview("alex-phone", "admin.account.disable", self.account_id("Alex"))
        self.assertIn("last active administrator", shown["preview"]["blocked"])


class RefusalTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.turn_on()

    attempts = 0

    def refused(self, change: dict[str, Any] | None = None, *, groups: list[str] | None = None, expect: int = 401, **claims: Any) -> dict:
        RefusalTests.attempts += 1
        status, _h, body = self.sign_in_with_provider("team-sam", groups, change=change, ip=f"192.168.2.{RefusalTests.attempts % 250 + 1}", **claims)
        self.assertEqual(expect, status, body)
        self.assertEqual([], self.db.query("SELECT * FROM oidc_identities"))
        self.assertEqual([], self.db.query("SELECT * FROM password_sessions"))
        return body

    def test_every_claim_that_binds_the_token_to_this_sign_in_is_checked(self) -> None:
        now = int(__import__("time").time())
        for label, change in (("issuer", {"iss": "https://elsewhere.example.test"}), ("no issuer", {"iss": None}), ("audience", {"aud": "someone-else"}), ("audience list", {"aud": ["a", "b"]}),
                              ("several audiences without azp", {"aud": ["forgecommand", "another"]}), ("azp", {"aud": ["forgecommand", "another"], "azp": "another"}),
                              ("azp alone", {"azp": "another"}), ("expired", {"exp": now - 3600}), ("no exp", {"exp": None}), ("exp text", {"exp": "soon"}),
                              ("future iat", {"iat": now + 3600}), ("old iat", {"iat": now - 7200}), ("no iat", {"iat": None}), ("wrong nonce", {"nonce": "not-the-nonce-we-sent-xx"}),
                              ("no nonce", {"nonce": None}), ("no subject", {"sub": None}), ("empty subject", {"sub": ""}), ("numeric subject", {"sub": 5}), ("nan exp", {"exp": float("nan")})):
            body = self.refused(change)
            self.assertIn("could not be accepted", body["message"], label)
        reasons = {json.loads(row["details_json"]).get("why") for row in self.audit("AUTHENTICATION_FAILED")}
        self.assertLessEqual({"claims:issuer", "claims:audience", "claims:azp", "claims:expired", "claims:issued_at", "claims:nonce", "claims:subject"} - reasons, {"claims:too_old"})

    def test_several_audiences_are_fine_when_the_authorized_party_is_this_client(self) -> None:
        status, _h, body = self.sign_in_with_provider("team-sam", change={"aud": ["forgecommand", "another"], "azp": "forgecommand"})
        self.assertEqual(200, status, body)

    def test_groups_that_are_missing_malformed_or_unmapped_refuse_the_sign_in(self) -> None:
        for label, change in (("missing", {"groups": None}), ("a string", {"groups": "forge-admins"}), ("numbers", {"groups": [1, 2]}), ("a map", {"groups": {"forge-admins": True}})):
            body = self.refused(change)
            self.assertIn("did not say which groups", body["message"], label)
        body = self.refused(groups=["somebody-else"])
        self.assertIn("not in a group that may use ForgeCommand", body["message"])
        body = self.refused(groups=[])
        self.assertIn("not in a group that may use ForgeCommand", body["message"])

    def test_group_names_match_exactly_never_by_prefix_substring_or_case(self) -> None:
        for name in ("forge-admin", "forge-admins-extra", "FORGE-ADMINS", "xforge-admins", " forge-admins", "forge-admins "):
            self.refused(groups=[name])
        self.assertEqual("admin", oidc.role_for(["forge-admins"], {"admin_groups": ["forge-admins"], "operator_groups": []}))

    def test_groups_from_the_userinfo_endpoint_are_used_only_when_the_token_has_none_and_must_belong_to_the_same_subject(self) -> None:
        self.provider.userinfo["sub-team-sam"] = {"groups": [self.OPERATOR_GROUP]}
        status, _h, body = self.sign_in_with_provider("team-sam", change={"groups": None})
        self.assertEqual((200, "operator"), (status, body["account"]["role"]))
        self.assertEqual(1, len([item for item in self.provider.requests if item["path"] == "/userinfo"]))
        self.provider.userinfo["sub-other"] = {"groups": [self.ADMIN_GROUP]}
        status, started = self.begin(ip="192.168.1.81")                                                  # userinfo that does not name an allowed group
        code, state = self.provider.authorize(started["authorization_url"], self.user("other"), change={"groups": None})
        self.provider.userinfo["sub-other"] = {"groups": ["somebody-else"]}
        self.assertEqual(401, self.finish(code, state, ip="192.168.1.81")[0])
        status, started = self.begin(ip="192.168.1.82")                                                  # userinfo that is about somebody else is not believed
        code, state = self.provider.authorize(started["authorization_url"], self.user("third"), change={"groups": None})
        self.provider.userinfo["sub-third"] = {"groups": [self.ADMIN_GROUP]}
        self.assertEqual(200, self.finish(code, state, ip="192.168.1.82")[0])

    def test_userinfo_that_speaks_about_somebody_else_is_not_believed(self) -> None:
        self.provider.userinfo["sub-team-sam"] = {"groups": [self.ADMIN_GROUP]}
        self.provider.userinfo_subject = "sub-somebody-else"
        body = self.refused({"groups": None})
        self.assertIn("did not say which groups", body["message"])

    def test_a_refusal_is_in_the_sign_in_activity_with_its_reason_and_the_person_named(self) -> None:
        self.sign_in_with_provider("team-sam", [self.OPERATOR_GROUP])
        self.sign_in_with_provider("team-sam", ["somebody-else"], ip="192.168.1.84")
        self.assertEqual(401, self.sign_in_with_provider("team-lee", ip="192.168.1.85", change={"nonce": "not-the-nonce-we-sent-xx"})[0])
        self.assertEqual(200, self.start_session("alex-phone")[0])
        rows = [item for item in self.overview("alex-phone")[1]["sign_in_activity"] if item["method"] == "oidc" and item["result"] == "refused"]
        reasons = sorted(item["reason"] for item in rows)
        self.assertEqual(["the person is not in a group that may use ForgeCommand", "the provider's answer did not pass the controller's checks"], reasons)
        named = [item for item in rows if item["account"]]
        self.assertEqual(["team-sam"], [item["account"] for item in named])
        self.assertTrue(all(item["address"] for item in rows))
        for item in rows:
            self.assertNotIn("nonce", json.dumps(item))

    def test_the_state_is_single_use_even_when_the_sign_in_was_refused(self) -> None:
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam", ["somebody-else"]))
        self.assertEqual(401, self.finish(code, state)[0])
        status, _h, body = self.finish(code, state)
        self.assertEqual(401, status)
        self.assertIn("expired or was already used", body["message"])
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        self.assertEqual(200, self.finish(code, state)[0])
        status, _h, body = self.finish(code, state)
        self.assertEqual(401, status)
        self.assertIn("expired or was already used", body["message"])

    def test_a_state_expires_after_ten_minutes(self) -> None:
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        self.clock.advance(minutes=11)
        status, _h, body = self.finish(code, state)
        self.assertEqual(401, status)
        self.assertIn("expired or was already used", body["message"])
        self.assertEqual([], self.db.query("SELECT * FROM oidc_identities"))
        self.assertEqual([], [item for item in self.provider.requests if item["path"] == "/token"])    # nothing was sent to the provider

    def test_a_state_started_at_one_address_is_refused_at_another(self) -> None:
        status, started = self.begin(ip="192.168.1.90")
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        status, _h, body = self.finish(code, state, ip="192.168.1.91")
        self.assertEqual(401, status)
        self.assertIn("different address", body["message"])
        self.assertEqual(401, self.finish(code, state, ip="192.168.1.90")[0])      # and it is gone for the right address too
        self.assertEqual([], [item for item in self.provider.requests if item["path"] == "/token"])

    def test_unknown_and_malformed_states_and_codes_are_refused_without_contacting_the_provider(self) -> None:
        for code, state in (("abc", "s" * 43), ("a b", "s" * 43), ("abc", "short"), ("abc", "state with spaces " * 3), ("", "s" * 43)):
            status, _h, body = self.post_json("/api/v1/sign-in", {"oidc": {"code": code, "state": state}}, **{"X-Forwarded-For": "192.168.1.92"})
            self.assertIn(status, (400, 401), (code, state, body))
        for body in ({"oidc": "x"}, {"oidc": {"code": "a"}}, {"oidc": {"code": "a", "state": "b", "x": 1}}, {"oidc": {"code": 1, "state": 2}}, {"oidc": {"code": "a", "state": "b"}, "name": "Alex"},
                     {"oidc": {"code": "a" * 2001, "state": "b" * 43}}, {"oidc": {"code": "a", "state": "b" * 101}}):
            self.assertEqual(400, self.post_json("/api/v1/sign-in", body)[0], body)
        self.assertEqual([], [item for item in self.provider.requests if item["path"] == "/token"])

    def test_settings_that_changed_between_start_and_finish_refuse_the_sign_in(self) -> None:
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        self.turn_on(label="Another Name")
        status, _h, body = self.finish(code, state)
        self.assertEqual(401, status)
        self.assertIn("settings changed", body["message"])

    def test_pkce_is_verified_by_the_provider_and_a_wrong_challenge_fails(self) -> None:
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"), challenge=b64(hashlib.sha256(b"a different verifier").digest()))
        status, _h, body = self.finish(code, state)
        self.assertEqual(401, status)
        self.assertIn("did not accept the sign-in code", body["message"])
        self.assertEqual([], self.db.query("SELECT * FROM oidc_identities"))

    def test_a_replayed_code_is_refused_by_the_provider(self) -> None:
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        self.assertEqual(200, self.finish(code, state)[0])
        status, started = self.begin()
        _code, state2 = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        status, _h, body = self.finish(code, state2)                          # the first code with a new state: the provider says the code is spent
        self.assertEqual(401, status)

    def test_repeated_refusals_make_the_address_wait_but_a_person_outside_the_groups_is_not_counted(self) -> None:
        for _ in range(8):
            status, _h, body = self.sign_in_with_provider("team-sam", ["somebody-else"], ip="192.168.1.80")        # not guesses: never counted, from one address
            self.assertEqual(401, status, body)
        self.assertEqual(0, self.service._address_wait("192.168.1.80"))
        for index in range(5):                                                                              # wrong codes are guesses: the fifth starts the wait
            status, started = self.begin(ip="192.168.1.95")
            state = started["authorization_url"].split("state=")[1].split("&")[0]
            status, _h, body = self.finish("wrong-code-%d" % index, state, ip="192.168.1.95")
            self.assertEqual(401 if index < 4 else 429, status, body)
        status, _h, body = self.finish("wrong-code-9", "x" * 43, ip="192.168.1.95")
        self.assertEqual(429, status)
        self.assertIn("none is checked", body["message"])
        self.assertEqual([], self.audit("PASSWORD_SIGN_IN_FAILED"))
        self.assertTrue(any(json.loads(row["details_json"]).get("method") == "oidc" for row in self.audit("SIGN_IN_REPEATED_FAILURES")))
        self.assertEqual(200, self.sign_in_with_provider("team-sam", ip="192.168.1.96")[0])                    # another address is not held up


class SessionTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.turn_on()

    def test_a_person_removed_from_the_groups_is_refused_and_every_sign_in_of_theirs_ends(self) -> None:
        first = self.sign_in_with_provider("team-sam", [self.OPERATOR_GROUP])[2]
        other = self.sign_in_with_provider("team-sam", [self.OPERATOR_GROUP], ip="192.168.1.71")[2]
        self.assertEqual(200, self.get("/api/v1/session", first["session"])[0])
        status, _h, body = self.sign_in_with_provider("team-sam", ["somebody-else"])
        self.assertEqual(401, status)
        self.assertIn("not in a group that may use ForgeCommand", body["message"])
        for session in (first, other):
            self.assertEqual(401, self.get("/api/v1/session", session["session"])[0])
        self.assertEqual("active", self.db.query("SELECT state FROM accounts WHERE name='team-sam'")[0][0])     # not disabled: put back in a group, they sign in again
        self.assertEqual(200, self.sign_in_with_provider("team-sam", [self.OPERATOR_GROUP])[0])

    def test_a_blocked_account_is_refused_and_its_sign_ins_end(self) -> None:
        session = self.sign_in_with_provider("team-sam")[2]
        self.start_session("alex-phone")
        row = [item for item in self.overview("alex-phone")[1]["sign_in_activity"] if item["account"] == "team-sam" and item["can_block"]][0]
        self.must("alex-phone", "admin.signin.block", str(row["audit_id"]))
        self.assertEqual(403, self.get("/api/v1/session", session["session"])[0])
        status, _h, body = self.sign_in_with_provider("team-sam")
        self.assertEqual(403, status)
        self.assertIn("team-sam is disabled", body["message"])
        self.assertEqual("account_disabled", body["error"])
        self.assertEqual([], self.audit("AUTHENTICATION_FAILED") and [item for item in self.audit("AUTHENTICATION_FAILED") if "disabled" not in item["details_json"]])

    def test_a_removed_account_cannot_come_back_through_the_provider(self) -> None:
        self.sign_in_with_provider("team-sam")
        self.start_session("alex-phone")
        self.must("alex-phone", "admin.account.remove", self.account_id("team-sam"))
        status, _h, body = self.sign_in_with_provider("team-sam")
        self.assertEqual(403, status)
        self.assertIn("was removed", body["message"])

    def test_turning_the_provider_off_ends_its_sign_ins_and_leaves_password_and_token_sign_in_alone(self) -> None:
        provider_session = self.sign_in_with_provider("team-sam")[2]
        password_session = self.sign_up()
        self.start_session("alex-phone")
        shown = self.preview("alex-phone", "admin.signin.disable_oidc", "sign_in", {"based_on": self.settings_version()})[1]
        self.assertIn("signed out", " ".join(shown["preview"]["changes"]))
        body = self.must("alex-phone", "admin.signin.disable_oidc", "sign_in", {"based_on": self.settings_version()})
        self.assertEqual(1, body["result"]["sessions_ended"])
        self.assertEqual(401, self.get("/api/v1/session", provider_session["session"])[0])
        self.assertEqual(200, self.get("/api/v1/session", password_session["session"])[0])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alex-phone"])[0])
        self.assertEqual(False, self.anonymous_get(START + "?check=true")[2]["configured"])
        self.assertEqual(404, self.begin()[0])
        self.assertEqual(404, self.post_json("/api/v1/sign-in", {"oidc": {"code": "abc", "state": "s" * 43, "binding": "b" * 48}})[0])

    def test_the_sweep_finishes_turning_the_provider_off_and_drops_stale_pending_sign_ins(self) -> None:
        from forgecommand.settings_store import SIGN_IN_OIDC
        session = self.sign_in_with_provider("team-sam")[2]
        self.begin(ip="192.168.1.99")
        self.assertEqual(0, self.service.oidc.sweep())                                         # on: nothing to end, and a fresh pending sign-in stays
        self.assertEqual(1, len(self.db.query("SELECT * FROM oidc_pending_states")))
        self.clock.advance(minutes=11)
        self.service.oidc.sweep()
        self.assertEqual([], self.db.query("SELECT * FROM oidc_pending_states"))
        self.service.admin.settings.change({SIGN_IN_OIDC: None}, based_on=self.settings_version(), actor="test", reason="the process stopped right after this", may_remove_lock=False)
        self.assertEqual(1, self.service.oidc.sweep())
        self.assertEqual(401, self.get("/api/v1/session", session["session"])[0])
        self.assertEqual(0, self.service.oidc.sweep())

    def test_sessions_of_a_provider_account_can_be_ended_by_an_administrator_and_by_the_person(self) -> None:
        session = self.sign_in_with_provider("team-sam")[2]
        self.start_session("alex-phone")
        sessions = self.overview("alex-phone")[1]["sessions"]
        mine = [item for item in sessions if item["account"] == "team-sam"][0]
        self.assertEqual("oidc", mine["method"])
        self.must("alex-phone", "admin.signin_session.end", mine["session_id"])
        self.assertEqual(401, self.get("/api/v1/session", session["session"])[0])
        again = self.sign_in_with_provider("team-sam")[2]
        status, _h, out = self.post_json("/api/v1/sign-out", {}, Authorization="Bearer " + again["session"])
        self.assertEqual(200, status, out)
        self.assertEqual(401, self.get("/api/v1/session", again["session"])[0])

    def test_the_account_page_tells_a_provider_account_it_has_no_password(self) -> None:
        session = self.sign_in_with_provider("team-sam")[2]
        status, _h, view = self.get("/api/v1/account", session["session"])
        self.assertEqual((200, True, "oidc"), (status, view["provider"], view["sign_in"]["kind"]))
        self.assertEqual({"set": False, "set_at": None}, view["password"])
        self.assertEqual("oidc", view["sessions"][0]["method"])


class ProviderRestrictionTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.turn_on()
        self.provider.requests.clear()
        self.service.oidc._discovery_cache.clear()

    def test_endpoints_on_other_hosts_are_refused_and_nothing_is_sent_there(self) -> None:
        for field in ("token_endpoint", "authorization_endpoint"):
            self.service.oidc._discovery_cache.clear()
            self.provider.discovery_changes[field] = "https://evil.example.test/" + field
            status, body = self.begin()
            self.assertEqual(503, status, body)
            self.assertIn("provider", body["message"])
            self.provider.discovery_changes.pop(field)
        self.assertEqual({"localhost:%d" % self.provider.port}, {item["host"] for item in self.provider.requests})

    def test_a_token_endpoint_on_a_listed_extra_host_is_allowed(self) -> None:
        self.turn_on(extra_hosts=[f"127.0.0.1:{self.provider.port}"])
        self.service.oidc._discovery_cache.clear()
        self.provider.discovery_changes["token_endpoint"] = f"https://127.0.0.1:{self.provider.port}/token"
        self.assertEqual(200, self.sign_in_with_provider("team-sam")[0])
        self.assertIn(f"127.0.0.1:{self.provider.port}", {item["host"] for item in self.provider.requests})

    def test_a_discovery_document_for_a_different_issuer_is_refused(self) -> None:
        self.provider.discovery_changes["issuer"] = "https://other.example.test"
        status, body = self.begin()
        self.assertEqual(503, status)
        self.assertIn("different provider", body["message"])

    def test_discovery_that_lacks_pkce_s256_or_the_code_flow_is_refused(self) -> None:
        for change in ({"code_challenge_methods_supported": ["plain"]}, {"response_types_supported": ["token"]}, {"grant_types_supported": ["implicit"]},
                       {"token_endpoint_auth_methods_supported": ["private_key_jwt"]}, {"authorization_endpoint": None}, {"token_endpoint": "ftp://x.example.test/t"}):
            self.service.oidc._discovery_cache.clear()
            self.provider.discovery_changes = dict(change)
            self.assertEqual(503, self.begin(ip="192.168.1.99")[0], change)

    def test_an_untrusted_certificate_is_refused_and_a_private_ca_file_is_trusted_only_when_given(self) -> None:
        self.force_setting(ca_file=certificates()["other-ca.pem"])
        with self.assertLogs("forgecommand", level=logging.WARNING) as logged:
            status, body = self.begin()
        self.assertEqual(503, status)
        self.assertNotIn(certificates()["other-ca.pem"], json.dumps(body))                      # the person is not told paths
        self.assertIn("certificate", "\n".join(logged.output))
        report = self.service.oidc.test({**self.config, "ca_file": None}, origin=self.dashboard_origin)       # system trust does not know the test CA
        self.assertFalse(report["ok"])
        self.assertIn("certificate", report["summary"])

    def test_a_redirect_to_another_host_and_a_redirected_post_are_not_followed(self) -> None:
        self.service.oidc._discovery_cache.clear()
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        self.provider.token_behaviour = {"redirect": "https://evil.example.test/steal"}
        status, _h, body = self.finish(code, state)
        self.assertEqual(503, status)
        self.assertEqual([], self.db.query("SELECT * FROM oidc_identities"))
        self.assertEqual({"localhost:%d" % self.provider.port}, {item["host"] for item in self.provider.requests})

    def test_a_discovery_redirect_to_another_host_is_not_followed(self) -> None:
        self.provider.discovery_redirect = "https://evil.example.test/.well-known/openid-configuration"
        status, body = self.begin()
        self.assertEqual(503, status)
        self.assertEqual({"localhost:%d" % self.provider.port}, {item["host"] for item in self.provider.requests})

    def test_a_response_larger_than_a_megabyte_is_refused(self) -> None:
        self.service.oidc._discovery_cache.clear()
        self.provider.discovery_body = b'{"issuer": "' + b"x" * (oidc.MAX_RESPONSE_BYTES + 10) + b'"}'
        status, body = self.begin()
        self.assertEqual(503, status)

    def test_a_refused_client_is_reported_to_the_administrator_not_to_the_person(self) -> None:
        self.provider.secret = "a-different-secret"
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        with self.assertLogs("forgecommand", level=logging.WARNING) as logged:
            status, _h, body = self.finish(code, state)
        self.assertEqual(503, status)
        self.assertIn("client id or secret", body["message"])
        self.assertIn("refused", "\n".join(logged.output))
        self.assertNotIn(CLIENT_SECRET, "\n".join(logged.output) + json.dumps(body))

    def test_the_provider_being_down_is_not_a_failed_guess(self) -> None:
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        self.provider.token_behaviour = {"status": 500, "body": {"error": "server_error"}}
        status, _h, body = self.finish(code, state)
        self.assertEqual(503, status, body)
        self.assertIn("could not complete the sign-in", body["message"])
        for _ in range(8):
            status, started = self.begin()
            code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
            self.assertEqual(503, self.finish(code, state)[0])
        self.assertEqual(0, self.service._address_wait("192.168.1.70"))


class ClientSecretSourceTests(OidcWorld):
    def read(self, source: str, **kwargs):
        return oidc.read_secret(source, directory=self.secret_dir, **kwargs)

    def test_a_secret_file_must_be_private_owned_by_the_controller_user_and_not_a_symbolic_link(self) -> None:
        source = f"file:{self.secret_file}"
        self.assertEqual(CLIENT_SECRET, self.read(source))
        os.chmod(self.secret_file, 0o640)
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            self.read(source)
        self.assertIn("chmod 600", raised.exception.detail)
        self.assertNotIn(CLIENT_SECRET, str(raised.exception) + raised.exception.detail)
        os.chmod(self.secret_file, 0o600)
        link = self.secret_dir / "link"
        link.symlink_to(self.secret_file)
        with self.assertRaises(oidc.OidcUnavailable):
            self.read(f"file:{link}")
        with self.assertRaises(oidc.OidcUnavailable):
            self.read(f"file:{self.secret_dir}/missing")
        (self.secret_dir / "empty").write_text("\n")
        os.chmod(self.secret_dir / "empty", 0o600)
        with self.assertRaises(oidc.OidcUnavailable):
            self.read(f"file:{self.secret_dir}/empty")

    def test_a_secret_file_must_be_directly_inside_the_controllers_private_directory(self) -> None:
        """B2(b): a setting cannot name an SSH key, the credential key or any other private file of the controller's user."""
        outside = self.secret_dir.parent / "credential-key"
        outside.write_text("not a client secret\n")
        os.chmod(outside, 0o600)
        sub = self.secret_dir / "nested"
        sub.mkdir(mode=0o700)
        (sub / "secret").write_text("nested\n")
        os.chmod(sub / "secret", 0o600)
        home_like = self.secret_dir.parent.parent / "id_ed25519"
        home_like.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        os.chmod(home_like, 0o600)
        for path in (str(outside), str(sub / "secret"), str(home_like), f"{self.secret_dir}/../credential-key", f"{self.secret_dir}/./client-secret"):
            with self.subTest(path=path):
                with self.assertRaises(oidc.OidcUnavailable) as raised:
                    self.read(f"file:{path}")
                self.assertIn("directly inside", raised.exception.detail)
                self.assertNotIn("not a client secret", str(raised.exception) + raised.exception.detail)
        self.assertEqual(CLIENT_SECRET, self.read(f"file:{self.secret_file}"))

    def test_the_private_directory_must_be_private(self) -> None:
        os.chmod(self.secret_dir, 0o750)
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            self.read(f"file:{self.secret_file}")
        self.assertIn("chmod 700", raised.exception.detail)
        with self.assertRaises(oidc.OidcUnavailable):
            oidc.prepare_directory(self.secret_dir)
        os.chmod(self.secret_dir, 0o700)
        self.assertEqual(self.secret_dir, oidc.prepare_directory(self.secret_dir))

    def test_a_systemd_credential_is_read_from_the_credentials_directory_and_must_be_named_for_this(self) -> None:
        credentials = self.secret_dir.parent / "creds"
        credentials.mkdir()
        (credentials / "forgecommand-oidc").write_text(CLIENT_SECRET)
        os.chmod(credentials / "forgecommand-oidc", 0o400)
        (credentials / "database-password").write_text("something else")
        os.chmod(credentials / "database-password", 0o400)
        environ = {"CREDENTIALS_DIRECTORY": str(credentials)}
        self.assertEqual(CLIENT_SECRET, self.read("systemd:forgecommand-oidc", environ=environ))
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            self.read("systemd:forgecommand-oidc", environ={})
        self.assertIn("LoadCredential", raised.exception.detail)
        with self.assertRaises(oidc.OidcUnavailable):
            self.read("systemd:database-password", environ=environ)                              # another credential of the service
        with self.assertRaises(oidc.OidcConfigInvalid) as raised:
            oidc.canonical_config({**self.config, "client_secret_source": "systemd:database-password"})
        self.assertIn("forgecommand-oidc", str(raised.exception))
        os.chmod(credentials / "forgecommand-oidc", 0o444)
        with self.assertRaises(oidc.OidcUnavailable):
            self.read("systemd:forgecommand-oidc", environ=environ)
        for bad in ("systemd:../x", "systemd:a/b", "file:relative", "plain-secret", "env:X", "file:/x/../y"):
            with self.assertRaises(oidc.OidcError):
                oidc.canonical_config({**self.config, "client_secret_source": bad})

    def test_the_secret_is_read_fresh_at_each_use(self) -> None:
        self.turn_on()
        self.assertEqual(200, self.sign_in_with_provider("team-sam")[0])
        self.secret_file.write_text("rotated-secret-value\n")
        self.provider.secret = "rotated-secret-value"
        self.assertEqual(200, self.sign_in_with_provider("team-sam", ip="192.168.1.71")[0])          # no restart, no new setting
        self.provider.secret = CLIENT_SECRET
        self.assertEqual(503, self.sign_in_with_provider("team-sam", ip="192.168.1.72")[0])

    def test_an_unreadable_secret_gives_the_person_plain_words_and_the_log_the_detail(self) -> None:
        self.turn_on()
        status, started = self.begin()
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        os.chmod(self.secret_file, 0o644)
        with self.assertLogs("forgecommand", level=logging.WARNING) as logged:
            status, _h, body = self.finish(code, state)
        self.assertEqual(503, status)
        self.assertNotIn(str(self.secret_file), body["message"])
        self.assertIn(str(self.secret_file), "\n".join(logged.output))
        self.assertNotIn(CLIENT_SECRET, "\n".join(logged.output))


class SettingValidationTests(OidcWorld):
    def test_the_setting_is_validated_in_plain_words(self) -> None:
        for change, words in (({"issuer": "http://id.example.test"}, "https://"), ({"issuer": "https://user:pw@id.example.test"}, "user name"), ({"issuer": "ftp://id.example.test"}, "https://"),
                              ({"issuer": "https://id.example.test/?x=1"}, "no query"), ({"issuer": "id.example.test"}, "https://"), ({"issuer": "https://id.example.test#frag"}, "fragment"),
                              ({"client_id": ""}, "client id is needed"), ({"admin_groups": [], "operator_groups": []}, "at least one group"), ({"label": "<b>"}, "button label"),
                              ({"scopes": ["email"]}, None), ({"scopes": ["bad scope"]}, "scope"), ({"groups_claim": "a b"}, "claim"), ({"ca_file": "relative.pem"}, "absolute"),
                              ({"extra_hosts": ["bad host!"]}, "extra host"), ({"extra_hosts": ["a.example.test:99999"]}, "port"), ({"admin_groups": ["x" * 65]}, "at most 64"),
                              ({"unknown": 1}, "unsupported field")):
            if words is None:
                self.assertEqual("openid", oidc.canonical_config({**self.config, **change})["scopes"][0])
                continue
            with self.assertRaises(oidc.OidcConfigInvalid) as raised:
                oidc.canonical_config({**self.config, **change})
            self.assertIn(words, str(raised.exception), change)
            self.assertIn("Nothing was changed", str(raised.exception))

    def test_plain_http_is_refused_everywhere_unless_the_test_harness_switch_allows_a_loopback_address(self) -> None:
        for issuer in ("http://127.0.0.1:9", "http://localhost:9", "http://192.168.1.5"):
            with self.assertRaises(oidc.OidcConfigInvalid) as raised:
                oidc.canonical_config({**self.config, "issuer": issuer})
            self.assertIn("https://", str(raised.exception))
        with patch.dict(os.environ, {oidc.TEST_LOOPBACK_HTTP_VARIABLE: "1"}):
            self.assertEqual("http://127.0.0.1:9", oidc.canonical_config({**self.config, "issuer": "http://127.0.0.1:9"})["issuer"])
            self.assertEqual("http://localhost:9", oidc.canonical_config({**self.config, "issuer": "http://localhost:9"})["issuer"])
            with self.assertRaises(oidc.OidcConfigInvalid):                      # even then, only a loopback address
                oidc.canonical_config({**self.config, "issuer": "http://192.168.1.5"})

    def test_defaults_are_filled_and_the_form_is_canonical(self) -> None:
        config = oidc.canonical_config({"issuer": "https://id.example.test", "client_id": "forgecommand", "client_secret_source": "systemd:forgecommand-oidc", "admin_groups": ["a", "a", "b"]})
        self.assertEqual(["openid", "email", "profile", "groups"], config["scopes"])
        self.assertEqual(("groups", "your identity provider", ["a", "b"], [], None, []), (config["groups_claim"], config["label"], config["admin_groups"], config["operator_groups"],
                                                                                       config["ca_file"], config["extra_hosts"]))
        self.assertEqual(config, oidc.canonical_config(config))
        self.assertLess(len(json.dumps(config)), 4096)
