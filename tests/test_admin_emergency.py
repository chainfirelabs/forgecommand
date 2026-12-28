"""Stage 17a.2 (D-028 addendum): the emergency local admin.

The store (a salted hash, never the passphrase), the loopback-only sign-in, the session it returns, the spent passphrase, the red notice on Status,
and the guarantee that the loopback listener gained exactly two write paths and nothing else.
"""
from __future__ import annotations

import http.client
import json
import re
import types
import unittest

from forgecommand import admin as admin_module
from forgecommand.admin import EmergencyAdmin, SESSION_IDLE_SECONDS, new_passphrase, normalise_passphrase
from forgecommand.intents import IntentForbidden
from forgecommand.service import EMERGENCY_SESSION_HEADER, make_handler
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.zone_pin import exact_words

SIGN_IN = "/api/v1/admin/emergency/sign-in"
LINK = "/api/v1/sign-in/emergency-link"
REFUSED = "That emergency link is not valid: it was used, replaced or expired."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PassphraseTests(unittest.TestCase):
    def test_a_passphrase_has_at_least_128_bits_is_grouped_and_typed_back_in_any_form(self) -> None:
        seen = {new_passphrase() for _ in range(50)}
        self.assertEqual(50, len(seen))
        for value in seen:
            self.assertRegex(value, r"^(?:[A-Z2-7]{4}-){7}[A-Z2-7]{4}$")          # 32 base32 characters = 160 bits
        sample = next(iter(seen))
        self.assertEqual(32, len(normalise_passphrase(sample)))
        self.assertEqual(normalise_passphrase(sample), normalise_passphrase(sample.lower().replace("-", " ")))


class StoreTests(AdminWorld):
    def test_set_up_shows_the_passphrase_once_and_stores_only_a_salted_scrypt_hash(self) -> None:
        shown = self.service.emergency.initialize(actor="local-uid-1000")
        passphrase = shown["passphrase"]
        row = self.service.emergency.row()
        self.assertEqual(("ready", 16, 8, 1, 0), (row["state"], row["scrypt_n"], row["scrypt_r"], row["scrypt_p"], row["used_unacknowledged"]))
        recorded = self.everything_recorded()
        self.assertNotIn(passphrase, recorded)
        self.assertNotIn(normalise_passphrase(passphrase), recorded)
        self.assertNotIn(normalise_passphrase(passphrase).lower(), recorded)
        self.assertEqual(1, len(self.audit("EMERGENCY_ADMIN_INITIALIZED")))
        self.assertNotIn(passphrase, json.dumps(self.service.emergency.status()))
        with self.assertRaisesRegex(admin_module.AdminError, "already set up"):
            self.service.emergency.initialize(actor="local-uid-1000")

    def test_two_setups_have_different_salts_and_hashes_even_for_the_same_passphrase_length(self) -> None:
        first = EmergencyAdmin(self.db, clock=self.clock, monotonic=self.mono, scrypt_n=16)
        first.initialize(actor="a")
        one = first.row()
        first.rotate(actor="a")
        two = first.row()
        self.assertNotEqual((one["salt_hex"], one["hash_hex"]), (two["salt_hex"], two["hash_hex"]))
        self.assertIsNotNone(two["rotated_at"])

    def test_rotate_needs_a_setup_and_replaces_the_passphrase(self) -> None:
        with self.assertRaisesRegex(admin_module.AdminError, "No emergency administrator is set up"):
            self.service.emergency.rotate(actor="a")
        old = self.service.emergency.initialize(actor="a")["passphrase"]
        new = self.service.emergency.rotate(actor="a")["passphrase"]
        self.assertNotEqual(old, new)
        with self.assertRaises(admin_module.PassphraseRejected):
            self.service.emergency.sign_in(old, address="127.0.0.1")
        self.assertTrue(self.service.emergency.sign_in(new, address="127.0.0.1")["session"])
        self.assertEqual(1, len(self.audit("EMERGENCY_ADMIN_ROTATED")))

    def test_acknowledging_is_audited_and_idempotent(self) -> None:
        self.service.emergency.initialize(actor="a")
        self.assertTrue(self.service.emergency.acknowledge(actor="a")["unchanged"])
        passphrase = self.service.emergency.rotate(actor="a")["passphrase"]
        self.service.emergency.sign_in(passphrase, address="127.0.0.1")
        self.assertTrue(self.service.emergency.status()["waiting_for_acknowledgement"])
        self.assertTrue(self.service.emergency.acknowledge(actor="local-uid-1000")["acknowledged"])
        self.assertFalse(self.service.emergency.status()["waiting_for_acknowledgement"])
        self.assertTrue(self.service.emergency.acknowledge(actor="a")["unchanged"])
        self.assertEqual(1, len(self.audit("EMERGENCY_ADMIN_ACKNOWLEDGED")))


class LoopbackTests(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.passphrase = self.service.emergency.initialize(actor="local")["passphrase"]
        self.port = self.loopback()

    def sign_in(self, passphrase: str | None = None, **kwargs) -> tuple[int, dict, object]:
        return self.lo(self.port, "POST", SIGN_IN, {"passphrase": passphrase or self.passphrase}, **kwargs)

    def session(self) -> dict[str, str]:
        status, _h, body = self.sign_in()
        self.assertEqual(200, status, body)
        return {EMERGENCY_SESSION_HEADER: body["session"]}

    def admin_post(self, headers: dict[str, str], intent: str, target: str, params: dict | None = None, port: int | None = None):
        import urllib.parse
        query = f"/api/v1/admin/preview?type={intent}&target={urllib.parse.quote(target)}&params={urllib.parse.quote(json.dumps(params or {}))}"
        status, _h, shown = self.lo(self.port, "GET", query, headers=headers)
        self.assertEqual(200, status, shown)
        envelope = self.service.new_envelope(intent, target, params or {}, idempotency_key="ui-emergency-" + intent + target[-4:], precondition_digest=shown["precondition_digest"])
        return self.lo(self.port, "POST", "/api/v1/intents", envelope, headers=headers)

    # ---- signing in
    def test_the_right_passphrase_signs_in_and_spends_it_at_once(self) -> None:
        status, headers, body = self.sign_in()
        self.assertEqual(200, status)
        self.assertEqual("no-store", headers["cache-control"])
        self.assertGreaterEqual(len(body["session"]), 40)
        self.assertEqual(SESSION_IDLE_SECONDS, body["idle_limit_seconds"])
        self.assertEqual(["spent"], [self.service.emergency.row()["state"]])
        self.assertTrue(self.service.emergency.status()["waiting_for_acknowledgement"])
        status, _h, again = self.sign_in()                                       # the same passphrase again: spent
        self.assertEqual(403, status)
        self.assertIn("forgecommand admin emergency rotate", again["message"])
        (used,) = self.audit("EMERGENCY_ADMIN_USED")
        self.assertEqual("emergency-admin", used["actor"])
        self.assertNotIn(self.passphrase, json.dumps(dict(used)))
        self.assertNotIn(body["session"], self.everything_recorded())
        self.assertNotIn(self.passphrase, self.everything_recorded())

    def test_a_session_continues_after_the_use_but_never_outlives_the_passphrase_that_opened_it(self) -> None:
        headers = self.session()
        self.assertEqual(200, self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[0])   # the use spent the passphrase; the session carries on
        other = EmergencyAdmin(self.db, clock=self.clock, monotonic=self.mono, scrypt_n=16)               # the workstation command line is another process with its own instance
        new = other.rotate(actor="local")["passphrase"]
        status, _h, body = self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)
        self.assertEqual(401, status)                                                                      # fails closed at the very next request
        ended = [json.loads(row["details_json"]) for row in self.audit("ADMIN_SESSION_ENDED")]
        self.assertEqual("the passphrase was replaced", ended[-1]["ended_because"])
        envelope = self.service.new_envelope("admin.account.create", "account", {"name": "team-admin", "role": "operator"}, precondition_digest="0" * 64)
        self.assertEqual(401, self.lo(self.port, "POST", "/api/v1/intents", envelope, headers=headers)[0])
        status, _h, body = self.sign_in(new)                                       # the new passphrase signs in again
        self.assertEqual(200, status)

    def test_an_emergency_session_ends_after_sixty_minutes_however_busy_it_is(self) -> None:
        headers = self.session()
        for _ in range(5):
            self.mono.now += 11 * 60                                               # busy: never idle for 15 minutes
            self.assertEqual(200, self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[0])
        self.mono.now += 8 * 60                                                    # 63 minutes in all
        self.assertEqual(401, self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[0])
        self.assertEqual("reached the 60-minute limit", json.loads(self.audit("ADMIN_SESSION_ENDED")[-1]["details_json"])["ended_because"])

    def test_the_sweep_ends_sessions_nobody_asks_about(self) -> None:
        headers = self.session()
        other = EmergencyAdmin(self.db, clock=self.clock, monotonic=self.mono, scrypt_n=16)
        other.rotate(actor="local")
        self.assertEqual(1, self.service.emergency.sweep())
        self.assertEqual(401, self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[0])

    def test_simultaneous_wrong_attempts_cannot_all_slip_past_the_wait(self) -> None:
        import threading
        results: list[int] = []
        lock = threading.Lock()

        def attempt(number: int) -> None:
            status = self.sign_in("WRONG-%02dABCD-EFGH-IJKL-MNOP" % number)[0]
            with lock:
                results.append(status)
        threads = [threading.Thread(target=attempt, args=(number,)) for number in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(5, results.count(401))                                    # five failures start the wait; the rest (and the right passphrase) wait
        self.assertEqual(7, results.count(429))
        self.assertEqual(429, self.sign_in()[0])

    def test_a_wrong_passphrase_is_refused_the_same_way_every_time_and_five_in_a_row_make_the_sign_in_wait(self) -> None:
        for number in range(5):
            status, _h, body = self.sign_in("WRONG-" + str(number) + "ABCD-EFGH-IJKL-MNOP")
            self.assertEqual(401, status)
            self.assertIn("not accepted", body["message"])
        self.assertEqual("ready", self.service.emergency.row()["state"])         # a wrong passphrase does not spend it
        status, _h, body = self.sign_in("WRONG-AGAIN-ABCD-EFGH-IJKL")
        self.assertEqual(429, status)
        self.assertIn("has to wait", body["message"])
        status, _h, body = self.sign_in()                                        # even the right one waits: the throttle is in front of the check
        self.assertEqual(429, status)
        self.mono.now += 11
        self.assertEqual(200, self.sign_in()[0])                                 # nothing is blocked for good
        self.assertGreaterEqual(len(self.audit("EMERGENCY_ADMIN_SIGN_IN_FAILED")), 1)
        self.assertEqual(1, len(self.audit("SIGN_IN_REPEATED_FAILURES")))
        self.assertNotIn("WRONG-AGAIN", self.everything_recorded())

    # ---- only from this machine, asking for itself
    def test_forwarded_requests_are_refused_whatever_the_passphrase(self) -> None:
        for header in ("X-Forwarded-For", "Forwarded", "X-Real-IP", "X-Forwarded-Host", "X-Forwarded-Proto"):
            with self.subTest(header):
                status, _h, body = self.sign_in(headers={header: "203.0.113.7"})
                self.assertEqual(403, status)
                self.assertIn("forwarded by a proxy", body["message"])
                status, _h, body = self.lo(self.port, "GET", "/api/v1/admin/emergency/state", headers={header: "203.0.113.7"})
                self.assertEqual(403, status)
        self.assertEqual("ready", self.service.emergency.row()["state"])

    def test_another_host_name_is_refused_but_localhost_and_the_loopback_address_are_fine(self) -> None:
        for host in ("forge.example.test", "forge.example.test:%d" % self.port, "127.0.0.1", "localhost", "127.0.0.2:%d" % self.port, "[::1]:%d" % self.port):
            with self.subTest(host):
                status, _h, _b = self.sign_in(host=host)
                self.assertIn(status, (400, 403))
        self.assertEqual("ready", self.service.emergency.row()["state"])
        status, _h, body = self.lo(self.port, "GET", "/api/v1/admin/emergency/state", host=f"localhost:{self.port}")
        self.assertEqual(200, status)
        self.assertEqual({"set_up": True, "spent": False}, body["emergency"])
        self.assertEqual(200, self.sign_in(host=f"localhost:{self.port}")[0])

    def test_a_cross_origin_page_cannot_sign_in(self) -> None:
        status, _h, body = self.sign_in(headers={"Origin": "https://evil.example.test"})
        self.assertEqual(403, status)
        self.assertIn("Cross-origin", body["message"])
        self.assertEqual("ready", self.service.emergency.row()["state"])
        self.assertEqual(200, self.sign_in(headers={"Origin": f"http://127.0.0.1:{self.port}"})[0])

    def test_a_peer_that_is_not_this_machine_is_refused(self) -> None:
        handler = make_handler(str(self.db.path), host="127.0.0.1", port=self.port, intents=self.service, emergency_admin=True)
        instance = object.__new__(handler)
        message = http.client.HTTPMessage()
        message["Host"] = f"127.0.0.1:{self.port}"
        instance.headers = message
        instance.server = types.SimpleNamespace(server_address=("127.0.0.1", self.port))
        for peer in ("10.1.2.3", "192.168.1.5", "203.0.113.1", ""):
            instance.client_address = (peer, 5555)
            with self.subTest(peer), self.assertRaisesRegex(IntentForbidden, "only from a browser on the workstation"):
                instance._emergency_guard()
        instance.client_address = ("127.0.0.1", 5555)
        instance._emergency_guard()   # this machine is accepted

    # ---- exactly two writes
    def test_the_loopback_listener_gained_exactly_two_write_paths(self) -> None:
        headers = self.session()
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            for path in ("/api/v1/tasks", "/api/v1/admin/overview", "/api/v1/admin/preview", "/api/v1/admin/emergency/state", "/", "/admin", "/api/v1/admin/emergency/other",
                         "/api/v1/capabilities/projects", "/api/v1/capabilities/deployment", "/api/v1/work-projects/pj-0123456789abcdef/activity", "/api/v1/tasks/T1/capabilities", "/api/v1/agent-map", "/api/v1/ui-layouts?page=agent-map", "/agent-map"):
                for extra in ({}, headers):
                    if method == "POST" and path in {"/api/v1/intents", "/api/v1/admin/preview"}:      # (the second is the preview's read-only twin of the GET form: see the next test)
                        continue
                    with self.subTest(method=method, path=path, header=bool(extra)):
                        status, response_headers, _b = self.lo(self.port, method, path, {"x": 1} if method != "DELETE" else None, headers=extra)
                        self.assertEqual((405, "GET, HEAD"), (status, response_headers["allow"]))
        self.assertEqual([], [row for row in self.intent_rows() if row["intent_type"] == "controller.pause"])

    def test_the_emergency_session_previews_by_post_as_by_get_and_only_with_the_session(self) -> None:
        import urllib.parse
        headers = self.session()
        params = {"name": "team-admin2", "role": "admin"}
        query = f"/api/v1/admin/preview?type=admin.account.create&target=account&params={urllib.parse.quote(json.dumps(params))}"
        got = self.lo(self.port, "GET", query, headers=headers)
        posted = self.lo(self.port, "POST", "/api/v1/admin/preview", {"intent_type": "admin.account.create", "target": "account", "params": params}, headers=headers)
        self.assertEqual((200, got[2]), (posted[0], posted[2]), posted)
        body = {"intent_type": "admin.account.create", "target": "account", "params": params}
        self.assertEqual(401, self.lo(self.port, "POST", "/api/v1/admin/preview", body)[0])      # no session
        self.assertEqual(401, self.lo(self.port, "POST", "/api/v1/admin/preview", body, headers={EMERGENCY_SESSION_HEADER: "nope"})[0])
        self.assertEqual(400, self.lo(self.port, "POST", "/api/v1/admin/preview", {**body, "extra": 1}, headers=headers)[0])
        self.assertEqual(403, self.lo(self.port, "POST", "/api/v1/admin/preview", body, headers=headers, host="localhost.example.test")[0])      # the emergency guard still applies
        self.assertEqual([], [row for row in self.intent_rows() if row["intent_type"] == "admin.account.create"])      # a preview writes nothing

    def test_without_the_emergency_flag_a_loopback_listener_given_a_service_is_still_read_only(self) -> None:
        port = self.loopback(emergency=False)
        for path in (SIGN_IN, "/api/v1/intents"):
            self.assertEqual(405, self.lo(port, "POST", path, {"passphrase": self.passphrase})[0])
        self.assertEqual("ready", self.service.emergency.row()["state"])

    def test_the_session_can_make_admin_changes_only(self) -> None:
        headers = self.session()
        for intent, target, params in (("controller.pause", "controller", {}), ("controller.emergency_stop", "controller", {}), ("task.approve", "T1", {"reason": "x"}),
                                       ("work.submit", "work", {"request": "x"}), ("share.grant", "example/forgecommand", {"to": "team-reviewer", "level": "read"}),
                                       ("publication.approve_local", "0" * 64, {})):
            with self.subTest(intent):
                envelope = self.service.new_envelope(intent, target, params, precondition_digest="0" * 64)
                status, _h, body = self.lo(self.port, "POST", "/api/v1/intents", envelope, headers=headers)
                self.assertEqual(403, status)
                self.assertIn("admin changes only", body["message"])
        self.assertFalse(self.flag("paused"))
        self.assertFalse(self.flag("emergency_stop"))
        self.assertEqual(403, self.pipeline_refusal())

    def pipeline_refusal(self) -> int:
        """Even calling the pipeline directly (not through the handler), the emergency principal can do admin changes only."""
        from forgecommand.intents import Principal
        key = "k" * 64
        self.service.emergency._sessions[key] = {"last": self.mono(), "started": self.mono(), "mark": self.service.emergency._mark()}
        emergency = Principal("emergency-admin", "human", frozenset({"read"}), "emergency", key)
        digest = self.service.precondition_digest("controller.pause", "controller")
        try:
            self.service.submit(emergency, self.service.new_envelope("controller.pause", "controller", {}, precondition_digest=digest))
        except IntentForbidden as exc:
            return 403
        return 200

    def test_admin_changes_work_under_the_session_and_are_audited_as_the_emergency_administrator(self) -> None:
        headers = self.session()
        status, _h, body = self.admin_post(headers, "admin.account.create", "account", {"name": "team-admin", "role": "admin"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        (row,) = self.intent_rows()
        self.assertEqual(("emergency-admin", "human", "admin.account.create"), (row["principal_id"], row["principal_kind"], row["intent_type"]))
        created = self.audit("ACCOUNT_CREATED")[-1]
        self.assertEqual("emergency-admin", created["actor"])
        accepted = json.loads(self.audit("INTENT_ACCEPTED")[-1]["details_json"])
        self.assertEqual(("emergency", "127.0.0.1 (emergency admin)"), (accepted["auth_method"], accepted["source_address"]))
        # the overview names the emergency mode and holds no secret
        view = self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[2]
        self.assertEqual("emergency", view["mode"])
        self.assertNotIn(headers[EMERGENCY_SESSION_HEADER], json.dumps(view))
        # it can recover what the page could not: a token for a device, shown once
        status, _h, issued = self.admin_post(headers, "admin.token.issue", "recovery-phone", {"preset": "full", "days": 2, "account": "team-admin", "origin": self.dashboard_origin})
        self.assertEqual(200, status, issued)
        self.assertIn("qr_svg", issued["once"])
        self.assertNotIn(issued["once"]["token"], self.everything_recorded())

    def test_admin_data_and_changes_without_a_live_session_are_refused(self) -> None:
        for path in ("/api/v1/admin/overview", "/api/v1/admin/preview?type=admin.account.create&target=account"):
            self.assertEqual(401, self.lo(self.port, "GET", path)[0])
            self.assertEqual(401, self.lo(self.port, "GET", path, headers={EMERGENCY_SESSION_HEADER: "x" * 43})[0])
        envelope = self.service.new_envelope("admin.account.create", "account", {"name": "Zed", "role": "operator"}, precondition_digest="0" * 64)
        status, _h, body = self.lo(self.port, "POST", "/api/v1/intents", envelope)
        self.assertEqual(401, status)
        self.assertIn("no emergency admin session", body["message"])
        self.assertEqual(2, len(self.accounts.list()))

    def test_the_session_ends_after_fifteen_idle_minutes_and_is_audited(self) -> None:
        headers = self.session()
        self.mono.now += SESSION_IDLE_SECONDS - 1
        self.assertEqual(200, self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[0])
        self.mono.now += SESSION_IDLE_SECONDS
        self.assertEqual(401, self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[0])
        ended = [json.loads(row["details_json"]) for row in self.audit("ADMIN_SESSION_ENDED")]
        self.assertEqual(1, len(ended))
        self.assertTrue(ended[0]["emergency"])
        # the passphrase stays spent
        self.assertEqual(403, self.sign_in()[0])

    def test_ending_the_session_is_an_admin_change_and_the_secret_is_forgotten(self) -> None:
        headers = self.session()
        status, _h, body = self.admin_post(headers, "admin.session.end", "session")
        self.assertEqual((200, True), (status, body["result"]["ended"]))
        self.assertEqual(401, self.lo(self.port, "GET", "/api/v1/admin/overview", headers=headers)[0])

    # ---- the notice for everyone, until an administrator acknowledges it
    def test_status_shows_a_red_notice_to_everyone_until_acknowledged(self) -> None:
        def row() -> dict | None:
            body = self.lo(self.port, "GET", "/api/v1/health-summary")[2]
            return next((item for item in body["data"]["rows"] if item["area"] == "emergency_admin"), None)
        self.assertIsNone(row())
        headers = self.session()
        notice = row()
        self.assertEqual(("red", "Needs you"), (notice["level"], notice["state_word"]))
        self.assertIn("signed in at the workstation", notice["sentence"])
        self.assertIn("break-in", notice["action"])
        self.assertEqual("forgecommand admin emergency acknowledge", notice["command"])
        field = notice["facts"]["sentence_time"]      # FC-31.6g3 (D-129): exactly the time text the sentence prints, and the stored instant
        self.assertRegex(field["text"], r"^\d{4}-\d\d-\d\d \d{1,2}:\d\d [AP]M \S+$")
        self.assertTrue(notice["sentence"].startswith(f"The emergency administrator signed in at the workstation ({field['text']}). It exists for when"), notice["sentence"])
        self.assertEqual(exact_words(field["at"]), field["text"])
        body = self.lo(self.port, "GET", "/api/v1/health-summary")[2]["data"]
        self.assertEqual("red", body["level"])
        text = json.dumps(body)
        self.assertNotIn(self.passphrase, text)
        self.assertNotIn(headers[EMERGENCY_SESSION_HEADER], text)
        # every reader sees it, including a read-only device on the private-network listener
        status, _h, network = self.get("/api/v1/health-summary", self.people["alex-reader"])
        self.assertEqual(200, status)
        self.assertIn("emergency_admin", {item["area"] for item in network["data"]["rows"]})
        # the emergency session cannot acknowledge its own use (preview and submit); an administrator's account, or the workstation, does
        import urllib.parse
        status, _h, shown = self.lo(self.port, "GET", "/api/v1/admin/preview?type=admin.emergency.acknowledge&target=emergency&params=" + urllib.parse.quote("{}"), headers=headers)
        self.assertEqual(200, status)
        self.assertIn("must be acknowledged by an administrator's own account or at the workstation, not by the emergency session itself", shown["preview"]["blocked"])
        status, _h, refused = self.admin_post(headers, "admin.emergency.acknowledge", "emergency")
        self.assertEqual(422, status, refused)
        self.assertIn("not by the emergency session itself", refused["error"]["message"])
        self.assertIsNotNone(row())
        self.assertEqual(0, len(self.audit("EMERGENCY_ADMIN_ACKNOWLEDGED")))
        loopback_port, self.port = self.port, self.api()                      # an administrator's own device, on the private-network listener
        started = self.start_session()
        self.assertEqual(200, started[0], started)
        self.must("alex-phone", "admin.emergency.acknowledge", "emergency")
        self.port = loopback_port
        self.assertIsNone(row())

    def test_the_timeline_tells_the_use_in_words_for_administrators_without_the_passphrase(self) -> None:
        self.session()
        self.port = self.api()      # M6-AUTH: the sign-in activity is read on the signed-in listener; the loopback answer no longer shows it once accounts exist
        events = self.get("/api/v1/timeline?kind=signin", self.people["alex-laptop"])  # alex-laptop is not an admin session holder, but is an admin account
        self.assertEqual(200, events[0])
        sentences = [item["sentence"] for item in events[2]["data"]["events"]] if "events" in events[2].get("data", {}) else [json.dumps(events[2])]
        self.assertTrue(any("emergency administrator signed in at the workstation" in sentence for sentence in sentences), sentences)
        self.assertNotIn(self.passphrase, json.dumps(events[2]))


class NotSetUpTests(AdminWorld):
    def test_with_no_emergency_admin_the_sign_in_says_how_to_set_it_up(self) -> None:
        port = self.loopback()
        status, _h, body = self.lo(port, "POST", SIGN_IN, {"passphrase": "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567"})
        self.assertEqual(403, status)
        self.assertIn("forgecommand admin emergency init", body["message"])
        self.assertEqual({"set_up": False, "spent": False}, self.lo(port, "GET", "/api/v1/admin/emergency/state")[2]["emergency"])
        self.assertEqual([], self.audit("EMERGENCY_ADMIN_USED"))


if __name__ == "__main__":
    unittest.main()


class EmergencyLinkTests(AdminWorld):
    """FC-EMERGENCY-EXEC: a one-time link issued at the command line (inside the controller's environment) and redeemed through the signed-in listener."""

    def setUp(self) -> None:
        super().setUp()
        self.network = self.api()

    def metadata(self) -> str:
        return json.dumps([dict(row) for row in self.db.query("SELECT * FROM controller_metadata")], default=str) + self.everything_recorded()

    def issue(self, **kwargs) -> str:
        return self.service.emergency.issue_link(actor="local-uid-1000", **kwargs)["secret"]

    def redeem(self, secret: object, port: int | None = None, **kwargs) -> tuple[int, dict, object]:
        return self.lo(port or self.network, "POST", LINK, {"link": secret}, **kwargs)

    def session(self) -> dict[str, str]:
        status, _h, body = self.redeem(self.issue())
        self.assertEqual(200, status, body)
        return {EMERGENCY_SESSION_HEADER: body["session"]}

    def test_issuing_stores_only_a_digest_audits_without_the_secret_and_leaves_the_passphrase_alone(self) -> None:
        made = self.service.emergency.issue_link(actor="local-uid-1000", minutes=5, origin_host="forge.example.test")
        secret = made["secret"]
        self.assertGreaterEqual(len(secret), 43)
        self.assertNotIn(secret, self.metadata())
        self.assertIn(__import__("hashlib").sha256(secret.encode()).hexdigest(), self.metadata())
        (audited,) = self.audit("EMERGENCY_LINK_ISSUED")
        details = json.loads(audited["details_json"])
        self.assertEqual(("forge.example.test", made["expires_at"], False), (details["origin_host"], details["expires_at"], details["replaced_unused_link"]))
        self.assertIsNone(self.service.emergency.row())                        # no passphrase was set up, needed or created
        status = self.service.emergency.status()
        self.assertEqual((True, made["expires_at"], False), (status["link_outstanding"], status["link_expires_at"], status["waiting_for_acknowledgement"]))
        self.assertNotIn(secret, json.dumps(status))

    def test_a_new_link_replaces_an_unused_one_and_the_lifetime_is_one_to_thirty_minutes(self) -> None:
        first = self.issue()
        second = self.service.emergency.issue_link(actor="local-uid-1000")
        self.assertTrue(second["replaced"])
        self.assertEqual(REFUSED, self.redeem(first)[2]["message"][:len(REFUSED)])
        self.assertEqual(200, self.redeem(second["secret"])[0])
        for bad in (0, 31, -1, True, "5"):
            with self.subTest(bad), self.assertRaises(admin_module.AdminError):
                self.service.emergency.issue_link(actor="x", minutes=bad)
        for good in (1, 30):
            self.service.emergency.issue_link(actor="x", minutes=good)

    def test_redeeming_opens_the_one_emergency_session_with_todays_limits_and_the_use_is_audited_without_the_secret(self) -> None:
        secret = self.issue()
        status, headers, body = self.redeem(secret)
        self.assertEqual(200, status)
        self.assertEqual("no-store", headers["cache-control"])
        self.assertEqual(SESSION_IDLE_SECONDS, body["idle_limit_seconds"])
        session = {EMERGENCY_SESSION_HEADER: body["session"]}
        (used,) = self.audit("EMERGENCY_LINK_USED")
        self.assertEqual(("emergency-admin", "emergency link"), (used["actor"], json.loads(used["details_json"])["method"]))
        self.assertNotIn(secret, self.metadata())
        self.assertNotIn(body["session"], self.metadata())
        # an admin read and an admin change work, as the emergency administrator
        self.assertEqual("emergency", self.lo(self.network, "GET", "/api/v1/admin/overview", headers=session)[2]["mode"])
        shown = self.lo(self.network, "GET", "/api/v1/admin/preview?type=admin.account.create&target=account&params=" + urllib.parse.quote(json.dumps({"name": "team-admin2", "role": "admin"})), headers=session)[2]
        envelope = self.service.new_envelope("admin.account.create", "account", {"name": "team-admin2", "role": "admin"}, idempotency_key="link-one", precondition_digest=shown["precondition_digest"])
        status, _h, outcome = self.lo(self.network, "POST", "/api/v1/intents", envelope, headers=session)
        self.assertEqual((200, "SUCCEEDED"), (status, outcome["outcome"]), outcome)
        self.assertEqual("emergency-admin", self.audit("ACCOUNT_CREATED")[-1]["actor"])
        # the same limits: 15 idle minutes, 60 minutes in all, one session at a time
        again = {EMERGENCY_SESSION_HEADER: self.redeem(self.issue())[2]["session"]}
        self.assertEqual(401, self.lo(self.network, "GET", "/api/v1/admin/overview", headers=session)[0])
        self.assertEqual(200, self.lo(self.network, "GET", "/api/v1/admin/overview", headers=again)[0])
        self.mono.now += SESSION_IDLE_SECONDS
        self.assertEqual(401, self.lo(self.network, "GET", "/api/v1/admin/overview", headers=again)[0])

    def test_the_session_reaches_the_admin_page_and_admin_changes_only(self) -> None:
        session = self.session()
        for path in ("/api/v1/health-summary", "/api/v1/session", "/api/v1/work-projects", "/api/v1/account", "/api/v1/dashboard"):
            with self.subTest(path):
                self.assertEqual(403, self.lo(self.network, "GET", path, headers=session)[0])
        for intent, target, params in (("controller.pause", "controller", {}), ("work.submit", "work", {"request": "x"}), ("share.grant", "example/forgecommand", {"to": "team-reviewer", "level": "read"})):
            with self.subTest(intent):
                envelope = self.service.new_envelope(intent, target, params, precondition_digest="0" * 64)
                status, _h, body = self.lo(self.network, "POST", "/api/v1/intents", envelope, headers=session)
                self.assertEqual(403, status)
                self.assertIn("admin changes only", body["message"])
        self.assertFalse(self.flag("paused"))
        for path in ("/api/v1/sign-out", "/api/v1/step-up"):
            self.assertEqual(403, self.lo(self.network, "POST", path, {}, headers=session)[0])

    def test_unknown_used_expired_replaced_wrong_and_malformed_links_get_the_same_refusal(self) -> None:
        secret = self.issue()
        self.assertEqual(200, self.redeem(secret)[0])
        answers = [self.redeem(secret)]                                        # used
        expired = self.issue(minutes=1)
        self.clock.advance(minutes=2)
        answers.append(self.redeem(expired))                                   # expired
        old = self.issue()
        self.issue()
        answers.append(self.redeem(old))                                       # replaced
        answers += [self.redeem("A" * 43), self.redeem("short")]               # wrong and malformed
        self.assertEqual({401}, {status for status, _h, _b in answers})
        self.assertEqual(1, len({body["message"] for _s, _h, body in answers}), answers)
        self.assertTrue(answers[0][2]["message"].startswith(REFUSED))
        self.assertIn("forgecommand admin emergency link", answers[0][2]["message"])
        for secret_text in (secret, expired, old):
            self.assertNotIn(secret_text, json.dumps([body for _s, _h, body in answers]))
        self.assertEqual(1, len(self.audit("EMERGENCY_LINK_USED")))

    def test_an_oversize_or_malformed_body_is_refused_and_nothing_is_spent(self) -> None:
        secret = self.issue()
        status, _h, body = self.redeem(secret + "a" * 3000)
        self.assertEqual(413, status)
        self.assertNotIn(secret, json.dumps(body))
        for payload in ({"link": 5}, {"link": secret, "extra": 1}, {"other": secret}):
            self.assertEqual(400, self.lo(self.network, "POST", LINK, payload)[0])
        self.assertEqual(200, self.redeem(secret)[0])                          # the link is still good: none of the above spent it

    def test_repeated_failures_make_refused_links_wait_but_never_the_passphrase_or_the_right_link(self) -> None:
        good = self.issue()
        self.service.emergency.initialize(actor="local")
        statuses = [self.redeem(chr(65 + n) * 43)[0] for n in range(8)]
        self.assertEqual(429, statuses[-1], statuses)
        self.assertEqual(200, self.redeem(good)[0])                            # the right link is never made to wait (S3): the wait is for refused attempts only
        self.assertEqual(0, self.service.emergency_wait())                     # the passphrase's own wait is a different bucket
        self.assertEqual(429, self.redeem("Z" * 43)[0])                        # a bad link during the wait is still told to wait
        self.assertEqual(1, len(self.audit("EMERGENCY_LINK_USED")))
        self.assertNotIn("A" * 43, self.metadata())

    def test_a_secret_never_appears_in_logs_audit_metadata_or_refusals(self) -> None:
        import secrets as secrets_module
        from unittest import mock
        sentinel = "SENTINEL" + "q" * 35
        with mock.patch.object(secrets_module, "token_urlsafe", return_value=sentinel):
            issued = self.issue()
        self.assertEqual(sentinel, issued)
        refused = [self.redeem("B" * 43), self.redeem(sentinel[:-1] + "x")]
        self.assertEqual({401}, {status for status, _h, _b in refused})
        with self.assertLogs(level="DEBUG") as logs, mock.patch.object(secrets_module, "token_urlsafe", return_value="SESSION" + "s" * 36):
            status, _h, body = self.redeem(sentinel)
        self.assertEqual(200, status, body)
        session = body["session"]
        self.assertEqual("SESSION" + "s" * 36, session)
        everything = self.metadata() + "\n".join(logs.output) + json.dumps([b for _s, _h, b in refused])
        for text in (sentinel, session):
            self.assertNotIn(text, everything)
        self.assertNotIn(sentinel, json.dumps(self.lo(self.network, "POST", LINK, {"link": sentinel})[2]))

    def test_the_loopback_listener_accepts_the_link_too_but_only_from_this_machine(self) -> None:
        loopback = self.loopback()
        secret = self.issue()
        self.assertEqual(403, self.lo(loopback, "POST", LINK, {"link": secret}, host="forge.example.test")[0])
        self.assertEqual(200, self.lo(loopback, "POST", LINK, {"link": secret})[0])

    def test_a_link_cannot_be_issued_through_any_listener_or_intent(self) -> None:
        from forgecommand import routes
        paths = {row.pattern for row in routes.ROUTES if "link" in row.pattern}
        self.assertEqual({LINK}, paths)                                        # the one route spends a link; nothing issues one
        self.assertEqual([], [name for name in self.service.specs if "link" in name and "emergency" in name])
        loopback = self.loopback()
        for port in (self.network, loopback):
            for path in ("/api/v1/admin/emergency/issue", "/api/v1/sign-in/emergency-link/new", "/api/v1/sign-in/emergency-links"):
                self.assertIn(self.lo(port, "POST", path, {})[0], (404, 405))
        before = len(self.audit("EMERGENCY_LINK_ISSUED"))
        headers = self.session()
        before += 1                                                             # (the helper's own issue, which is the command line's job)
        envelope = self.service.new_envelope("admin.emergency.link", "emergency", {}, precondition_digest="0" * 64)
        self.assertGreaterEqual(self.lo(self.network, "POST", "/api/v1/intents", envelope, headers=headers)[0], 400)
        self.assertEqual(before, len(self.audit("EMERGENCY_LINK_ISSUED")))

    def test_the_use_is_a_red_notice_until_acknowledged_and_the_passphrase_is_untouched(self) -> None:
        def notice() -> dict | None:
            return next((item for item in self.health_rows() if item["area"] == "emergency_admin"), None)
        self.assertIsNone(notice())
        self.session()
        found = notice()
        self.assertEqual("red", found["level"])
        self.assertIn("one-time emergency link", found["sentence"])
        self.assertEqual("forgecommand admin emergency acknowledge", found["command"])
        self.assertIsNone(self.service.emergency.row())
        self.assertTrue(self.service.emergency.status()["waiting_for_acknowledgement"])
        done = self.service.emergency.acknowledge(actor="local-uid-1000")
        self.assertEqual((True, False), (done["acknowledged"], done["unchanged"]))
        self.assertIsNone(notice())
        self.assertEqual(1, len(self.audit("EMERGENCY_ADMIN_ACKNOWLEDGED")))
        self.assertFalse(self.service.emergency.acknowledge(actor="local-uid-1000")["acknowledged"])

    def health_rows(self) -> list[dict]:
        status, _h, body = self.get("/api/v1/health-summary", self.people["alex-reader"])
        self.assertEqual(200, status)
        return list(body["data"]["rows"])

    def test_replacing_the_passphrase_ends_a_link_session_and_a_session_never_leaks_into_a_new_link(self) -> None:
        self.service.emergency.initialize(actor="local")
        session = self.session()
        self.assertEqual(200, self.lo(self.network, "GET", "/api/v1/admin/overview", headers=session)[0])
        self.issue()                                                            # a new link neither ends nor extends it
        self.assertEqual(200, self.lo(self.network, "GET", "/api/v1/admin/overview", headers=session)[0])
        self.service.emergency.rotate(actor="local")
        self.assertEqual(401, self.lo(self.network, "GET", "/api/v1/admin/overview", headers=session)[0])


import urllib.parse  # noqa: E402


class EmergencyLinkPageTests(unittest.TestCase):
    """The Admin page, when it holds a session opened with a one-time link: it reads and says what is true (found in the 11f-2a browser pass)."""

    def setUp(self) -> None:
        from pathlib import Path
        self.page = (Path(admin_module.__file__).parent / "templates" / "admin.js").read_text(encoding="utf-8")

    def test_a_held_link_session_loads_the_overview_instead_of_asking_for_the_passphrase(self) -> None:
        start = self.page[self.page.index("async function start()"):]
        held = start[start.index("if(A.secret){"):start.index("$('boundary').hidden=false")]
        self.assertIn("await loadOverview()", held)
        self.assertIn("A.viaLink=true", self.page)

    def test_the_session_text_names_the_spent_link_not_a_passphrase_for_a_link_session(self) -> None:
        self.assertIn("A.viaLink?'You are signed in as the emergency administrator with a one-time link, which is now spent.", self.page)
        self.assertIn("forgecommand admin emergency link", self.page)
