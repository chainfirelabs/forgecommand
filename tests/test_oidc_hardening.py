"""Stage 17a.5 repair cycle (REVIEW.md F-069, F-070): the Opus review's blockers and should-fix items for sign-in with an identity provider.

B1 the provider's way back to /sign-in is served and never logged; B2 the client secret can only ever go to a provider that was set up at the workstation, from a file in the
controller's private directory; B3 a request to the provider has a real wall-clock limit and never runs inside the execution lock.  S1-S7 and N1-N4 follow.
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import shutil
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from forgecommand import connections, oidc, settings_store
from forgecommand.intents import write_api_listener_record
from forgecommand.settings_store import SIGN_IN_OIDC, SettingsError
from tests import fast_fixtures
from tests.oidc_world import CLIENT_SECRET, OidcWorld, START, StandInProvider, certificates
from tests.password_world import FIREFOX, GOOD
from tests.test_intent_transports import call


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    certificates()


class SignInPageTests(OidcWorld):
    """B1: the identity provider returns the browser to /sign-in?code=...&state=...; the page must load, and nothing from the address may reach the log."""

    def page(self, query: str):
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/sign-in" + query, headers={"User-Agent": FIREFOX})

    def test_the_page_is_served_for_every_parameter_a_provider_or_the_shell_may_add(self) -> None:
        secret_code, secret_state = "one-time-code-9f3a7c1e", "state-value-5d2b8a4f6e1c0a9b7d3e5f"
        queries = (f"?code={secret_code}&state={secret_state}", f"?code={secret_code}&state={secret_state}&iss=https%3A%2F%2Fid.example.test",
                   f"?code={secret_code}&state={secret_state}&session_state=abc123", "?error=access_denied&error_description=The+user+said+no&error_uri=https%3A%2F%2Fid.example.test%2Fe&state=s",
                   "?next=%2Fstatus", f"?next=%2Fwork&code={secret_code}&state={secret_state}", "?code=&state=", "")
        with self.assertLogs("forgecommand", level="DEBUG") as logged:
            logging.getLogger("forgecommand").info("capture started")
            for query in queries:
                status, headers, body = self.page(query)
                self.assertEqual(200, status, query)
                self.assertIn("text/html", headers["content-type"], query)
                self.assertIn(b"oidc-panel", body, query)
                self.assertEqual("no-referrer", headers.get("referrer-policy", "no-referrer"), query)
        recorded = "\n".join(logged.output)
        for secret in (secret_code, secret_state, "access_denied", "The+user+said+no", "id.example.test", "session_state", "abc123"):
            self.assertNotIn(secret, recorded, secret)
        self.assertIn("/sign-in", recorded)                                          # the path is logged, so the visit is still on record

    def test_anything_else_on_the_sign_in_page_is_still_refused(self) -> None:
        for query in ("?token=abc", "?code=a&state=b&other=1", "?limit=5"):
            self.assertEqual(400, self.page(query)[0], query)

    def test_no_query_string_is_ever_logged_for_any_route(self) -> None:
        with self.assertLogs("forgecommand", level="DEBUG") as logged:
            logging.getLogger("forgecommand").info("capture started")
            self.get("/api/v1/session?limit=7&secret_marker=zz9", self.people["alex-phone"])
            self.anonymous_get(START + "?check=true&secret_marker=yy8")
            self.page("?code=cc7&state=dd6")
        recorded = "\n".join(logged.output)
        for marker in ("secret_marker", "zz9", "yy8", "cc7", "dd6", "check=true"):
            self.assertNotIn(marker, recorded, marker)

    def test_the_log_filter_removes_a_query_from_any_argument(self) -> None:
        from forgecommand.service import _without_query
        self.assertEqual('GET /sign-in?[query not logged] HTTP/1.1', _without_query("GET /sign-in?code=a&state=b HTTP/1.1"))
        self.assertEqual(200, _without_query(200))
        self.assertEqual("no query here", _without_query("no query here"))

    def test_the_providers_issuer_is_checked_when_it_is_sent_and_a_wrong_one_is_refused(self) -> None:
        self.turn_on()
        status, started = self.begin(ip="192.168.1.31")
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        status, _h, body = self.finish(code, state, ip="192.168.1.31", iss="https://elsewhere.example.test")
        self.assertEqual(401, status)
        self.assertEqual([], self.db.query("SELECT * FROM oidc_identities"))
        self.assertEqual([], [item for item in self.provider.requests if item["path"] == "/token"])            # nothing was sent to the provider
        status, started = self.begin(ip="192.168.1.31")
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        self.assertEqual(200, self.finish(code, state, ip="192.168.1.31", iss=self.provider.issuer)[0])


class ExfiltrationTests(OidcWorld):
    """B2: a network administrator must not be able to make the controller send its client secret (or any private file) to a provider of their choice."""

    def setUp(self) -> None:
        super().setUp()
        self.turn_on()
        self.attacker = StandInProvider()
        self.addCleanup(self.attacker.stop)
        self.assertEqual(200, self.start_session("alex-phone")[0])
        self.version = self.settings_version()

    def refused(self, intent: str, params: dict) -> None:
        status, shown = self.preview("alex-phone", intent, "sign_in", params)
        self.assertEqual(403, status, shown)
        self.assertIn("only at the workstation", shown["message"])
        envelope = self.service.new_envelope(intent, "sign_in", params, idempotency_key="exfil-" + os.urandom(4).hex(), precondition_digest="0" * 64)
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertNotEqual(200, status, body)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))

    def test_naming_another_issuer_or_any_file_from_the_admin_page_is_refused_and_nothing_is_sent(self) -> None:
        key_file = self.secret_dir.parent / "credential-key"
        key_file.write_text("the controller key\n")
        os.chmod(key_file, 0o600)
        for params in ({"issuer": self.attacker.issuer}, {"client_secret_source": f"file:{key_file}"}, {"client_secret_source": "file:/etc/passwd"}, {"ca_file": str(self.other_ca_file)},
                       {"client_id": "someone-else"}, {"issuer": self.attacker.issuer, "client_secret_source": f"file:{key_file}", "ca_file": str(self.other_ca_file), "client_id": "x"}):
            for intent in ("admin.signin.test_oidc", "admin.signin.set_oidc"):
                with self.subTest(intent=intent, fields=sorted(params)):
                    self.refused(intent, {**params, **({"based_on": self.version} if intent.endswith("set_oidc") else {})})
        self.assertEqual([], self.attacker.requests)                                  # nothing was sent to the other provider
        self.assertEqual(self.version, self.settings_version())
        self.assertEqual(self.provider.issuer, self.service.oidc.config()["issuer"])
        self.assertNotIn("the controller key", json.dumps(self.provider.requests))

    def test_the_admin_page_cannot_set_the_provider_up_in_the_first_place(self) -> None:
        self.must("alex-phone", "admin.signin.disable_oidc", "sign_in", {"based_on": self.settings_version()})
        status, shown = self.preview("alex-phone", "admin.signin.set_oidc", "sign_in", {"label": "Example ID", "admin_groups": ["forge-admins"], "based_on": self.settings_version()})
        self.assertNotEqual(200, status, shown)
        self.assertIn("must first be set up at the workstation", json.dumps(shown))
        self.assertIsNone(self.service.oidc.config())

    def test_what_the_admin_page_may_change_keeps_the_stored_address_and_secret_source(self) -> None:
        body = self.must("alex-phone", "admin.signin.set_oidc", "sign_in", {"label": "Renamed ID", "operator_groups": ["forge-staff"], "based_on": self.settings_version()})
        saved = self.service.oidc.config()
        self.assertEqual(("Renamed ID", ["forge-staff"], self.provider.issuer, f"file:{self.secret_file}", str(self.ca_file)),
                         (saved["label"], saved["operator_groups"], saved["issuer"], saved["client_secret_source"], saved["ca_file"]))
        self.assertFalse(body["result"]["unchanged"])
        self.assertIn("/token", [item["path"] for item in self.provider.requests])      # the test went to the stored provider only

    def test_the_workstation_identity_may_change_every_field(self) -> None:
        self.assertIsNone(self.service.admin.extra_refusal("admin.signin.set_oidc", {"issuer": self.attacker.issuer}, self.local))
        self.assertIsNotNone(self.service.admin.extra_refusal("admin.signin.set_oidc", {"issuer": self.attacker.issuer}, self.service.admin_page and self.principal("alex-phone")))


class FileRulesTests(OidcWorld):
    """B2(b) and S5: only files in the controller's private directory, and a CA file that nobody else could have planted."""

    def test_a_ca_file_must_be_in_the_private_directory_or_a_system_path_and_must_be_safe(self) -> None:
        self.assertEqual(str(self.ca_file), oidc.check_ca_file(str(self.ca_file), self.secret_dir))
        outside = self.secret_dir.parent / "ca.pem"
        shutil.copyfile(self.ca_file, outside)
        os.chmod(outside, 0o644)
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            oidc.check_ca_file(str(outside), self.secret_dir)
        self.assertIn("must be directly inside", raised.exception.detail)
        link = self.secret_dir / "ca-link.pem"
        link.symlink_to(self.ca_file)
        with self.assertRaises(oidc.OidcUnavailable):
            oidc.check_ca_file(str(link), self.secret_dir)
        os.chmod(self.ca_file, 0o664)
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            oidc.check_ca_file(str(self.ca_file), self.secret_dir)
        self.assertIn("nobody else can write", raised.exception.detail)
        os.chmod(self.ca_file, 0o644)
        with self.assertRaises(oidc.OidcUnavailable):
            oidc.check_ca_file("/etc/ssl/../../tmp/ca.pem", self.secret_dir)
        with self.assertRaises(oidc.OidcUnavailable):
            oidc.check_ca_file("/tmp/ca.pem", self.secret_dir)
        system = "/etc/ssl/certs/ca-certificates.crt"
        if os.path.isfile(system) and not os.path.islink(system):
            self.assertEqual(system, oidc.check_ca_file(system, self.secret_dir))

    def test_a_test_with_an_unsafe_ca_file_sends_nothing(self) -> None:
        report = self.service.oidc.test({**self.config, "ca_file": str(self.secret_dir.parent / "ca.pem")}, origin=self.dashboard_origin)
        self.assertFalse(report["ok"])
        self.assertIn("Certificate authority", [step["name"] for step in report["steps"] if not step["ok"]])
        self.assertEqual([], self.provider.requests)

    def test_a_secret_that_is_not_in_the_private_directory_is_refused_in_a_test_and_nothing_is_sent(self) -> None:
        stray = self.secret_dir.parent / "stray-secret"
        stray.write_text(CLIENT_SECRET)
        os.chmod(stray, 0o600)
        report = self.service.oidc.test({**self.config, "client_secret_source": f"file:{stray}"}, origin=self.dashboard_origin)
        self.assertFalse(report["ok"])
        self.assertEqual([], [item for item in self.provider.requests if item["path"] == "/token"])

    def test_the_command_line_helper_makes_the_directory_private_once(self) -> None:
        fresh = self.secret_dir.parent / "fresh-oidc"
        self.assertEqual(fresh, oidc.prepare_directory(fresh))
        self.assertEqual(0o700, fresh.stat().st_mode & 0o777)


class TimeLimitTests(OidcWorld):
    """B3: one wall-clock limit for the whole request, and no network work inside the execution lock."""

    def setUp(self) -> None:
        super().setUp()
        self.turn_on()

    def timed_start(self) -> float:
        self.service.oidc._discovery_cache.clear()
        started = time.monotonic()
        status, body = self.begin(ip="192.168.3.%d" % (int(started * 1000) % 200 + 1))
        elapsed = time.monotonic() - started
        self.assertEqual(503, status, body)
        self.assertIn("took too long", body["message"])
        return elapsed

    def test_a_provider_that_drips_its_headers_or_its_body_is_cut_off_at_the_limit(self) -> None:
        with patch.object(oidc, "TOTAL_TIMEOUT_SECONDS", 2.5):
            for mode in ("headers", "body"):
                self.provider.drip = mode
                with self.subTest(mode=mode):
                    self.assertLess(self.timed_start(), 4.5)

    def test_with_the_real_limit_a_dripping_provider_is_cut_off_within_eleven_seconds(self) -> None:
        self.provider.drip = "headers"
        self.assertLess(self.timed_start(), 11.0)

    def test_a_name_lookup_that_hangs_is_bounded_too(self) -> None:
        def hang(*args, **kwargs):
            time.sleep(30)
        with patch.object(oidc, "TOTAL_TIMEOUT_SECONDS", 3.0), patch.object(oidc, "DNS_TIMEOUT_SECONDS", 1.0), patch("socket.getaddrinfo", hang):
            started = time.monotonic()
            with self.assertRaises(oidc.OidcUnavailable) as raised:
                oidc.fetch(self.provider.issuer + "/x", {**self.service.oidc.config()})
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertIn("could not be reached", str(raised.exception))
        self.assertIn("name lookup took too long", raised.exception.detail)
    def test_an_admin_test_and_save_run_the_network_work_outside_the_execution_lock(self) -> None:
        lock = threading.Lock()
        self.service._lock = lock
        self.assertEqual(200, self.start_session("alex-phone")[0])
        seen: dict[str, list[bool]] = {"test": [], "save": []}
        real_test, real_save = oidc.OidcService.test, oidc.OidcService._save

        def watched_test(inner, *args, **kwargs):
            seen["test"].append(lock.locked())
            return real_test(inner, *args, **kwargs)

        def watched_save(inner, *args, **kwargs):
            seen["save"].append(lock.locked())
            return real_save(inner, *args, **kwargs)
        with patch.object(oidc.OidcService, "test", watched_test), patch.object(oidc.OidcService, "_save", watched_save):
            self.must("alex-phone", "admin.signin.test_oidc", "sign_in", {"label": "Another ID"})
            self.must("alex-phone", "admin.signin.set_oidc", "sign_in", {"label": "Another ID", "based_on": self.settings_version()})
        self.assertEqual([False, False], seen["test"])                                 # both tests ran with the lock free ...
        self.assertEqual([True], seen["save"])                                         # ... and the save, with the version check, ran inside it
        self.assertEqual("Another ID", self.service.oidc.config()["label"])

    def test_a_test_result_for_another_setting_is_not_reused_by_a_save(self) -> None:
        report = self.service.oidc.test({**self.config, "label": "Other"}, origin=self.dashboard_origin)
        with patch.object(oidc.OidcService, "test", wraps=self.service.oidc.test) as test:
            self.service.oidc.configure({**self.config, "label": "Third"}, based_on=self.settings_version(), actor="test", reason="x", report=report, origin=self.dashboard_origin)
        self.assertEqual(1, test.call_count)                                           # the report was for a different setting, so the test ran again


class TrackerAndBindingTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.turn_on()

    def wrong_codes(self, ip: str, count: int) -> list[int]:
        out = []
        for index in range(count):
            status, started = self.begin(ip=ip)
            state = urllib.parse.parse_qs(urllib.parse.urlsplit(started["authorization_url"]).query)["state"][0]
            out.append(self.finish("wrong-code-%d" % index, state, ip=ip)[0])
        return out

    def test_failures_on_the_providers_side_never_delay_a_password_sign_in(self) -> None:
        self.sign_up(ip="192.168.1.40")
        self.assertEqual([401, 401, 401, 401, 429], self.wrong_codes("192.168.1.40", 5))           # the provider's answers count on a tracker of their own ...
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="192.168.1.40")[0])                     # ... so a person at the same address still signs in with the password
        self.assertEqual(200, self.sign_in("Alex", GOOD, ip="192.168.1.40")[0])
        self.assertEqual(429, self.sign_in_with_provider("team-sam", ip="192.168.1.40")[0])        # while the provider sign-in from that address waits
        self.assertTrue(any(item["address"] == "192.168.1.40" for item in self.service.sign_in_warnings()))

    def test_a_forged_or_garbled_callback_counts_with_the_password_failures(self) -> None:
        self.sign_up(ip="192.168.1.41")
        statuses = [self.post_json("/api/v1/sign-in", {"oidc": {"code": "abc", "state": "%02d" % index + "s" * 41, "binding": "b" * 48}}, **{"X-Forwarded-For": "192.168.1.41"})[0] for index in range(5)]
        self.assertEqual([401, 401, 401, 401, 429], statuses)
        self.assertEqual(429, self.sign_in("Alex", GOOD, ip="192.168.1.41")[0])

    def test_a_sign_in_must_be_finished_in_the_tab_that_started_it(self) -> None:
        status, started = self.begin(ip="192.168.1.42", binding="a" * 48)
        code, state = self.provider.authorize(started["authorization_url"], self.user("team-sam"))
        status, _h, body = self.finish(code, state, ip="192.168.1.42", binding="c" * 48)               # another browser's value
        self.assertEqual(401, status)
        self.assertIn("not started in this browser tab", body["message"])
        self.assertEqual([], [item for item in self.provider.requests if item["path"] == "/token"])
        status, _h, body = self.finish(code, state, ip="192.168.1.42", binding="a" * 48)               # and the state is spent, even for the right tab
        self.assertEqual(401, status)
        self.assertIn("expired or was already used", body["message"])

    def test_start_needs_the_tab_value_and_stores_only_its_digest(self) -> None:
        self.assertEqual(400, self.begin(binding="short")[0])
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", START, headers={"User-Agent": FIREFOX, "X-ForgeCommand-Dashboard": self.dashboard_origin})
        self.assertEqual(400, status)
        self.assertIn("Reload the page", body["message"])
        status, started = self.begin(binding="d" * 48)
        self.assertEqual(200, status, started)
        recorded = json.dumps([dict(row) for row in self.db.query("SELECT * FROM oidc_pending_states")])
        self.assertNotIn("d" * 48, recorded)
        self.assertNotIn("d" * 48, started["authorization_url"])

    def test_the_start_limit_of_one_address_is_not_reset_by_a_flood_of_others(self) -> None:
        with patch.object(oidc, "MAX_TRACKED_ADDRESSES", 4):
            for _ in range(oidc.START_BURST):
                self.assertEqual(200, self.begin(ip="192.168.4.1")[0])
            self.assertEqual(429, self.begin(ip="192.168.4.1")[0])
            for index in range(2, 4):
                self.assertEqual(200, self.begin(ip=f"192.168.4.{index}")[0])                      # a few other addresses start (within the table)
            self.assertEqual(429, self.begin(ip="192.168.4.1")[0])                                  # the first address is still limited
        self.assertEqual(oidc.PENDING_PER_ADDRESS, len(self.db.query("SELECT * FROM oidc_pending_states WHERE address='192.168.4.1'")))


class OriginTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.turn_on()

    def redirect_of(self, status_body) -> str:
        status, body = status_body
        self.assertEqual(200, status, body)
        return urllib.parse.parse_qs(urllib.parse.urlsplit(body["authorization_url"]).query)["redirect_uri"][0]

    def test_one_dashboard_address_is_used_whatever_the_request_says(self) -> None:
        self.assertEqual(self.dashboard_origin + "/sign-in", self.redirect_of(self.begin(headers={"X-ForgeCommand-Dashboard": "https://evil.example.test"})))

    def test_with_several_addresses_the_one_the_request_came_from_is_used_or_the_person_is_told(self) -> None:
        second = "https://forge-two.example.test"
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(self.dashboard_origin, second), allowed_hosts=())
        self.assertEqual(second + "/sign-in", self.redirect_of(self.begin(headers={"X-ForgeCommand-Dashboard": second})))
        self.assertEqual(second + "/sign-in", self.redirect_of(self.begin(headers={"X-ForgeCommand-Dashboard": "", "Referer": second + "/sign-in?x=1"})))
        status, body = self.begin(headers={"X-ForgeCommand-Dashboard": "https://evil.example.test"})
        self.assertEqual(503, status)
        self.assertIn("more than one address", body["message"])
        self.assertNotIn("--api-allow-origin", body["message"])                                    # no misleading advice: the address list is not missing
        overview = self.service.admin.oidc_overview()
        self.assertEqual(sorted([self.dashboard_origin + "/sign-in", second + "/sign-in"]), overview["redirect_addresses"])
        self.assertIsNone(overview["redirect_address"])

    def test_with_no_address_known_the_message_says_how_to_give_one(self) -> None:
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=())
        status, body = self.begin()
        self.assertEqual(503, status)
        self.assertIn("--api-allow-origin", body["message"])


class SmallRepairTests(OidcWorld):
    def test_the_size_of_the_setting_is_checked_before_anything_is_stored(self) -> None:
        crowded = {**self.config, "admin_groups": ["é" * 60 + "%04d" % index for index in range(10)], "operator_groups": ["è" * 60 + "%04d" % index for index in range(10)]}
        with self.assertRaises(oidc.OidcConfigInvalid) as raised:
            oidc.canonical_config(crowded)
        self.assertIn("too large: shorten the group names or extra hosts", str(raised.exception))
        self.assertIn("Nothing was changed", str(raised.exception))

    def test_a_check_failure_in_the_store_is_not_reported_as_out_of_date(self) -> None:
        store = self.service.admin.settings
        big = {"issuer": "https://id.example.test", "client_id": "forgecommand", "client_secret_source": "systemd:forgecommand-oidc", "admin_groups": ["é" * 60 + "%04d" % index for index in range(10)],
               "operator_groups": ["è" * 60 + "%04d" % index for index in range(10)]}
        # Since Stage 17b.1 the stored document holds model connections too, and its limit is 256 KiB: fill the room with connections (each valid) so that the whole no longer fits
        many = [{"id": "c%03d" % index, "kind": "local-model", "label": "Local model %03d" % index, "endpoint_id": "endpoint-%03d" % index} for index in range(3000)]
        with patch.object(oidc, "MAX_CONFIG_BYTES", 10 ** 6), patch.object(connections, "MAX_CONNECTIONS", 5000), patch.object(connections, "MAX_ENCODED_BYTES", 10 ** 6):
            with self.assertRaises(SettingsError) as raised:
                store.change({SIGN_IN_OIDC: big, "models.connections": many}, based_on=store.current().version, actor="test", reason="too big", may_remove_lock=False)
        self.assertNotIn("changed since you looked", str(raised.exception))
        self.assertIn("too large to keep", str(raised.exception))      # (the plan now refuses an oversize document in plain words before storage, FC-20.1)
        self.assertEqual(0, store.current().version)
        store.change({"cloud.connections": "on"}, based_on=0, actor="test", reason="first", may_remove_lock=False)
        with self.assertRaises(SettingsError) as raised:                                           # a real collision is still the outdated message
            store.change({"cloud.connections": "off"}, based_on=0, actor="test", reason="late", may_remove_lock=False)
        self.assertIn("changed since you looked", str(raised.exception))

    def test_the_sweep_ends_sign_ins_of_a_person_linked_to_another_issuer(self) -> None:
        self.turn_on()
        session = self.sign_in_with_provider("team-sam")[2]
        other = StandInProvider()
        self.addCleanup(other.stop)
        self.force_setting(issuer=other.issuer)                                                    # the setting moved to another provider without the sign-ins being ended
        self.assertEqual(200, self.get("/api/v1/session", session["session"])[0])
        self.assertEqual(1, self.service.oidc.sweep())
        self.assertEqual(401, self.get("/api/v1/session", session["session"])[0])
        self.assertEqual(0, self.service.oidc.sweep())

    def test_a_sweep_leaves_the_sign_ins_of_the_current_issuer_alone(self) -> None:
        self.turn_on()
        session = self.sign_in_with_provider("team-sam")[2]
        self.assertEqual(0, self.service.oidc.sweep())
        self.assertEqual(200, self.get("/api/v1/session", session["session"])[0])

    def test_turning_the_provider_off_or_dropping_admin_groups_warns_when_no_administrator_could_sign_in_without_it(self) -> None:
        self.turn_on()
        admin = self.service.admin
        self.assertEqual([], admin._no_other_admin_warning(self.service.oidc.config(), None))        # Alex is a local administrator: nothing to warn about
        with self.db.transaction() as connection:
            connection.execute("UPDATE accounts SET role='operator' WHERE name='Alex'")
        warning = admin._no_other_admin_warning(self.service.oidc.config(), None)
        self.assertEqual(1, len(warning))
        self.assertIn("emergency administrator", warning[0])
        changed = {**self.service.oidc.config(), "admin_groups": ["another-group"]}
        self.assertEqual(1, len(admin._no_other_admin_warning(self.service.oidc.config(), changed)))
        self.assertEqual([], admin._no_other_admin_warning(self.service.oidc.config(), {**self.service.oidc.config(), "label": "Renamed"}))       # nothing lost: no warning

    def test_the_warning_reaches_the_preview(self) -> None:
        self.turn_on()
        self.assertEqual(200, self.start_session("alex-phone")[0])
        status, shown = self.preview("alex-phone", "admin.signin.disable_oidc", "sign_in", {"based_on": self.settings_version()})
        self.assertEqual([], shown["preview"]["warnings"])
        status, shown = self.preview("alex-phone", "admin.signin.set_oidc", "sign_in", {"admin_groups": ["another-group"], "based_on": self.settings_version()})
        self.assertEqual(200, status, shown)
        self.assertEqual([], shown["preview"]["warnings"])                                         # Alex still signs in locally


if __name__ == "__main__":
    unittest.main()
