"""Stage 17b.2 (D-028, D-040): entering and rotating a key on the Admin page.

A product option that is off by default and that only the workstation turns on.  When on, it is write-only and needs an administrator who is a person (never a device token) with a fresh
proof of presence: the current authenticator code for a password account, a sign-in within the last five minutes for a single-sign-on account.  Five attempts per account per hour.  The
value travels only in a POST body; it is in no address, preview, response, audit row, intent ledger row, log, page or backup.
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import unittest
from unittest.mock import patch

from forgecommand.credentials import CODE_CLOCK_HINT
from forgecommand.settings_store import KEYS_ADMIN_ENTRY, MODELS_CONNECTIONS, SettingsStore
from tests import fast_fixtures
from tests.keys_world import SEEDED, SEEDED_NEW, FakeProvider
from tests.oidc_world import OidcWorld, certificates
from tests.password_world import GOOD
from tests.test_intent_transports import call


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.text: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        # the message and its arguments, and the whole formatted record: an exception's text and traceback (LOG.exception) and a stack are part of what a log holds
        self.text.append(record.getMessage() + " " + " ".join(str(item) for item in (record.args or ())) + "\n" + logging.Formatter().format(record))


class CaptureTests(unittest.TestCase):
    """The capture must see a value carried in an exception's text or traceback, or the secret-never-leaks test would be blind to it."""

    def test_a_value_inside_an_exception_passed_to_log_exception_is_captured(self) -> None:
        capture = Capture()
        logger = logging.getLogger("forgecommand.test_capture_sentinel")
        logger.addHandler(capture)
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.removeHandler, capture)
        try:
            raise RuntimeError("the provider said TRACEBACK-SENTINEL-5d1c")
        except RuntimeError:
            logger.exception("a request failed")
        logger.error("with a stack", stack_info=True)
        text = "\n".join(capture.text)
        self.assertIn("TRACEBACK-SENTINEL-5d1c", text)
        self.assertIn("Traceback", text)
        self.assertIn("test_a_value_inside_an_exception_passed_to_log_exception_is_captured", text)          # (the stack of the second record)


class EntryWorld(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        patcher = patch.dict(os.environ, {"SSL_CERT_FILE": certificates()["ca.pem"]})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.captured = Capture()
        logging.getLogger().addHandler(self.captured)
        self.addCleanup(logging.getLogger().removeHandler, self.captured)
        self.providers: list[FakeProvider] = []

    def hosted(self, **kwargs) -> FakeProvider:
        provider = FakeProvider("openai-chat", **kwargs)
        self.providers.append(provider)
        self.addCleanup(provider.stop)
        return provider

    def option(self, on: bool = True) -> None:
        store = SettingsStore(self.db)
        store.change({KEYS_ADMIN_ENTRY: "on" if on else "off"}, based_on=store.current().version, actor="workstation", reason="test", may_remove_lock=True)

    def person(self, name: str = "Alex", *, authenticator: bool = True) -> tuple[str, bytes | None]:
        """A password sign-in of an administrator with a live admin session; the seed of its authenticator when it has one."""
        answer = self.sign_up(name)
        device = self.use(answer)
        seed = self.enrol(name, GOOD) if authenticator else None
        status, body = self.start_session(device)
        self.assertEqual(200, status, body)
        return device, seed

    def enter(self, device: str, intent: str, target: str, public: dict, secret: dict | None = None) -> tuple[int, dict, dict]:
        """Preview with the public parameters only (a preview is a GET), then send the change with the secret ones in the POST body: the page's two steps."""
        status, shown = self.preview(device, intent, target, public)
        self.assertEqual(200, status, shown)
        envelope = self.service.new_envelope(intent, target, {**public, **(secret or {})}, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body, shown

    def add_public(self, **extra) -> dict:
        return {"source": "encrypted", "hosts": ["localhost"], **extra}

    def next_code(self, seed: bytes) -> str:
        self.clock.advance(seconds=31)       # a code works once: the next one is valid a step later
        return self.current_code(seed)

    def recorded_text(self) -> str:
        parts = [self.everything_recorded()]
        for table in ("api_keys", "api_key_versions", "api_key_entry_attempts", "controller_settings_versions", "job_route_evidence"):
            parts.append(json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str))
        parts.append("\n".join(self.captured.text))
        return "\n".join(parts)


class RefusalTests(EntryWorld):
    def test_it_is_off_by_default_and_the_preview_and_the_change_say_how_to_turn_it_on(self) -> None:
        self.assertEqual("off", SettingsStore(self.db).current().values[KEYS_ADMIN_ENTRY])
        device, seed = self.person()
        status, shown = self.preview(device, "admin.keys.add", "hosted-one", self.add_public())
        self.assertEqual(200, status, shown)
        self.assertIn("turned off", shown["preview"]["blocked"])
        self.assertIn("forgecommand settings set keys.admin_entry on", shown["preview"]["blocked"])
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED, "code": self.next_code(seed)})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("turned off", body["error"]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))
        overview = self.overview(device)[1]["keys"]
        self.assertEqual((False, False), (overview["entry"]["enabled"], overview["entry"]["available"]))
        self.assertIn("workstation", overview["entry"]["note"])
        self.assertNotIn(SEEDED, self.recorded_text())

    def test_a_device_token_is_refused_even_for_an_administrator_when_the_option_is_on(self) -> None:
        self.option()
        self.assertEqual(200, self.start_session("alex-phone")[0])
        status, shown = self.preview("alex-phone", "admin.keys.add", "hosted-one", self.add_public())
        self.assertEqual(403, status, shown)
        self.assertIn("not from a device token", json.dumps(shown))
        envelope = self.service.new_envelope("admin.keys.add", "hosted-one", {**self.add_public(), "value": SEEDED, "code": "123456"}, idempotency_key="ui-token-1")
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(403, status, body)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))
        self.assertNotIn(SEEDED, self.recorded_text())

    def test_the_workstation_and_the_emergency_administrator_use_the_command_line_instead(self) -> None:
        self.option()
        message = self.service.admin.key_entry_refusal(self.local)
        self.assertIn("forgecommand secrets add", message)
        for name in ("add", "rotate"):
            self.assertIsNotNone(self.service.admin.extra_refusal(f"admin.keys.{name}", {}, self.local))

    def test_without_an_authenticator_a_password_account_cannot_prove_presence(self) -> None:
        self.option()
        device, _seed = self.person(authenticator=False)
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED, "code": "123456"})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("has no authenticator", body["error"]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_a_wrong_missing_or_reused_code_is_refused_and_nothing_is_stored(self) -> None:
        self.option()
        device, seed = self.person()
        for code in ("000000", "", "not a code"):
            status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED, "code": code})
            self.assertEqual("FAILED", body["outcome"], body)
            self.assertIn("authenticator code was not accepted", body["error"]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))
        code = self.next_code(seed)
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED, "code": code})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        status, body, _shown = self.enter(device, "admin.keys.rotate", "hosted-one", {}, {"value": SEEDED_NEW, "code": code})          # the same code again
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("a code can be used once", body["error"]["message"])
        self.assertEqual(SEEDED, self.service.admin.keys.store.resolve("hosted-one").value.reveal(), "the key was not changed")

    def test_a_refused_code_carries_the_clock_hint_and_says_nothing_was_changed(self) -> None:
        self.option()
        device, seed = self.person()
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED, "code": self.next_code(seed)})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        for name in ("add", "rotate", "remove"):
            status, body, _shown = self.enter(device, f"admin.keys.{name}", "hosted-two" if name == "add" else "hosted-one", self.add_public() if name == "add" else {}, {"code": "000000"} if name == "remove" else {"value": SEEDED_NEW, "code": "000000"})
            self.assertEqual("FAILED", body.get("outcome"), (name, status, body))
            message = body["error"]["message"]
            self.assertIn(CODE_CLOCK_HINT, message, name)
            self.assertTrue(message.endswith("Nothing was changed."), message)
        self.assertEqual(SEEDED, self.service.admin.keys.store.resolve("hosted-one").value.reveal(), "the key was not changed")

    def test_five_attempts_per_account_per_hour_counted_whether_or_not_they_are_accepted(self) -> None:
        self.option()
        device, seed = self.person()
        for index in range(5):
            status, body, _shown = self.enter(device, "admin.keys.add", f"hosted-{index}", self.add_public(), {"value": SEEDED, "code": "000000"})
            self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual(0, self.overview(device)[1]["keys"]["entry"]["attempts_left"])
        status, body, shown = self.enter(device, "admin.keys.add", "hosted-ok", self.add_public(), {"value": SEEDED, "code": self.next_code(seed)})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("5 attempts to enter a key from this account in the last hour", body["error"]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))
        self.clock.advance(minutes=61)
        status, body, shown = self.enter(device, "admin.keys.add", "hosted-ok", self.add_public(), {"value": SEEDED, "code": self.next_code(seed)})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual(4, self.overview(device)[1]["keys"]["entry"]["attempts_left"])

    def test_a_value_or_code_in_an_address_is_refused_and_so_is_any_transport_but_a_post(self) -> None:
        self.option()
        device, _seed = self.person()
        status, shown = self.preview(device, "admin.keys.add", "hosted-one", {**self.add_public(), "value": SEEDED})
        self.assertEqual(400, status, shown)
        self.assertIn("never sent in a web address", json.dumps(shown))
        status, _headers, body = self.get("/api/v1/intents/precondition?type=admin.keys.add&target=hosted-one", self.people[device])
        self.assertEqual(200, status, body)                                         # the facts are public: no value is asked for
        for method in ("GET", "PUT", "PATCH", "DELETE"):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            status, _headers, body = call(connection, method, "/api/v1/intents?value=" + SEEDED, headers={"Authorization": "Bearer " + self.people[device], "Content-Type": "application/json"},
                                          body={"intent_type": "admin.keys.add"} if method != "GET" else None)
            self.assertIn(status, {400, 404, 405, 501}, (method, status, body))
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))
        self.assertNotIn(SEEDED, self.recorded_text())


class SuccessTests(EntryWorld):
    def test_a_key_is_entered_and_nothing_anywhere_holds_the_value_after_it(self) -> None:
        self.option()
        device, seed = self.person()
        public = self.add_public(expires_on="2027-01-31")
        status, shown = self.preview(device, "admin.keys.add", "hosted-one", public)
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertIn("never shown again", " ".join(shown["preview"]["changes"]))
        self.assertIn("authenticator code", " ".join(shown["preview"]["warnings"]))
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", public, {"value": SEEDED, "code": self.next_code(seed)})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertEqual("authenticator-code", result["presence"])
        self.assertEqual(("hosted-one", "encrypted", ["localhost"], "2027-01-31"), (result["key"]["name"], result["key"]["source"], result["key"]["hosts"], result["key"]["expires_on"]))
        self.assertNotIn(SEEDED, json.dumps(body))
        row = self.db.query("SELECT * FROM api_key_versions")[0]
        self.assertEqual(("admin-page", "authenticator-code", "CURRENT"), (row["entered_via"], row["presence"], row["state"]))
        self.assertEqual(SEEDED, self.service.admin.keys.store.resolve("hosted-one", host="localhost").value.reveal())
        audit = [dict(item) for item in self.db.query("SELECT event_type,actor,reason,details_json FROM audit_events WHERE event_type LIKE 'API_KEY%' OR event_type LIKE 'INTENT%'")]
        self.assertTrue(any(item["event_type"] == "API_KEY_ADDED" and self.principal_of(self.sessions["Alex"]) == item["actor"] for item in audit))
        recorded = self.recorded_text()
        self.assertNotIn(SEEDED, recorded)
        ledger = json.dumps([dict(row) for row in self.db.query("SELECT * FROM controller_intents")])
        self.assertIn("admin.keys.add", ledger)
        self.assertNotIn(SEEDED, ledger)
        self.assertNotIn(SEEDED, json.dumps(self.overview(device)[1]))
        status, _headers, page = self.get("/admin", self.people[device])
        status2, _headers2, script = self.get("/assets/admin.js", self.people[device])
        for text in (page, script):
            self.assertNotIn(SEEDED, text if isinstance(text, str) else text.decode() if isinstance(text, bytes) else json.dumps(text))
        replay = self.service.new_envelope("admin.keys.add", "hosted-one", {**public, "value": SEEDED_NEW, "code": "123456"}, idempotency_key="ui-replay-1")
        self.assertNotIn(SEEDED_NEW, json.dumps(self.service.request_digest(replay)))
        # a backup of the database holds the ciphertext and the key's name, never the value
        import shutil
        import tempfile
        from pathlib import Path
        from forgecommand import backups
        destination = Path(tempfile.mkdtemp(prefix="fc-backup-"))
        self.addCleanup(shutil.rmtree, destination, True)
        done = backups.create_backup(self.controller.settings, dest_dir=destination, include_config=True)
        self.assertIn("hosted-one", done["excluded_secret_refs"])
        files = [path for path in destination.rglob("*") if path.is_file()]
        self.assertTrue(files)
        for path in files:
            self.assertNotIn(SEEDED.encode(), path.read_bytes(), str(path))

    def test_a_rotation_on_the_page_is_proved_per_connection_then_switched_and_a_failed_one_changes_nothing(self) -> None:
        self.option()
        provider = self.hosted()
        provider.accepted = [SEEDED_NEW]
        device, seed = self.person()
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED, "code": self.next_code(seed)})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "on"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        status, body = self.change(device, "admin.models.add", "hosted-a", {"kind": "hosted-api", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": "hosted-one",
                                                                           "based_on": store.current().version})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        before = self.service.admin.keys.store.require("hosted-one").current_version
        status, body, _shown = self.enter(device, "admin.keys.rotate", "hosted-one", {}, {"value": "sk-not-accepted", "code": self.next_code(seed)})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("the connection `hosted-a`: the provider refused the new key", body["error"]["message"])
        self.assertEqual(before, self.service.admin.keys.store.require("hosted-one").current_version)
        status, body, _shown = self.enter(device, "admin.keys.rotate", "hosted-one", {}, {"value": SEEDED_NEW, "code": self.next_code(seed)})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        after = self.service.admin.keys.store.require("hosted-one").current_version
        self.assertNotEqual(before, after)
        self.assertEqual(SEEDED_NEW, self.service.admin.keys.store.resolve("hosted-one").value.reveal())
        text = self.recorded_text()
        for value in (SEEDED, SEEDED_NEW, "sk-not-accepted"):
            self.assertNotIn(value, text)

    def test_admins_see_every_key_and_can_choose_one_for_a_connection_but_a_connection_outside_the_keys_hosts_is_refused(self) -> None:
        self.option(False)                                                           # (seeing and choosing need no option)
        keys = self.service.admin.keys
        keys.add("hosted-one", source="encrypted", hosts=["localhost"], value=SEEDED, actor="workstation", entered_via="command-line", presence="workstation")
        keys.add("elsewhere", source="encrypted", hosts=["other.example.test"], value=SEEDED_NEW, actor="workstation", entered_via="command-line", presence="workstation")
        self.assertEqual(200, self.start_session("alex-phone")[0])
        listed = self.overview("alex-phone")[1]["keys"]
        self.assertEqual(["elsewhere", "hosted-one"], [item["name"] for item in listed["keys"]])
        first = listed["keys"][1]
        self.assertEqual(("encrypted", ["localhost"], "ok", [], None), (first["source"], first["hosts"], first["status"], first["users"], first["expires_on"]))
        self.assertTrue(first["version"])
        self.assertNotIn(SEEDED, json.dumps(listed))
        provider = self.hosted()
        version = SettingsStore(self.db).current().version
        public = {"kind": "hosted-api", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "based_on": version}
        status, shown = self.preview("alex-phone", "admin.models.add", "hosted-a", {**public, "key": "elsewhere"})
        self.assertEqual(200, status, shown)
        self.assertIn("may be sent only to other.example.test", shown["preview"]["blocked"])
        status, body = self.change("alex-phone", "admin.models.add", "hosted-a", {**public, "key": "elsewhere"})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("may be sent only to other.example.test", body["error"]["message"])
        self.assertEqual([], SettingsStore(self.db).current().connections)
        status, body = self.change("alex-phone", "admin.models.add", "hosted-a", {**public, "key": "hosted-one"})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        listed = self.overview("alex-phone")[1]
        self.assertEqual(["the connection `hosted-a`"], [item for item in listed["keys"]["keys"] if item["name"] == "hosted-one"][0]["users"])
        shown = [item for item in listed["models"]["connections"] if item["id"] == "hosted-a"][0]
        self.assertEqual(("hosted-one", "localhost"), (shown["key"], shown["host"]))
        self.assertIn("a hosted API (openai-chat) at localhost", shown["description"])
        self.assertEqual(["hosted-api"], [item["kind"] for item in listed["models"]["kinds"] if item["kind"] == "hosted-api"])
        status, shown = self.preview("alex-phone", "admin.models.add", "hosted-b", {**public, "key": "hosted-one", "executable": "/usr/bin/x"})
        self.assertEqual(403, status, shown)                                        # the program of a connection stays workstation-only, whoever asks
        self.assertIn("only at the workstation command line", shown["message"])


class SingleSignOnTests(EntryWorld):
    def sso_admin(self) -> str:
        self.turn_on()
        status, _headers, answer = self.sign_in_with_provider("team-sam", groups=[self.ADMIN_GROUP])
        self.assertEqual(200, status, answer)
        device = self.use(answer)
        self.assertEqual(200, self.start_session(device)[0])
        return device

    def test_a_sign_in_within_five_minutes_proves_presence_and_an_older_one_does_not(self) -> None:
        self.option()
        device = self.sso_admin()
        self.assertEqual("recent-sign-in", self.overview(device)[1]["keys"]["entry"]["proof"])
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual("recent-sign-in", body["result"]["presence"])
        self.assertEqual("recent-sign-in", self.db.query("SELECT presence FROM api_key_versions")[0][0])
        self.clock.advance(minutes=6)
        status, body, _shown = self.enter(device, "admin.keys.rotate", "hosted-one", {}, {"value": SEEDED_NEW})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("sign in again through the identity provider", body["error"]["message"])
        self.assertEqual(SEEDED, self.service.admin.keys.store.resolve("hosted-one").value.reveal())
        self.assertNotIn(SEEDED_NEW, self.recorded_text())


if __name__ == "__main__":
    unittest.main()
