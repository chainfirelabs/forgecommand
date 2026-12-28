"""FC-ASSIST-KEY AK1: removing a stored key on the Admin page, and the secret-handling proof for every key intent.

``admin.keys.remove`` goes through the same pipeline and the same entry rule as add and rotate (a person's session and a fresh proof of presence).  A key a connection uses is refused, and
the check that nothing uses it and the delete are one write transaction, so a connection saved at the same moment is never left pointing at a removed key (S5).  A unique key value is
sent through every failure stage and must be found nowhere afterwards (S6).
"""
from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import hosted_api
from forgecommand.intents import local_principal
from forgecommand.key_service import KeyUsersUnknown
from forgecommand.key_store import StoredKeyError
from forgecommand.settings_store import ASSESSMENTS, MCP_CONNECTIONS, MODELS_CONNECTIONS, SettingsError, SettingsStore, unreadable_record
from forgecommand.ssh_machines import SshMachineError, SshStore
from forgecommand.ssh_transport import parse_host_key
from forgecommand.structured_agents import StructuredAgentTimedOut
from tests import fast_fixtures
from tests.keys_world import SEEDED
from tests.ssh_world import generate_key, private_key_body
from tests.test_key_admin_entry import EntryWorld, SingleSignOnTests

SENTINEL = "sk-test-SENTINEL-7f3a9c1e5b2d4086-AK1"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RemoveWorld(EntryWorld):
    def add_key(self, device: str, seed: bytes, name: str = "hosted-one", value: str = SEEDED) -> None:
        status, body, _shown = self.enter(device, "admin.keys.add", name, self.add_public(), {"value": value, "code": self.next_code(seed)})
        self.assertEqual("SUCCEEDED", body["outcome"], body)

    def connect(self, device: str, provider, name: str = "hosted-a", key: str = "hosted-one") -> dict:
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "on"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        status, body = self.change(device, "admin.models.add", name, {"kind": "hosted-api", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": key,
                                                                    "based_on": store.current().version})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        return body

    def key_names(self) -> list[str]:
        return [row["name"] for row in self.db.query("SELECT name FROM api_keys ORDER BY name")]


class RemoveTests(RemoveWorld):
    def test_a_person_removes_a_key_with_a_code_and_nothing_keeps_the_value(self) -> None:
        self.option()
        device, seed = self.person()
        self.add_key(device, seed)
        status, shown = self.preview(device, "admin.keys.remove", "hosted-one", {})
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertEqual("Remove the key", shown["preview"]["confirm_label"])
        self.assertIn("authenticator code", " ".join(shown["preview"]["warnings"]))
        status, body, _shown = self.enter(device, "admin.keys.remove", "hosted-one", {}, {"code": self.next_code(seed)})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(("hosted-one", True, "authenticator-code"), (body["result"]["key"]["name"], body["result"]["key"]["removed"], body["result"]["presence"]))
        self.assertEqual([], self.key_names())
        self.assertEqual([], [dict(row) for row in self.db.query("SELECT * FROM api_key_versions")])
        events = [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'API_KEY%'")]
        self.assertIn("API_KEY_REMOVED", events)
        self.assertNotIn(SEEDED, self.recorded_text())
        self.assertEqual("hosted-one", self.db.query("SELECT target FROM controller_intents WHERE intent_type='admin.keys.remove'")[0][0])

    def test_a_key_a_connection_uses_is_refused_in_the_preview_and_the_change_and_stays(self) -> None:
        self.option()
        provider = self.hosted()
        device, seed = self.person()
        self.add_key(device, seed)
        self.connect(device, provider)
        status, shown = self.preview(device, "admin.keys.remove", "hosted-one", {})
        self.assertEqual(200, status, shown)
        for words in ("hosted-a", "so it was not removed", "on this page first", "Nothing was changed"):
            self.assertIn(words, shown["preview"]["blocked"])
        self.assertNotIn("forgecommand secrets", shown["preview"]["blocked"])                    # (worded for the page, not the command line)
        status, body, _shown = self.enter(device, "admin.keys.remove", "hosted-one", {}, {"code": self.next_code(seed)})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("the connection `hosted-a`", body["error"]["message"])
        self.assertEqual(["hosted-one"], self.key_names())

    def test_a_wrong_code_a_device_token_and_a_missing_key_are_refused(self) -> None:
        self.option()
        device, seed = self.person()
        self.add_key(device, seed)
        status, body, _shown = self.enter(device, "admin.keys.remove", "hosted-one", {}, {"code": "000000"})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("authenticator code was not accepted", body["error"]["message"])
        self.assertEqual(["hosted-one"], self.key_names())
        status, shown = self.preview(device, "admin.keys.remove", "nothing-here", {})
        self.assertIn("There is no stored key called `nothing-here`", shown["preview"]["blocked"])
        self.assertEqual(200, self.start_session("alex-phone")[0])
        status, shown = self.preview("alex-phone", "admin.keys.remove", "hosted-one", {})
        self.assertEqual(403, status, shown)
        self.assertIn("not from a device token", json.dumps(shown))
        for name in ("hosted-one",):
            self.assertIsNotNone(self.service.admin.extra_refusal("admin.keys.remove", {}, self.local, name))
        self.assertEqual(["hosted-one"], self.key_names())

    def test_the_proof_of_presence_is_worded_for_a_removal_not_for_entering_a_key(self) -> None:
        self.option()
        self.service.admin.keys.add("hosted-one", source="encrypted", hosts=["localhost"], expires_on=None, source_ref=None, value=SEEDED, actor="test", entered_via="command-line", presence="workstation")
        device, _none = self.person(authenticator=False)
        status, body, _shown = self.enter(device, "admin.keys.remove", "hosted-one", {}, {"code": "123456"})
        self.assertEqual("FAILED", body["outcome"], body)
        message = body["error"]["message"]
        self.assertIn("To remove a key on the Admin page", message)
        self.assertIn("forgecommand secrets remove", message)
        self.assertNotIn("enter a key", message)
        self.assertEqual(["hosted-one"], self.key_names())

    def test_nothing_else_can_ride_along_with_a_removal(self) -> None:
        self.option()
        device, seed = self.person()
        self.add_key(device, seed)
        status, shown = self.preview(device, "admin.keys.remove", "hosted-one", {"hosts": ["localhost"]})
        self.assertEqual(400, status, shown)
        status, shown = self.preview(device, "admin.keys.remove", "hosted-one", {"value": SENTINEL})
        self.assertEqual(400, status, shown)
        self.assertNotIn(SENTINEL, json.dumps(shown))

    def test_a_replayed_confirmation_returns_the_first_outcome_and_removes_nothing_twice(self) -> None:
        self.option()
        device, seed = self.person()
        self.add_key(device, seed)
        self.add_key(device, seed, name="hosted-two")
        status, shown = self.preview(device, "admin.keys.remove", "hosted-one", {})
        envelope = self.service.new_envelope("admin.keys.remove", "hosted-one", {"code": self.next_code(seed)}, idempotency_key="ui-remove-replay", precondition_digest=shown["precondition_digest"])
        status, _headers, first = self.post(envelope, self.people[device])
        self.assertEqual("SUCCEEDED", first["outcome"], first)
        self.assertEqual(["hosted-two"], self.key_names())
        self.add_key(device, seed, name="hosted-one")                                              # the same name is stored again, by a new intent
        status, _headers, second = self.post(envelope, self.people[device])
        self.assertEqual(first["intent_id"], second["intent_id"])
        self.assertTrue(second.get("idempotent_replay"), second)
        self.assertEqual("SUCCEEDED", second["outcome"])
        self.assertEqual(["hosted-one", "hosted-two"], self.key_names())                           # a replay is never run again
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='API_KEY_REMOVED'")))


class SingleSignOnRemoveTests(SingleSignOnTests):
    def put_key(self, device: str) -> None:
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", self.add_public(), {"value": SEEDED})
        self.assertEqual("SUCCEEDED", body["outcome"], body)

    def age_sign_in(self, seconds: int) -> None:
        """Make the (only) live sign-in exactly ``seconds`` old as the controller will see it now (the test clock follows real time, so it is set from the stored sign-in time)."""
        from datetime import UTC, datetime, timedelta
        created = datetime.fromisoformat(self.db.query("SELECT created_at FROM password_sessions WHERE ended_at IS NULL ORDER BY created_at DESC LIMIT 1")[0][0])
        self.clock.offset = created + timedelta(seconds=seconds) - datetime.now(UTC)

    def test_a_sign_in_four_minutes_fifty_nine_seconds_old_removes_a_key(self) -> None:
        self.option()
        device = self.sso_admin()
        self.put_key(device)
        self.age_sign_in(4 * 60 + 59)
        status, body, _shown = self.enter(device, "admin.keys.remove", "hosted-one", {})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual("recent-sign-in", body["result"]["presence"])
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_a_sign_in_five_minutes_one_second_old_is_refused(self) -> None:
        self.option()
        device = self.sso_admin()
        self.put_key(device)
        self.age_sign_in(5 * 60 + 1)
        status, body, _shown = self.enter(device, "admin.keys.remove", "hosted-one", {})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("sign in again through the identity provider", body["error"]["message"])
        self.assertEqual(["hosted-one"], [row["name"] for row in self.db.query("SELECT name FROM api_keys")])


class RemoveVersusConnectionTests(RemoveWorld):
    """S5: the usage check and the delete are one write transaction, as is a settings change."""

    def make(self):
        self.option()
        provider = self.hosted()
        device, seed = self.person()
        self.add_key(device, seed)
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "on"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        return provider, store

    @staticmethod
    def item(provider, name: str = "hosted-a") -> dict:
        return {"id": name, "kind": "hosted-api", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": "hosted-one"}

    def test_a_connection_saved_while_the_removal_is_checking_is_refused_because_the_key_is_gone(self) -> None:
        provider, store = self.make()
        service = self.service.admin.keys
        outcome: dict = {}
        based_on = store.current().version

        def add_connection() -> None:
            try:
                store.change({MODELS_CONNECTIONS: [self.item(provider)]}, based_on=based_on, actor="w", reason="t", may_remove_lock=True)
                outcome["saved"] = True
            except SettingsError as exc:
                outcome["refused"] = str(exc)

        real = service.users
        started = []

        def users_then_race(name, connection=None, **options):
            found = real(name, connection, **options)
            thread = threading.Thread(target=add_connection)
            thread.start()
            started.append(thread)
            time.sleep(0.5)                       # (the connection change is now waiting for the write lock this removal holds)
            self.assertEqual({}, outcome)
            return found
        with patch.object(service, "users", users_then_race):
            done = service.remove("hosted-one", actor="test")
        started[0].join(30)
        self.assertEqual("REMOVED", done["status"])
        self.assertIn("does not exist", outcome.get("refused", ""), outcome)
        self.assertEqual([], store.current().connections)
        self.assertEqual([], self.key_names())

    def test_a_removal_after_the_connection_is_saved_is_refused_and_the_key_stays(self) -> None:
        provider, store = self.make()
        store.change({MODELS_CONNECTIONS: [self.item(provider)]}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        with self.assertRaises(StoredKeyError) as caught:
            self.service.admin.keys.remove("hosted-one", actor="test", page=True)
        self.assertIn("hosted-a", str(caught.exception))
        self.assertEqual(["hosted-one"], self.key_names())

    def test_many_races_never_leave_a_connection_pointing_at_a_removed_key(self) -> None:
        provider, store = self.make()
        keys = self.service.admin.keys
        for round_number in range(8):
            if "hosted-one" not in self.key_names():
                self.service.admin.keys.add("hosted-one", source="encrypted", hosts=["localhost"], expires_on=None, source_ref=None, value=SEEDED, actor="test", entered_via="command-line", presence="workstation")
            current = store.current()
            gate = threading.Barrier(2)
            results: dict = {}

            def remove() -> None:
                gate.wait()
                try:
                    keys.remove("hosted-one", actor="test")
                    results["removed"] = True
                except StoredKeyError as exc:
                    results["remove_refused"] = str(exc)

            def connect() -> None:
                gate.wait()
                try:
                    store.change({MODELS_CONNECTIONS: [self.item(provider, f"hosted-{round_number}")]}, based_on=current.version, actor="w", reason="t", may_remove_lock=True)
                    results["saved"] = True
                except SettingsError as exc:
                    results["connect_refused"] = str(exc)
            threads = [threading.Thread(target=remove), threading.Thread(target=connect)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
            pointing = [item for item in store.current().connections if item.get("key") == "hosted-one"]
            self.assertTrue(not pointing or "hosted-one" in self.key_names(), (round_number, results, pointing))
            self.assertEqual(1, len([name for name in ("removed", "remove_refused") if name in results]), results)
            if pointing:
                store.change({MODELS_CONNECTIONS: []}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)


class SecretNeverLeaksTests(RemoveWorld):
    """S6: a unique key value through every failure stage must appear nowhere afterwards."""

    def setUp(self) -> None:
        super().setUp()
        self.responses: list[str] = []
        self.stderr = io.StringIO()
        root = logging.getLogger()
        before = (root.level, logging.getLogger("forgecommand").level)
        root.setLevel(logging.DEBUG)
        logging.getLogger("forgecommand").setLevel(logging.DEBUG)
        self.addCleanup(lambda: (root.setLevel(before[0]), logging.getLogger("forgecommand").setLevel(before[1])))
        redirect = contextlib.redirect_stderr(self.stderr)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def send(self, device: str, intent: str, target: str, params: dict, *, digest: str | None = None) -> tuple[int, dict]:
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="ak1-" + os.urandom(8).hex(), precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        self.responses.append(json.dumps(body, default=str))
        return status, body

    def raw_post(self, device: str, payload: bytes, *, declared: int | None = None, hang_up: bool = False) -> str:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            head = (f"POST /api/v1/intents HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {self.people[device]}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(payload) if declared is None else declared}\r\nConnection: close\r\n\r\n").encode()
            sock.sendall(head + payload)
            if hang_up:
                return ""
            sock.settimeout(10)
            chunks = b""
            with contextlib.suppress(OSError):
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks += chunk
            text = chunks.decode("utf-8", "replace")
            self.responses.append(text)
            return text
        finally:
            sock.close()

    def test_the_value_is_found_nowhere_after_any_failure(self) -> None:
        self.option()
        provider = self.hosted()
        provider.accepted = []
        device, seed = self.person()
        public = self.add_public()
        # a bad name, and a value of the wrong kind or size
        self.send(device, "admin.keys.add", "Bad Name!", {**public, "value": SENTINEL, "code": "000000"})
        self.send(device, "admin.keys.add", "hosted-one", {**public, "value": SENTINEL * 200, "code": "000000"})
        self.send(device, "admin.keys.add", "hosted-one", {**public, "value": [SENTINEL], "code": "000000"})
        # a wrong proof of presence
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", public, {"value": SENTINEL, "code": "000000"})
        self.responses.append(json.dumps(body))
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual([], self.key_names())
        # the real add (the sentinel is the stored value), then a duplicate of it
        provider.key = SENTINEL
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", public, {"value": SENTINEL, "code": self.next_code(seed)})
        self.responses.append(json.dumps(body))
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        status, body, _shown = self.enter(device, "admin.keys.add", "hosted-one", public, {"value": SENTINEL, "code": self.next_code(seed)})
        self.responses.append(json.dumps(body))
        self.assertEqual("FAILED", body["outcome"], body)
        self.connect(device, provider)
        # a rotation the provider refuses (401 for a value it does not accept; 403 scripted, its body repeating the old key)
        repeating = {"error": {"message": f"the key {SENTINEL} and the new value {SENTINEL}-NEW were refused"}}       # (the provider's own 403 body repeats both values)
        for scripted in (None, [(403, {}, repeating)]):
            if scripted:
                provider.queue = list(scripted)
            status, body, _shown = self.enter(device, "admin.keys.rotate", "hosted-one", {}, {"value": SENTINEL + "-NEW", "code": self.next_code(seed)})
            self.responses.append(json.dumps(body))
            self.assertEqual("FAILED", body["outcome"], body)
            self.assertEqual([], provider.queue, "the scripted 403 (with its body) was served and used")
        # a timeout while proving the new value
        with patch.object(hosted_api, "prove", side_effect=StructuredAgentTimedOut("the provider did not answer")):
            status, body, _shown = self.enter(device, "admin.keys.rotate", "hosted-one", {}, {"value": SENTINEL + "-NEW", "code": self.next_code(seed)})
        self.responses.append(json.dumps(body))
        self.assertEqual("FAILED", body["outcome"], body)
        # a removal refused because a connection uses the key
        status, body, _shown = self.enter(device, "admin.keys.remove", "hosted-one", {}, {"code": self.next_code(seed)})
        self.responses.append(json.dumps(body))
        self.assertEqual("FAILED", body["outcome"], body)
        # a client that hangs up half way through, a body that is not JSON, and a body cut short
        whole = json.dumps({"intent_type": "admin.keys.add", "target": "hosted-two", "params": {**public, "value": SENTINEL, "code": "000000"}}).encode()
        self.raw_post(device, whole[: len(whole) // 2], declared=len(whole), hang_up=True)
        self.raw_post(device, b'{"intent_type":"admin.keys.add","params":{"value":"' + SENTINEL.encode() + b'')
        self.raw_post(device, b'not json ' + SENTINEL.encode())
        self.raw_post(device, whole[: len(whole) // 2], declared=len(whole))
        time.sleep(0.5)
        self.assertEqual(["hosted-one"], self.key_names())
        # now the page and everything the controller holds
        pages = []
        for path in ("/admin", "/assets/admin.js"):
            status, _headers, page = self.get(path, self.people[device])
            pages.append(page if isinstance(page, str) else page.decode() if isinstance(page, bytes) else json.dumps(page))
        pages.append(json.dumps(self.overview(device)[1]))
        held = [self.everything_recorded(), "\n".join(self.captured.text), self.stderr.getvalue(), *self.responses, *pages]
        tables = [row["name"] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        self.assertIn("api_key_versions", tables)
        self.assertGreater(len(tables), 20, "every table is scanned, not a fixed list")
        for table in tables:
            for row in self.db.query(f"SELECT * FROM {table}"):
                # (the only thing left out is the sealed ciphertext of a stored key: it holds the value, encrypted, by design)
                held.append(json.dumps({name: value for name, value in dict(row).items() if not (table == "api_key_versions" and ("cipher" in name or "sealed" in name))}, default=str))
        text = "\n".join(held)
        for form in (SENTINEL, SENTINEL + "-NEW", SENTINEL.lower(), SENTINEL.split("-")[3]):
            self.assertNotIn(form, text, form)
        self.assertTrue(self.captured.text, "the log capture saw nothing at all")


class OtherUsersWorld(RemoveWorld):
    """Everything else that can name a stored key: SSH machines, tool-server connections and assessment connections."""

    def ssh_store(self) -> SshStore:
        return SshStore(self.db, keys=lambda: self.service.admin.keys.store)

    def ssh_key(self, name: str) -> None:
        directory = Path(tempfile.mkdtemp(prefix="ak1-ssh-"))
        self.addCleanup(lambda: [path.unlink() for path in directory.iterdir()] and directory.rmdir())
        generate_key(directory / "user_key")
        self.service.admin.keys.add(name, source="encrypted", hosts=["127.0.0.1"], expires_on=None, source_ref=None, value=private_key_body(directory / "user_key"), actor="test",
                                    entered_via="command-line", presence="workstation", purpose="ssh")

    def host_key(self):
        directory = Path(tempfile.mkdtemp(prefix="ak1-host-"))
        self.addCleanup(lambda: [path.unlink() for path in directory.iterdir()] and directory.rmdir())
        return parse_host_key(generate_key(directory / "host_key"))

    def add_machine(self, store: SshStore, machine_id: str, key: str, host_key=None) -> dict:
        return store.add(machine_id, host="127.0.0.1", port=22, user="worker", key_name=key, host_key=host_key or self.host_key(), actor="test", reason="a test machine")

    def machines(self) -> list[str]:
        return [row["machine_id"] for row in self.db.query("SELECT machine_id FROM machine_identities WHERE kind='SSH' ORDER BY machine_id")]


class SshRemoveRaceTests(OtherUsersWorld):
    """R1: the stored-key check of an SSH machine add or change is part of the same write transaction as its write."""

    def test_a_machine_added_while_its_key_is_removed_is_refused_and_no_machine_names_a_removed_key(self) -> None:
        self.option()
        self.ssh_key("ssh-one")
        store = self.ssh_store()
        real = store._check_key

        def check_then_remove(key_name: str, host: str) -> None:
            real(key_name, host)                                              # (the key exists here)
            self.assertEqual("REMOVED", self.service.admin.keys.remove("ssh-one", actor="test")["status"])         # (and is removed before the machine is saved)
        with patch.object(store, "_check_key", check_then_remove), self.assertRaises(SshMachineError) as caught:
            self.add_machine(store, "machine-one", "ssh-one")
        self.assertIn("There is no stored key called `ssh-one`", str(caught.exception))
        self.assertIn("Nothing was changed", str(caught.exception))
        self.assertEqual([], self.machines())
        self.assertEqual([], [dict(row) for row in self.db.query("SELECT * FROM ssh_machine_configs")])

    def test_a_machine_changed_while_its_new_key_is_removed_is_refused_and_keeps_its_old_configuration(self) -> None:
        self.option()
        self.ssh_key("ssh-one")
        self.ssh_key("ssh-two")
        store = self.ssh_store()
        self.add_machine(store, "machine-one", "ssh-one")
        real = store._check_key

        def check_then_remove(key_name: str, host: str) -> None:
            real(key_name, host)
            self.service.admin.keys.remove("ssh-two", actor="test")
        with patch.object(store, "_check_key", check_then_remove), self.assertRaises(SshMachineError) as caught:
            store.change("machine-one", key_name="ssh-two", actor="test", reason="a test change")
        self.assertIn("There is no stored key called `ssh-two`", str(caught.exception))
        self.assertEqual(1, store.current("machine-one").version)
        self.assertEqual("ssh-one", store.current("machine-one").config.key_name)

    def test_a_key_a_machine_already_names_is_not_removed_and_the_refusal_names_the_machine(self) -> None:
        self.option()
        self.ssh_key("ssh-one")
        self.add_machine(self.ssh_store(), "machine-one", "ssh-one")
        with self.assertRaises(StoredKeyError) as caught:
            self.service.admin.keys.remove("ssh-one", actor="test")
        self.assertIn("the SSH machine `machine-one`", str(caught.exception))
        self.assertIn("forgecommand ssh-machine change", str(caught.exception))
        self.assertEqual(["ssh-one"], self.key_names())


class OtherConnectionUsersTests(OtherUsersWorld):
    """R2: tool-server and assessment connections that name a key keep it from being removed."""

    def test_a_tool_server_that_uses_the_key_keeps_it(self) -> None:
        device, seed = self.person()
        self.option()
        self.add_key(device, seed, name="tools-key")
        record = SettingsStore(self.db).current()
        tool = {"id": "tools-one", "name": "Tools one", "owner": "test", "scope": "deployment", "kind": "external-http", "command": None, "url": "https://localhost:8443/mcp", "auth_key": "tools-key",
                "declared_tools": [], "health": None, "status": "enabled"}
        SettingsStore(self.db).change({MCP_CONNECTIONS: [tool]}, based_on=record.version, actor="w", reason="t", may_remove_lock=False)
        self.assertEqual(["the tool server `tools-one`"], self.service.admin.keys.users("tools-key"))
        status, shown = self.preview(device, "admin.keys.remove", "tools-key", {})
        self.assertIn("the tool server `tools-one`", shown["preview"]["blocked"])
        status, body, _shown = self.enter(device, "admin.keys.remove", "tools-key", {}, {"code": self.next_code(seed)})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("the tool server `tools-one`", body["error"]["message"])
        with self.assertRaises(StoredKeyError) as caught:
            self.service.admin.keys.remove("tools-key", actor="test")
        self.assertIn("forgecommand mcp", str(caught.exception))
        self.assertEqual(["tools-key"], self.key_names())

    def test_an_assessment_connection_that_uses_the_key_keeps_it(self) -> None:
        device, seed = self.person()
        self.option()
        self.add_key(device, seed, name="assess-key")
        record = SettingsStore(self.db).current()
        entry = {"id": "assess-one", "name": "Assessment one", "owner": "ac-0123456789abcdef", "scope": "deployment", "url": "https://localhost/api", "auth_key": "assess-key",
                 "targets": ["target-a"], "profiles": [{"name": "quick-scan", "config": {"tool_configs": [{"tool_id": "tool-one", "config": {}}]}}], "status": "registered"}
        SettingsStore(self.db).change({ASSESSMENTS: [entry]}, based_on=record.version, actor="w", reason="t", may_remove_lock=False)
        self.assertEqual(["the assessment connection `assess-one`"], self.service.admin.keys.users("assess-key"))
        status, body, _shown = self.enter(device, "admin.keys.remove", "assess-key", {}, {"code": self.next_code(seed)})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("the assessment connection `assess-one`", body["error"]["message"])
        with self.assertRaises(StoredKeyError) as caught:
            self.service.admin.keys.remove("assess-key", actor="test")
        self.assertIn("the assessment connection `assess-one`", str(caught.exception))
        self.assertEqual(["assess-key"], self.key_names())


class UnknownUsersFailClosedTests(OtherUsersWorld):
    """R3: what cannot be read is never taken to be nothing."""

    def test_unreadable_stored_settings_refuse_the_removal_on_the_page_and_the_command_line(self) -> None:
        device, seed = self.person()
        self.option()
        self.add_key(device, seed)
        keys = self.service.admin.keys
        with patch.object(keys.settings, "current", return_value=unreadable_record("a test: the record is damaged")):
            with self.assertRaises(KeyUsersUnknown) as caught:
                keys.remove("hosted-one", actor="test")
            for words in ("stored settings could not be read", "it was not removed", "nothing was changed", "forgecommand doctor"):
                self.assertIn(words, str(caught.exception))
            status, shown = self.preview(device, "admin.keys.remove", "hosted-one", {})
            self.assertEqual(200, status, shown)
            self.assertIn("stored settings could not be read", shown["preview"]["blocked"])
            self.assertIn("could not be checked", " ".join(shown["preview"]["changes"]))
        self.assertEqual(["hosted-one"], self.key_names())
        self.assertEqual([], [row for row in self.db.query("SELECT * FROM audit_events WHERE event_type='API_KEY_REMOVED'")])

    def test_a_machine_record_that_cannot_be_read_refuses_the_removal(self) -> None:
        self.option()
        self.add_key(*self.person())
        real = self.db.query

        def broken(sql, parameters=(), **options):
            if "ssh_machine_configs" in sql:
                raise sqlite3.OperationalError("database disk image is malformed")
            return real(sql, parameters, **options)
        with patch.object(self.db, "query", broken), self.assertRaises(KeyUsersUnknown) as caught:
            self.service.admin.keys.remove("hosted-one", actor="test")
        self.assertIn("the SSH machines could not be read", str(caught.exception))
        self.assertNotIn("malformed", str(caught.exception))
        self.assertEqual(["hosted-one"], self.key_names())

    def test_a_file_without_the_machine_tables_has_no_machines_and_the_removal_goes_ahead(self) -> None:
        self.option()
        self.add_key(*self.person())
        real = self.db.query

        def missing(sql, parameters=(), **options):
            if "ssh_machine_configs" in sql:
                raise sqlite3.OperationalError("no such table: ssh_machine_configs")
            return real(sql, parameters, **options)
        with patch.object(self.db, "query", missing):
            self.assertEqual("REMOVED", self.service.admin.keys.remove("hosted-one", actor="test")["status"])
        self.assertEqual([], self.key_names())


class OtherIdentitiesRemoveTests(RemoveWorld):
    """R7: the emergency administrator and the workstation's own identity are refused on the submit path, not only by the pre-check."""

    def test_neither_submits_a_removal(self) -> None:
        self.option()
        device, seed = self.person()
        self.add_key(device, seed)
        for method in ("emergency", "local"):
            with self.subTest(method=method):
                principal = local_principal(self.state_dir, auth_method=method)
                envelope = self.service.new_envelope("admin.keys.remove", "hosted-one", {"code": "123456"}, idempotency_key="ak1-" + method)
                try:
                    outcome = self.service.submit(principal, envelope)
                except Exception as exc:  # noqa: BLE001 - a refusal may be raised or recorded
                    outcome = {"outcome": "FAILED", "error": {"message": str(exc)}}
                self.assertNotEqual("SUCCEEDED", outcome.get("outcome"), outcome)
                refusal = json.dumps(outcome)
                self.assertTrue("signed in as a person" in refusal or "emergency admin session ended" in refusal, refusal)       # (an emergency identity without its live session is refused even earlier)
                self.assertEqual(["hosted-one"], self.key_names())


if __name__ == "__main__":
    unittest.main()
