"""Stage 17b.2 (D-027, D-038, D-040): ``forgecommand secrets ...`` at the workstation command line, and hosted API connections in ``forgecommand models``.

A value is typed with hidden input or piped in, never an argument; every change is shown and asked y/N (``--yes`` in a script); the output is plain English that says what happened, why it
matters and what to do next with the exact command; rotation stores the new key as pending, proves it with one small call per connection that uses the key, and only then switches; a
failed proof changes nothing; the hosts of a key change only with the value entered again; a key a connection uses cannot be removed; and the value is in no output, log or JSON.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from forgecommand.key_store import StoredKeyError

from forgecommand import operator_commands as oc
from forgecommand import openbao
from tests import fast_fixtures
from tests.keys_world import ROLE_ID, SECRET_ID, SEEDED, SEEDED_NEW, FakeOpenBao, FakeProvider
from tests.oidc_world import certificates
from tests.test_settings_cli import SettingsCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class KeysCliWorld(SettingsCliWorld):
    def setUp(self) -> None:
        super().setUp()
        patcher = patch.dict(os.environ, {"SSL_CERT_FILE": certificates()["ca.pem"]})      # the process trusts the test certificate authority, as a service with a private authority would
        patcher.start()
        self.addCleanup(patcher.stop)
        self.providers: list[FakeProvider] = []

    def provider(self, api: str = "openai-chat", **kwargs) -> FakeProvider:
        provider = FakeProvider(api, **kwargs)
        self.providers.append(provider)
        self.addCleanup(provider.stop)
        return provider

    def run_cli(self, *args: str, value: str | None = None, **kwargs) -> tuple[int, str, str]:
        """The command, with the value piped in when there is one (never an argument)."""
        with patch("sys.stdin", io.StringIO(value if value is not None else "")):
            return self.cli(*args, **kwargs)

    def add_key(self, name: str = "hosted-one", value: str = SEEDED, host: str = "localhost", *extra: str) -> dict:
        code, out, err = self.run_cli("secrets", "add", name, "--source", "encrypted", "--host", host, "--yes", *extra, value=value)
        self.assertEqual(0, code, out + err)
        return json.loads(out)

    def add_connection(self, provider: FakeProvider, connection_id: str = "hosted-a", key: str = "hosted-one") -> None:
        code, out, err = self.cli("models", "add", connection_id, "--kind", "hosted-api", "--api", provider.api, "--base-url", provider.base_url, "--model", "model-one", "--key", key, "--yes")
        self.assertEqual(0, code, out + err)

    def cloud_on(self) -> None:
        code, out, err = self.cli("settings", "set", "cloud.connections", "on", "--yes")
        self.assertEqual(0, code, out + err)

    def versions(self, name: str = "hosted-one") -> list[tuple[str, str]]:
        return [(row["version_id"], row["state"]) for row in self.db.query("SELECT version_id,state FROM api_key_versions WHERE name=? ORDER BY row_id", (name,))]


class AddAndListTests(KeysCliWorld):
    def test_a_fresh_install_has_no_key_and_says_how_to_add_one(self) -> None:
        code, out, err = self.run_cli("secrets", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("No keys are stored", out)
        self.assertIn("Entering keys on the Admin page is off: keys are entered at the workstation only", out)
        self.assertIn("Key store: none", out)
        self.assertIn("forgecommand secrets add hosted-one --source encrypted --host api.example.test", out)
        for line in out.splitlines():
            if "forgecommand " in line and "(" not in line:
                self.assertEqual([], oc.placeholder_tokens(line.split(": ", 1)[-1]), line)
        self.assertNotIn('"keys"', out)                                           # plain English; the JSON is only logged

    def test_a_key_is_added_from_a_pipe_and_its_value_is_in_no_output(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "hosted-one", "--source", "encrypted", "--host", "localhost", "--host", "Api.Example.Test", "--expires", "2027-01-31", "--yes",
                                      value=SEEDED + "\n")
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("ADDED", "hosted-one", "encrypted", ["api.example.test", "localhost"], "2027-01-31"), (result["status"], result["name"], result["source"], result["hosts"], result["expires_on"]))
        self.assertNotIn(SEEDED, out + err)
        code, out, err = self.run_cli("secrets", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("`hosted-one`: kept encrypted in the controller's database; may be sent only to api.example.test, localhost", out)
        self.assertIn("stated expiry 2027-01-31", out)
        self.assertIn(f"version {result['version']}", out)
        self.assertNotIn(SEEDED, out + err)
        code, out, err = self.run_cli("secrets", "show", "hosted-one", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("typed at the workstation", out)
        self.assertNotIn(SEEDED, out + err)

    def test_the_value_cannot_be_given_as_an_argument(self) -> None:
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("secrets", "add", "hosted-one", "--source", "encrypted", "--host", "localhost", "--value", SEEDED, "--yes")
        self.assertEqual(2, caught.exception.code)

    def test_a_key_needs_hosts_a_good_name_and_a_value_and_changes_nothing_otherwise(self) -> None:
        for args, value, words in ((("hosted-one", "--source", "encrypted", "--yes"), SEEDED, "at least one"),
                                   (("Bad Name", "--source", "encrypted", "--host", "localhost", "--yes"), SEEDED, "not allowed"),
                                   (("hosted-one", "--source", "encrypted", "--host", "https://localhost", "--yes"), SEEDED, "not a host name"),
                                   (("hosted-one", "--source", "encrypted", "--host", "localhost", "--yes"), "", "visible characters"),
                                   (("hosted-one", "--source", "encrypted", "--host", "localhost", "--expires", "soon", "--yes"), SEEDED, "YYYY-MM-DD")):
            code, out, err = self.run_cli("secrets", "add", *args, value=value)
            self.assertEqual(1, code, (args, out, err))
            self.assertIn(words, out + err)
            self.assertIn("Nothing was changed", out + err)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_without_a_terminal_and_without_yes_nothing_changes(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "hosted-one", "--source", "encrypted", "--host", "localhost", value=SEEDED)
        self.assertEqual(1, code)
        self.assertIn("Add --yes to confirm when not run in a terminal", out + err)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_a_systemd_key_is_read_only_by_the_running_controller(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "hosted-one", "--source", "systemd", "--host", "localhost", "--yes")
        self.assertEqual(1, code, out + err)
        self.assertIn("only the running controller is given those", out + err)
        self.assertIn("control socket", out + err)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))


class SettingsOptionTests(KeysCliWorld):
    def test_the_admin_entry_option_is_off_and_only_the_workstation_command_line_turns_it_on(self) -> None:
        self.assertEqual("off", self.store().current().values["keys.admin_entry"])
        code, out, err = self.cli("settings", "set", "keys.admin_entry", "on", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual("on", self.store().current().values["keys.admin_entry"])
        self.assertTrue(self.store().current().keys_admin_entry)
        code, out, err = self.cli("settings", "show", json_output=False)
        self.assertIn("Entering a key on the Admin page: on", out)
        code, out, err = self.cli("settings", "set", "keys.admin_entry", "maybe", "--yes")
        self.assertEqual(1, code)
        self.assertIn("either on or off", out + err)

    def test_the_key_store_setting_has_its_own_command_and_settings_set_and_import_refuse_it(self) -> None:
        code, out, err = self.cli("settings", "set", "keys.openbao", "x", "--yes")
        self.assertEqual(1, code)
        self.assertIn("forgecommand secrets store set", out + err)
        self.add_key("store-role", "role-id-1")
        self.add_key("store-secret", "secret-id-1")
        self.assertEqual(0, self.cli("secrets", "store", "set", "--address", "https://localhost:8200", "--role-id-key", "store-role", "--secret-id-key", "store-secret", "--yes")[0])
        path = os.path.join(self.temp.name, "settings.json")
        self.assertEqual(0, self.cli("settings", "export", path)[0])
        document = json.loads(pathlib.Path(path).read_text())
        document["settings"]["keys.openbao"] = None
        edited = os.path.join(self.temp.name, "edited.json")
        pathlib.Path(edited).write_text(json.dumps(document))
        code, out, err = self.cli("settings", "import", edited, "--yes")
        self.assertEqual(1, code)
        self.assertIn("own command", out + err)
        self.assertIsNotNone(self.store().current().keys_openbao)


class HostedConnectionTests(KeysCliWorld):
    def test_a_hosted_connection_needs_a_key_bound_to_its_host_whoever_sends_it(self) -> None:
        provider = self.provider()
        code, out, err = self.cli("models", "add", "hosted-a", "--kind", "hosted-api", "--api", provider.api, "--base-url", provider.base_url, "--model", "model-one", "--key", "no-key", "--yes")
        self.assertEqual(1, code)
        self.assertIn("does not exist", out + err)
        self.add_key("elsewhere", SEEDED_NEW, "other.example.test")
        code, out, err = self.cli("models", "add", "hosted-a", "--kind", "hosted-api", "--api", provider.api, "--base-url", provider.base_url, "--model", "model-one", "--key", "elsewhere", "--yes")
        self.assertEqual(1, code)
        self.assertIn("may be sent only to other.example.test", out + err)
        self.assertIn("forgecommand secrets rotate elsewhere --host localhost", out + err)
        self.assertEqual([], self.store().current().connections)

    def test_models_list_and_test_say_a_hosted_api_in_words_and_make_one_model_list_call(self) -> None:
        provider = self.provider(models=("model-one", "model-two"))
        self.add_key()
        self.cloud_on()
        self.add_connection(provider)
        code, out, err = self.cli("models", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        version = json.loads(self.cli("secrets", "show", "hosted-one")[1])["version"]
        self.assertIn(f"hosted-a (hosted-a): a hosted API (openai-chat) at localhost, model model-one, key `hosted-one` (version {version}); a cloud route", out)
        code, out, err = self.cli("models", "test", "hosted-a", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("found, and the key was accepted", out)
        self.assertIn("No prompt was sent", out)
        self.assertEqual(["GET"], [item["method"] for item in provider.requests])
        self.assertNotIn(SEEDED, out + err)
        provider.models = ("model-two",)
        code, out, err = self.cli("models", "test", "hosted-a", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("was not in the list the provider returned", out)

    def test_a_test_with_cloud_off_sends_nothing(self) -> None:
        provider = self.provider()
        self.add_key()
        self.add_connection(provider)
        code, out, err = self.cli("models", "test", "hosted-a", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("cloud connections are off", out)
        self.assertEqual([], provider.requests)


class RotateTests(KeysCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.provider_one = self.provider(models=("model-one",))
        self.add_key()
        self.cloud_on()
        self.add_connection(self.provider_one)
        self.provider_one.accepted = [SEEDED_NEW]

    def test_a_good_new_key_is_proved_for_every_connection_then_switched_and_the_old_one_retired_and_wiped(self) -> None:
        before = self.versions()
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--yes", value=SEEDED_NEW)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("ROTATED", ["hosted-a"]), (result["status"], result["proved"]))
        after = self.versions()
        self.assertEqual("RETIRED", [state for version, state in after if version == before[0][0]][0])
        self.assertEqual("CURRENT", [state for version, state in after if version == result["version"]][0])
        self.assertEqual(SEEDED_NEW, self.provider_one.sent_keys()[-1], "the new key was proved with the new value")
        self.assertEqual(["GET"], [item["method"] for item in self.provider_one.requests])        # one small call, no prompt
        with closing(sqlite3.connect(self.db.path)) as connection:
            wiped = connection.execute("SELECT ciphertext_hex,nonce_hex,tag_hex FROM api_key_versions WHERE version_id=?", (before[0][0],)).fetchone()
        self.assertEqual((None, None, None), wiped)
        self.assertNotIn(SEEDED_NEW, out + err)
        code, out, err = self.run_cli("secrets", "show", "hosted-one", json_output=False)
        self.assertIn("retired", out)
        self.assertIn("typed at the workstation", out)

    def test_a_new_key_the_provider_refuses_changes_nothing_and_the_error_names_the_connection(self) -> None:
        self.provider_one.accepted = []
        before = self.versions()
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--yes", value="sk-not-accepted-by-anyone", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("was not switched in, because it failed its check", out)
        self.assertIn("the connection `hosted-a`: the provider refused the new key", out)
        self.assertIn("Nothing changed: the old key is still the one in use", out)
        self.assertIn("forgecommand secrets rotate hosted-one", out)
        self.assertNotIn("sk-not-accepted-by-anyone", out + err)
        after = self.versions()
        self.assertEqual(before, [item for item in after if item[1] != "DISCARDED"])
        self.assertEqual(["DISCARDED"], [state for _version, state in after if state == "DISCARDED"], "the pending version was discarded")
        with closing(sqlite3.connect(self.db.path)) as connection:
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM api_key_versions WHERE state='DISCARDED' AND ciphertext_hex IS NOT NULL").fetchone()[0], "its ciphertext was wiped")
        info = self.db.query("SELECT current_version,refused_version FROM api_keys WHERE name='hosted-one'")[0]
        self.assertEqual((before[0][0], None), (info["current_version"], info["refused_version"]), "the key in use is not marked refused by a failed proof of a pending value")

    def test_a_proof_that_cannot_be_made_because_cloud_is_off_changes_nothing(self) -> None:
        self.cli("settings", "set", "cloud.connections", "off", "--yes")
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--yes", value=SEEDED_NEW, json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("cloud connections are off", out)
        self.assertEqual("CURRENT", self.versions()[0][1])
        self.assertEqual(1, len(self.versions()) - len([item for item in self.versions() if item[1] == "DISCARDED"]))

    def test_changing_the_hosts_needs_the_value_entered_again(self) -> None:
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--host", "localhost", "--host", "second.example.test", "--yes", value="", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("the value must be entered again", out)
        self.assertIn("forgecommand secrets rotate hosted-one --host localhost --host second.example.test", out)
        self.assertEqual(["localhost"], json.loads(self.cli("secrets", "show", "hosted-one")[1])["hosts"])
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--host", "localhost", "--host", "second.example.test", "--yes", value=SEEDED_NEW)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual((True, ["localhost", "second.example.test"]), (result["hosts_changed"], result["hosts"]))

    def test_a_hosts_change_that_would_leave_a_connection_outside_its_hosts_is_refused(self) -> None:
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--host", "second.example.test", "--yes", value=SEEDED_NEW, json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("The connection `hosted-a` is at localhost", out)
        self.assertEqual(["localhost"], json.loads(self.cli("secrets", "show", "hosted-one")[1])["hosts"])

    def test_a_key_a_connection_uses_cannot_be_removed_until_it_is_free(self) -> None:
        code, out, err = self.cli("secrets", "remove", "hosted-one", "--yes", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("is used by the connection `hosted-a`, so it was not removed", out)
        self.assertIn("Nothing was changed", out)
        self.assertEqual(1, len(self.db.query("SELECT * FROM api_keys")))
        code, out, err = self.cli("models", "remove", "hosted-a", "--yes")
        self.assertEqual(0, code, out + err)
        code, out, err = self.cli("secrets", "remove", "hosted-one", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))
        self.assertEqual([], self.db.query("SELECT * FROM api_key_versions"))

    def test_secrets_test_clears_a_refusal_when_the_provider_accepts_the_key_again_and_marks_it_when_it_does_not(self) -> None:
        self.provider_one.queue = [(401, {})]
        code, out, err = self.cli("secrets", "test", "hosted-one", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("the provider refused the new key", out)
        self.assertIsNotNone(self.db.query("SELECT refused_version FROM api_keys")[0][0])
        code, out, err = self.cli("secrets", "list", json_output=False)
        self.assertIn("the provider refused the stored key `hosted-one`", out)
        self.assertIn("forgecommand secrets rotate hosted-one", out)
        code, out, err = self.cli("secrets", "test", "hosted-one", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("no longer marked refused", out)
        self.assertIsNone(self.db.query("SELECT refused_version FROM api_keys")[0][0])

    def test_a_status_item_warns_fourteen_days_before_a_stated_expiry_and_after_it(self) -> None:
        from datetime import UTC, datetime, timedelta
        today = datetime.now(UTC).date()
        for days, state in ((30, "ok"), (14, "expiring"), (1, "expiring"), (-1, "expired")):
            code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--expires", (today + timedelta(days=days)).isoformat(), "--yes", value=SEEDED_NEW if days == 30 else SEEDED_NEW + str(days))
            self.provider_one.accepted = [SEEDED_NEW, *(SEEDED_NEW + str(item) for item in (14, 1, -1))]
            self.assertEqual(0, code, (days, out, err))
            shown = json.loads(self.cli("secrets", "show", "hosted-one")[1])
            self.assertEqual(state, shown["status"], days)
            if state != "ok":
                self.assertEqual("forgecommand secrets rotate hosted-one", shown["fix"])
                self.assertIn("stated expiry", shown["status_words"])


class LongRefusalTests(KeysCliWorld):
    def test_a_long_stored_key_error_keeps_its_next_part_and_ends_at_a_whole_word(self) -> None:
        from forgecommand.key_store import KeyStore
        front = " ".join(["the quarry gate stayed shut because the ledger keeper said wait"] * 30)
        with patch.object(KeyStore, "require", side_effect=StoredKeyError(f"{front}. Next: open the gate log and try again")):
            code, out, err = self.run_cli("secrets", "test", "hosted-one")
        self.assertNotEqual(0, code, out + err)
        message = json.loads(out)["error"]["message"]
        self.assertLessEqual(len(message), 1000)
        self.assertTrue(message.endswith(" ... Next: open the gate log and try again"), message[-80:])


    def test_a_long_controller_answer_keeps_its_next_part_and_ends_at_a_whole_word(self) -> None:
        import http.client

        class Answer:
            status = 409

            def read(self) -> bytes:
                front = " ".join(["the quarry gate stayed shut because the ledger keeper said wait"] * 30)
                return json.dumps({"message": f"{front}. Next: open the gate log and try again"}).encode("utf-8")
        self.add_key()
        with patch("forgecommand.key_cli._needs_controller", return_value=True), patch("forgecommand.service.read_control_socket_record", return_value="/nowhere/example.sock"), \
                patch.object(http.client.HTTPConnection, "request"), patch.object(http.client.HTTPConnection, "getresponse", return_value=Answer()):
            code, out, err = self.run_cli("secrets", "test", "hosted-one")
        self.assertNotEqual(0, code, out + err)
        message = json.loads(out)["error"]["message"]
        self.assertLessEqual(len(message), 1000)
        self.assertTrue(message.endswith(" ... Next: open the gate log and try again"), message[-80:])

    def test_a_long_settings_error_keeps_its_next_part_and_ends_at_a_whole_word(self) -> None:
        from forgecommand.settings_store import SettingsError, SettingsStore
        front = " ".join(["the quarry gate stayed shut because the ledger keeper said wait"] * 30)
        self.add_key("store-role", "role-id-1")
        self.add_key("store-secret", "secret-id-1")
        with patch.object(SettingsStore, "plan", side_effect=SettingsError(f"{front}. Next: open the gate log and try again")):
            code, out, err = self.run_cli("secrets", "store", "set", "--address", "https://localhost:8200", "--role-id-key", "store-role", "--secret-id-key", "store-secret", "--yes")
        self.assertNotEqual(0, code, out + err)
        message = json.loads(out)["error"]["message"]
        self.assertLessEqual(len(message), 1000)
        self.assertTrue(message.endswith(" ... Next: open the gate log and try again"), message[-80:])


class StoreCommandTests(KeysCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.bao = FakeOpenBao()
        self.addCleanup(self.bao.stop)
        self.bao.put("secret", "forgecommand/hosted-one", value=SEEDED)
        openbao.forget_all()
        openbao._CONTEXT["context"] = self.bao.client_context()
        self.addCleanup(openbao._CONTEXT.clear)
        self.addCleanup(openbao.forget_all)

    def set_up_store(self) -> None:
        self.add_key("store-role", ROLE_ID)
        self.add_key("store-secret", SECRET_ID)
        code, out, err = self.cli("secrets", "store", "set", "--address", self.bao.root, "--role-id-key", "store-role", "--secret-id-key", "store-secret", "--yes")
        self.assertEqual(0, code, out + err)

    def test_the_store_is_off_until_set_and_its_login_keys_must_exist_and_be_bound_to_its_host(self) -> None:
        code, out, err = self.cli("secrets", "store", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("No key store is set up", out)
        code, out, err = self.cli("secrets", "store", "set", "--address", self.bao.root, "--role-id-key", "store-role", "--secret-id-key", "store-secret", "--yes")
        self.assertEqual(1, code)
        self.assertIn("does not exist", out + err)
        self.add_key("store-role", ROLE_ID, "other.example.test")
        self.add_key("store-secret", SECRET_ID)
        code, out, err = self.cli("secrets", "store", "set", "--address", self.bao.root, "--role-id-key", "store-role", "--secret-id-key", "store-secret", "--yes")
        self.assertEqual(1, code)
        self.assertIn("bound to other.example.test, not to the key store's host localhost", out + err)

    def test_a_key_kept_in_the_store_is_added_read_and_rotated_through_the_commands(self) -> None:
        self.set_up_store()
        code, out, err = self.cli("secrets", "store", "test", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("accepted the controller's AppRole login", out)
        code, out, err = self.run_cli("secrets", "add", "hosted-one", "--source", "openbao", "--mount", "secret", "--path", "forgecommand/hosted-one", "--field", "value", "--host", "localhost", "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual("kv1", json.loads(out)["version"])
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--enter-value", "--yes", value=SEEDED_NEW)
        self.assertEqual(0, code, out + err)
        self.assertEqual(("ROTATED", "kv2"), (json.loads(out)["status"], json.loads(out)["version"]))
        self.assertEqual({"value": SEEDED_NEW}, self.bao.kv[("secret", "forgecommand/hosted-one")][1])
        code, out, err = self.cli("secrets", "store", "clear", "--yes")
        self.assertEqual(1, code, "a store a key is read from is not removed")
        self.assertIn("are read from the key store", out + err)

    def test_the_login_keys_cannot_be_removed_while_the_store_uses_them(self) -> None:
        self.set_up_store()
        code, out, err = self.cli("secrets", "remove", "store-role", "--yes", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("the key store setting", out)

    def test_rotating_a_login_key_is_proved_with_a_login_and_a_wrong_one_changes_nothing(self) -> None:
        self.set_up_store()
        code, out, err = self.run_cli("secrets", "rotate", "store-secret", "--yes", value="not-the-secret-id", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("the key store setting: the key store did not accept the login with the new value", out)
        code, out, err = self.run_cli("secrets", "rotate", "store-secret", "--yes", value=SECRET_ID)
        self.assertEqual(0, code, out + err)


if __name__ == "__main__":
    unittest.main()
