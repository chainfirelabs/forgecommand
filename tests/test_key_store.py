"""Stage 17b.2 (D-027, D-038, D-040): stored keys and their three sources.

* ``systemd``: the value is read fresh from a fake credentials directory, only from a private regular file, and its version id is a keyed fingerprint.
* ``encrypted``: each version is sealed under the controller key with labels of its own and a tag that binds it to the key's name and version; a changed byte, another key's row, another
  version's row, a replaced or missing controller key all fail closed; retiring a version wipes its ciphertext.
* ``openbao``: a fake AppRole + KV version 2 server over TLS with a test certificate authority - login, renewal before expiry, a new login when renewal is refused or the token was
  revoked, reading a pinned version, writing a new one when the policy allows it.
* A key is bound to hosts; a host outside them is refused before the value is read.
* A value is never printed, formatted or pickled by accident.
"""
from __future__ import annotations

import json
import os
import pickle
import shutil
import sqlite3
import unittest
from contextlib import closing

from forgecommand import credentials as cred
from forgecommand import openbao
from forgecommand.key_store import KeyInvalid, KeyUnavailable, Secret, StoredKeyError, checked_hosts, checked_value, fingerprint
from tests import fast_fixtures
from tests.keys_world import ROLE_ID, SECRET_ID, SEEDED, SEEDED_NEW, FakeOpenBao, KeyWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


HOSTS = ["api.example.test"]


class SecretWrapperTests(unittest.TestCase):
    def test_a_secret_cannot_be_printed_formatted_logged_pickled_or_changed(self) -> None:
        secret = Secret(SEEDED)
        self.assertEqual(SEEDED, secret.reveal())
        for text in (repr(secret), str(secret), f"{secret}", f"{secret!r}", "%s" % secret, format(secret, ">40")):
            self.assertNotIn(SEEDED, text)
        with self.assertRaises(TypeError):
            pickle.dumps(secret)
        with self.assertRaises(AttributeError):
            secret._value = "other"       # type: ignore[misc]
        self.assertNotIn(SEEDED, json.dumps({"x": str(secret)}))

    def test_names_hosts_and_values_are_checked_in_plain_words(self) -> None:
        self.assertEqual(["a.example.test", "b.example.test"], checked_hosts(["B.example.test", "a.example.test", "a.example.test"]))
        for bad in ([], ["https://a.example.test"], ["a.example.test:443"], ["*.example.test"], ["10.0.0.1"], ["a b"], ["x"] * 9 and [f"h{i}.example.test" for i in range(9)]):
            with self.subTest(bad=bad), self.assertRaises(KeyInvalid) as caught:
                checked_hosts(bad)
            self.assertIn("Nothing was changed", str(caught.exception))
        self.assertEqual("abc", checked_value("abc\n"))
        self.assertEqual("abc", checked_value("abc\r\n"))
        for bad in ("", "\n", "a b", "a\x00b", "é", "x" * 4097, None):
            with self.subTest(bad=bad), self.assertRaises(KeyInvalid):
                checked_value(bad)


class SystemdSourceTests(KeyWorld):
    def test_the_value_is_read_fresh_from_the_credentials_directory_and_the_version_is_a_fingerprint(self) -> None:
        self.credential("hosted-one", SEEDED)
        store = self.keystore()
        info = store.add("hosted-one", source="systemd", hosts=HOSTS, actor="alex", entered_via="source", presence="workstation")
        first = store.resolve("hosted-one")
        self.assertEqual(SEEDED, first.value.reveal())
        self.assertEqual(info.current_version, first.version_id)
        self.assertTrue(first.version_id.startswith("f") and SEEDED not in first.version_id)
        self.credential("hosted-one", SEEDED_NEW)                      # replaced and read again at once: nothing is cached
        second = store.resolve("hosted-one")
        self.assertEqual(SEEDED_NEW, second.value.reveal())
        self.assertNotEqual(first.version_id, second.version_id)
        self.assertEqual(second.version_id, fingerprint(cred.ControllerKey(self.state).load(), "hosted-one", SEEDED_NEW))

    def test_the_controller_cannot_write_a_systemd_credential(self) -> None:
        with self.assertRaises(KeyInvalid) as caught:
            self.keystore().add("hosted-one", source="systemd", hosts=HOSTS, value=SEEDED, actor="alex", entered_via="command-line", presence="workstation")
        self.assertIn("cannot write a service credential", str(caught.exception))

    def test_a_missing_credential_directory_file_link_or_open_file_is_refused_with_the_fix(self) -> None:
        store = self.keystore(environ={})
        with self.assertRaises(KeyUnavailable) as caught:
            store.add("hosted-one", source="systemd", hosts=HOSTS, actor="alex", entered_via="source", presence="workstation")
        self.assertIn("was given none", str(caught.exception))
        self.assertIn("LoadCredential=forgecommand-key-hosted-one", str(caught.exception))
        store = self.keystore()
        with self.assertRaises(KeyUnavailable) as caught:
            store.add("hosted-one", source="systemd", hosts=HOSTS, actor="alex", entered_via="source", presence="workstation")
        self.assertIn("is missing", str(caught.exception))
        self.credential("hosted-one", SEEDED)
        store.add("hosted-one", source="systemd", hosts=HOSTS, actor="alex", entered_via="source", presence="workstation")
        path = self.credentials / "forgecommand-key-hosted-one"
        os.chmod(path, 0o644)                                            # readable by everyone: not a private credential
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("hosted-one")
        self.assertIn("nobody else can read", str(caught.exception))
        os.chmod(path, 0o400)
        path.unlink()
        os.symlink(self.credentials / "elsewhere", path)                 # a link is never followed
        with self.assertRaises(KeyUnavailable):
            store.resolve("hosted-one")
        path.unlink()
        path.write_text("x" * 5000 + "\n")
        os.chmod(path, 0o400)
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("hosted-one")
        self.assertIn("at most 4 KiB", str(caught.exception))
        for text in ("\n", "two words\n"):
            path.chmod(0o600)
            path.write_text(text)
            os.chmod(path, 0o400)
            with self.assertRaises(KeyUnavailable):
                store.resolve("hosted-one")

    def test_a_host_outside_the_keys_hosts_is_refused_before_the_value_is_read(self) -> None:
        self.credential("hosted-one", SEEDED)
        store = self.keystore()
        store.add("hosted-one", source="systemd", hosts=HOSTS, actor="alex", entered_via="source", presence="workstation")
        self.assertTrue(store.resolve("hosted-one", host="api.example.test").value)
        self.credentials.joinpath("forgecommand-key-hosted-one").unlink()    # (if the value were read first the error would be about the file)
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("hosted-one", host="other.example.test")
        self.assertEqual("HOST_NOT_ALLOWED", caught.exception.code)
        self.assertIn("forgecommand secrets rotate hosted-one --host other.example.test", str(caught.exception))
        self.assertNotIn(SEEDED, str(caught.exception))


class EncryptedSourceTests(KeyWorld):
    def add(self, name: str = "hosted-one", value: str = SEEDED) -> None:
        self.keystore().add(name, source="encrypted", hosts=HOSTS, value=value, actor="alex", entered_via="command-line", presence="workstation")

    def rows(self) -> list[sqlite3.Row]:
        with closing(sqlite3.connect(self.state / "controller.sqlite3")) as connection:
            connection.row_factory = sqlite3.Row
            return list(connection.execute("SELECT * FROM api_key_versions ORDER BY row_id"))

    def test_the_value_round_trips_and_is_ciphertext_in_the_database(self) -> None:
        self.add()
        resolved = self.keystore().resolve("hosted-one", host="api.example.test")
        self.assertEqual(SEEDED, resolved.value.reveal())
        (row,) = self.rows()
        self.assertEqual(resolved.version_id, row["version_id"])
        self.assertNotIn(SEEDED, json.dumps({key: row[key] for key in row.keys()}))
        self.assertEqual(1, row["enc_version"])
        self.assertEqual("CURRENT", row["state"])
        raw = (self.state / "controller.sqlite3").read_bytes()
        self.assertNotIn(SEEDED.encode(), raw)

    def test_a_changed_byte_fails_closed(self) -> None:
        self.add()
        for column in ("ciphertext_hex", "tag_hex", "nonce_hex"):
            with self.subTest(column=column):
                with closing(sqlite3.connect(self.state / "controller.sqlite3")) as connection:
                    before = connection.execute(f"SELECT {column} FROM api_key_versions").fetchone()[0]
                    flipped = ("0" if before[0] != "0" else "1") + before[1:]
                    connection.execute(f"UPDATE api_key_versions SET {column}=?", (flipped,))
                    connection.commit()
                with self.assertRaises(KeyUnavailable) as caught:
                    self.keystore().resolve("hosted-one")
                self.assertIn("does not match this controller's key", str(caught.exception))
                self.assertNotIn(SEEDED, str(caught.exception))
                with closing(sqlite3.connect(self.state / "controller.sqlite3")) as connection:
                    connection.execute(f"UPDATE api_key_versions SET {column}=?", (before,))
                    connection.commit()
        self.assertEqual(SEEDED, self.keystore().resolve("hosted-one").value.reveal())

    def test_a_row_moved_to_another_key_or_version_fails_closed(self) -> None:
        self.add("hosted-one")
        self.add("hosted-two", SEEDED_NEW)
        with closing(sqlite3.connect(self.state / "controller.sqlite3")) as connection:
            one = connection.execute("SELECT nonce_hex,ciphertext_hex,tag_hex FROM api_key_versions WHERE name='hosted-one'").fetchone()
            connection.execute("UPDATE api_key_versions SET nonce_hex=?,ciphertext_hex=?,tag_hex=? WHERE name='hosted-two'", one)      # one's sealed value under two's name
            connection.commit()
        with self.assertRaises(KeyUnavailable) as caught:
            self.keystore().resolve("hosted-two")
        self.assertEqual("KEY_MISMATCH", caught.exception.code)
        with closing(sqlite3.connect(self.state / "controller.sqlite3")) as connection:
            connection.execute("UPDATE api_key_versions SET version_id='e000000000000' WHERE name='hosted-one'")      # the same bytes under another version id
            connection.execute("UPDATE api_keys SET current_version='e000000000000' WHERE name='hosted-one'")
            connection.commit()
        with self.assertRaises(KeyUnavailable) as caught:
            self.keystore().resolve("hosted-one")
        self.assertEqual("KEY_MISMATCH", caught.exception.code)

    def test_a_missing_or_replaced_controller_key_fails_closed_and_says_to_enter_the_key_again(self) -> None:
        self.add()
        key_file = self.state / cred.KEY_FILE_NAME
        saved = key_file.read_bytes()
        key_file.unlink()
        with self.assertRaises(KeyUnavailable) as caught:
            self.keystore().resolve("hosted-one")
        self.assertEqual("CONTROLLER_KEY", caught.exception.code)
        self.assertIn("forgecommand secrets rotate hosted-one", str(caught.exception))
        self.assertFalse(key_file.exists(), "reading never creates a controller key")
        key_file.write_bytes(b"0" * 64 + b"\n")                           # a different key
        os.chmod(key_file, 0o600)
        with self.assertRaises(KeyUnavailable) as caught:
            self.keystore().resolve("hosted-one")
        self.assertEqual("KEY_MISMATCH", caught.exception.code)
        key_file.write_bytes(saved)
        os.chmod(key_file, 0o600)
        self.assertEqual(SEEDED, self.keystore().resolve("hosted-one").value.reveal())
        os.chmod(key_file, 0o644)                                         # a key file others can read is not trusted
        with self.assertRaises(KeyUnavailable):
            self.keystore().resolve("hosted-one")

    def test_a_database_restored_on_another_machine_cannot_decrypt_and_status_says_to_enter_the_key_again(self) -> None:
        from forgecommand.key_service import KeyService
        self.add()
        other = self.state.parent / "other-machine"
        other.mkdir(mode=0o700)
        shutil.copy(self.state / "controller.sqlite3", other / "controller.sqlite3")      # (the controller key file is never in a backup)
        from forgecommand.database import Database
        service = KeyService(Database(other / "controller.sqlite3"), state_dir=other, clock=self.clock)
        shown = service.overview()["keys"][0]
        self.assertEqual("needs_entry", shown["status"])
        self.assertIn("must be entered again here", shown["status_words"])
        self.assertEqual("forgecommand secrets rotate hosted-one", shown["fix"])

    def test_rotation_switches_the_version_retires_the_old_one_and_wipes_its_ciphertext(self) -> None:
        self.add()
        store = self.keystore()
        old = store.require("hosted-one").current_version
        _info, pending, new_hosts = store.begin_rotation("hosted-one", value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")
        self.assertIsNone(new_hosts)
        self.assertEqual(old, store.resolve("hosted-one").version_id, "a pending version is not used")
        self.assertEqual(SEEDED_NEW, store.resolve_pending("hosted-one").value.reveal())
        done = store.commit_rotation("hosted-one", pending, hosts=None, actor="alex")
        self.assertEqual(pending, done.current_version)
        self.assertEqual(SEEDED_NEW, store.resolve("hosted-one").value.reveal())
        states = {row["version_id"]: row for row in self.rows()}
        self.assertEqual("RETIRED", states[old]["state"])
        self.assertIsNone(states[old]["ciphertext_hex"])
        self.assertIsNone(states[old]["nonce_hex"])
        self.assertIsNotNone(states[old]["retired_at"])                    # the metadata is kept
        self.assertEqual("CURRENT", states[pending]["state"])
        self.assertNotIn(SEEDED.encode(), (self.state / "controller.sqlite3").read_bytes())

    def test_a_discarded_pending_version_is_wiped_and_nothing_else_changes(self) -> None:
        self.add()
        store = self.keystore()
        before = store.require("hosted-one").current_version
        _info, pending, _hosts = store.begin_rotation("hosted-one", value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")
        store.discard_pending("hosted-one", pending, actor="alex", why="test")
        self.assertEqual(before, store.require("hosted-one").current_version)
        self.assertIsNone(store.require("hosted-one").pending_version)
        discarded = [row for row in self.rows() if row["version_id"] == pending][0]
        self.assertEqual("DISCARDED", discarded["state"])
        self.assertIsNone(discarded["ciphertext_hex"])
        self.assertEqual(SEEDED, store.resolve("hosted-one").value.reveal())

    def test_changing_the_hosts_needs_the_value_again(self) -> None:
        self.add()
        store = self.keystore()
        with self.assertRaises(KeyInvalid) as caught:
            store.begin_rotation("hosted-one", value=None, hosts=["new.example.test"], actor="alex", entered_via="command-line", presence="workstation")
        self.assertIn("rotate", str(caught.exception))
        self.assertEqual(HOSTS, list(store.require("hosted-one").hosts))
        _info, pending, new_hosts = store.begin_rotation("hosted-one", value=SEEDED_NEW, hosts=["new.example.test"], actor="alex", entered_via="command-line", presence="workstation")
        self.assertEqual(["new.example.test"], new_hosts)
        done = store.commit_rotation("hosted-one", pending, hosts=new_hosts, actor="alex")
        self.assertEqual(("new.example.test",), done.hosts)
        with self.assertRaises(KeyUnavailable):
            store.resolve("hosted-one", host="api.example.test")

    def test_an_existing_key_cannot_be_added_again_and_a_bad_value_is_not_stored(self) -> None:
        self.add()
        with self.assertRaises(KeyInvalid) as caught:
            self.add()
        self.assertIn("forgecommand secrets rotate hosted-one", str(caught.exception))
        with self.assertRaises(KeyInvalid):
            self.keystore().add("hosted-two", source="encrypted", hosts=HOSTS, value="two words", actor="alex", entered_via="command-line", presence="workstation")
        self.assertIsNone(self.keystore().get("hosted-two"))
        with self.assertRaises(KeyInvalid):
            self.keystore().add("hosted-two", source="encrypted", hosts=HOSTS, value=None, actor="alex", entered_via="command-line", presence="workstation")

    def test_remove_deletes_the_key_and_its_versions(self) -> None:
        self.add()
        self.keystore().remove("hosted-one", actor="alex")
        self.assertIsNone(self.keystore().get("hosted-one"))
        self.assertEqual([], self.rows())

    def test_the_audit_trail_names_the_key_and_the_version_and_never_the_value(self) -> None:
        self.add()
        store = self.keystore()
        _info, pending, _hosts = store.begin_rotation("hosted-one", value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")
        store.commit_rotation("hosted-one", pending, hosts=None, actor="alex")
        with closing(sqlite3.connect(self.state / "controller.sqlite3")) as connection:
            audit = json.dumps([list(row) for row in connection.execute("SELECT event_type,actor,reason,details_json FROM audit_events WHERE event_type LIKE 'API_KEY%'")])
        self.assertIn("API_KEY_ADDED", audit)
        self.assertIn("API_KEY_ROTATED", audit)
        self.assertIn(pending, audit)
        for value in (SEEDED, SEEDED_NEW):
            self.assertNotIn(value, audit)


class OpenBaoSourceTests(KeyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.bao = self.serve(FakeOpenBao(lease=100))
        self.bao.put("secret", "forgecommand/hosted-one", value=SEEDED)
        self.config = {"address": self.bao.root, "approle_mount": "approle", "role_id_key": "store-role", "secret_id_key": "store-secret"}
        self.local_now = [1000.0]
        self.client = openbao.BaoClient(self.config, credentials=lambda: (Secret(ROLE_ID), Secret(SECRET_ID)), context=self.bao.client_context(), clock=lambda: self.local_now[0])
        self.ref = {"mount": "secret", "path": "forgecommand/hosted-one", "field": "value"}

    def store(self) -> object:
        return self.keystore(bao=self.client, openbao=lambda: self.config)

    def add(self, **extra: object) -> None:
        self.store().add("hosted-one", source="openbao", hosts=["localhost"], source_ref=self.ref, actor="alex", entered_via="source", presence="workstation", **extra)   # type: ignore[attr-defined]

    def test_a_key_is_read_from_the_store_at_every_use_at_its_pinned_version(self) -> None:
        self.add()
        store = self.store()
        self.assertEqual("kv1", store.require("hosted-one").current_version)    # type: ignore[attr-defined]
        first = store.resolve("hosted-one", host="localhost")                    # type: ignore[attr-defined]
        self.assertEqual((SEEDED, "kv1", "openbao"), (first.value.reveal(), first.version_id, first.source))
        self.bao.put("secret", "forgecommand/hosted-one", value=SEEDED_NEW)      # a newer version in the store is not used until a rotation proves and switches to it
        self.assertEqual("kv1", store.resolve("hosted-one").version_id)          # type: ignore[attr-defined]
        reads = [item["path"] for item in self.bao.requests if "/data/" in item["path"]]
        self.assertTrue(all("version=" in path or path.endswith("hosted-one") for path in reads))

    def test_the_login_is_used_for_many_calls_renewed_before_it_runs_out_and_repeated_when_renewal_is_refused(self) -> None:
        self.add()
        store = self.store()
        logins = self.bao.logins
        for _ in range(3):
            store.resolve("hosted-one")                                           # type: ignore[attr-defined]
        self.assertEqual(logins, self.bao.logins, "the token is reused")
        self.local_now[0] += 80                                                   # past three quarters of a 100 second lease
        store.resolve("hosted-one")                                               # type: ignore[attr-defined]
        self.assertEqual(1, self.bao.renewals)
        self.assertEqual(logins, self.bao.logins, "renewed, not logged in again")
        self.local_now[0] += 160                                                  # the renewed lease ran out as well
        self.bao.allow_renew = False
        store.resolve("hosted-one")                                               # type: ignore[attr-defined]
        self.assertEqual(logins + 1, self.bao.logins, "when renewal is refused the controller logs in again")

    def test_a_revoked_token_means_one_new_login_and_the_call_is_repeated_once(self) -> None:
        self.add()
        store = self.store()
        logins = self.bao.logins
        self.bao.revoke_all()
        self.assertEqual(SEEDED, store.resolve("hosted-one").value.reveal())      # type: ignore[attr-defined]
        self.assertEqual(logins + 1, self.bao.logins)

    def test_a_refused_login_is_a_plain_error_that_names_what_to_replace(self) -> None:
        wrong = openbao.BaoClient(self.config, credentials=lambda: (Secret(ROLE_ID), Secret("not-the-secret-id")), context=self.bao.client_context())
        store = self.keystore(bao=wrong, openbao=lambda: self.config)
        with self.assertRaises(KeyUnavailable) as caught:
            store.add("hosted-one", source="openbao", hosts=["localhost"], source_ref=self.ref, actor="alex", entered_via="source", presence="workstation")
        self.assertEqual("STORE_LOGIN_REFUSED", caught.exception.code)
        self.assertIn("did not accept the controller's AppRole login", str(caught.exception))
        self.assertNotIn("not-the-secret-id", str(caught.exception))
        self.assertIsNone(self.keystore().get("hosted-one"))

    def test_the_token_is_never_written_to_disk(self) -> None:
        self.add()
        self.store().resolve("hosted-one")                                        # type: ignore[attr-defined]
        for path in self.state.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(b"hvs.token", data, str(path))
                self.assertNotIn(SEEDED.encode(), data, str(path))

    def test_a_rotation_writes_a_new_version_when_the_policy_allows_it_and_pins_it_only_after_the_proof(self) -> None:
        self.add()
        store = self.store()
        _info, pending, _hosts = store.begin_rotation("hosted-one", value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")   # type: ignore[attr-defined]
        self.assertEqual("kv2", pending)
        self.assertEqual("kv1", store.require("hosted-one").current_version)      # type: ignore[attr-defined]
        self.assertEqual(SEEDED_NEW, store.resolve_pending("hosted-one").value.reveal())   # type: ignore[attr-defined]
        done = store.commit_rotation("hosted-one", pending, hosts=None, actor="alex")      # type: ignore[attr-defined]
        self.assertEqual("kv2", done.current_version)
        self.assertEqual(SEEDED_NEW, store.resolve("hosted-one").value.reveal())  # type: ignore[attr-defined]
        self.assertEqual({"value": SEEDED_NEW}, self.bao.kv[("secret", "forgecommand/hosted-one")][1])

    def test_a_write_the_policy_forbids_is_a_plain_error_and_a_newer_version_put_there_by_a_person_is_used_instead(self) -> None:
        self.add()
        store = self.store()
        self.bao.allow_write = False
        with self.assertRaises(KeyUnavailable) as caught:
            store.begin_rotation("hosted-one", value=SEEDED_NEW, actor="alex", entered_via="command-line", presence="workstation")      # type: ignore[attr-defined]
        self.assertEqual("STORE_POLICY", caught.exception.code)
        self.assertIn("Put the new key in the store yourself", str(caught.exception))
        with self.assertRaises(KeyInvalid) as caught2:                            # nothing newer is there yet
            store.begin_rotation("hosted-one", value=None, actor="alex", entered_via="command-line", presence="workstation")           # type: ignore[attr-defined]
        self.assertIn("no newer version", str(caught2.exception))
        self.bao.put("secret", "forgecommand/hosted-one", value=SEEDED_NEW)       # the person put the new key there
        _info, pending, _hosts = store.begin_rotation("hosted-one", value=None, actor="alex", entered_via="command-line", presence="workstation")   # type: ignore[attr-defined]
        self.assertEqual("kv2", pending)
        self.assertEqual(SEEDED_NEW, store.resolve_pending("hosted-one").value.reveal())   # type: ignore[attr-defined]

    def test_the_store_is_reached_only_over_checked_tls_to_its_own_host(self) -> None:
        wrong = openbao.BaoClient(self.config, credentials=lambda: (Secret(ROLE_ID), Secret(SECRET_ID)), context=self.bao.wrong_authority_context())
        store = self.keystore(bao=wrong, openbao=lambda: self.config)
        with self.assertRaises(KeyUnavailable) as caught:
            store.add("hosted-one", source="openbao", hosts=["localhost"], source_ref=self.ref, actor="alex", entered_via="source", presence="workstation")
        self.assertEqual("STORE_CERTIFICATE", caught.exception.code)
        self.assertEqual(0, self.bao.logins)
        self.assertEqual([], self.bao.requests, "no request was made over an untrusted connection")

    def test_without_a_key_store_setting_an_openbao_key_is_refused_in_plain_words(self) -> None:
        with self.assertRaises(KeyUnavailable) as caught:
            self.keystore().add("hosted-one", source="openbao", hosts=["localhost"], source_ref=self.ref, actor="alex", entered_via="source", presence="workstation")
        self.assertEqual("STORE_NOT_SET", caught.exception.code)
        self.assertIn("forgecommand secrets store set", str(caught.exception))

    def test_the_secret_reference_is_checked(self) -> None:
        for bad in ({"mount": "secret", "path": "../x", "field": "value"}, {"mount": "se cret", "path": "a", "field": "value"}, {"mount": "secret", "path": "a?b=c", "field": "value"},
                    {"mount": "secret", "path": "a", "field": "v/alue"}, {"mount": "secret", "path": "a"}):
            with self.subTest(bad=bad), self.assertRaises(KeyInvalid):
                self.keystore().add("hosted-one", source="openbao", hosts=["localhost"], source_ref=bad, actor="alex", entered_via="source", presence="workstation")


class StoredKeyErrorsTests(KeyWorld):
    def test_every_refusal_is_a_stored_key_error_with_the_nothing_was_changed_sentence_where_it_applies(self) -> None:
        for call in (lambda: self.keystore().add("Bad Name", source="encrypted", hosts=HOSTS, value="x", actor="a", entered_via="command-line", presence="workstation"),
                     lambda: self.keystore().add("hosted-one", source="elsewhere", hosts=HOSTS, value="x", actor="a", entered_via="command-line", presence="workstation"),
                     lambda: self.keystore().add("hosted-one", source="encrypted", hosts=HOSTS, expires_on="soon", value="x", actor="a", entered_via="command-line", presence="workstation")):
            with self.assertRaises(StoredKeyError) as caught:
                call()
            self.assertIn("Nothing was changed", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
