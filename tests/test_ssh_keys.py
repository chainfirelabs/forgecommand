"""Stage 18c (D-040): a stored key has a purpose - an `api` key goes to a provider's host, an `ssh` key signs in to a machine - and each refuses the other's use; an SSH key must be an unencrypted
Ed25519 key; its rotation is proved by one connect and hello for each machine that uses it (against a real OpenSSH server); and it cannot be removed while a machine uses it."""
from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from forgecommand.key_rules import KeyInvalid, checked_hosts, ssh_key_body
from forgecommand.key_service import KeyService
from forgecommand.key_store import KeyUnavailable, RotationFailed, StoredKeyError
from tests.ssh_e2e import KEY_NAME, MACHINE, SshWorld, setUpModule  # noqa: F401
from tests.ssh_world import SSH_KEYGEN, generate_key, private_key_body


class PurposeTests(SshWorld):
    def service_for_keys(self, **seams) -> KeyService:
        return KeyService(self.controller.db, state_dir=Path(self.controller.settings.database).parent, **seams)

    def test_an_ssh_key_takes_the_key_file_with_or_without_its_lines_and_stores_only_the_body(self) -> None:
        text = (self.ssh_dir / "user_key").read_text()
        keys = self.service_for_keys()
        shown = keys.add("pem-key", source="encrypted", hosts=["ssh.example.test"], value=text, actor="admin", entered_via="command-line", presence="workstation", purpose="ssh")
        self.assertEqual(("ssh", "ADDED"), (shown["purpose"], shown["status"]))
        resolved = keys.store.resolve("pem-key", host="ssh.example.test", purpose="ssh").value.reveal()
        self.assertEqual(private_key_body(self.ssh_dir / "user_key"), resolved, "the stored form is the one-line base64 body")
        self.assertNotIn("BEGIN", resolved)
        self.assertNotIn(resolved, json.dumps(shown))
        keys.add("body-key", source="encrypted", hosts=["ssh2.example.test"], value=resolved, actor="admin", entered_via="command-line", presence="workstation", purpose="ssh")

    def test_only_an_unencrypted_ed25519_key_is_stored(self) -> None:
        keys = self.service_for_keys()
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "a passphrase", "-f", str(self.ssh_dir / "locked")], check=True)
        subprocess.run([SSH_KEYGEN, "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(self.ssh_dir / "rsa")], check=True)
        for label, value in (("passphrase", (self.ssh_dir / "locked").read_text()), ("rsa", (self.ssh_dir / "rsa").read_text()), ("a public key", (self.ssh_dir / "user_key.pub").read_text()),
                             ("words", "this is not a key"), ("empty", "")):
            with self.assertRaises(KeyInvalid, msg=label) as caught:
                keys.add(f"bad-{label.split()[0]}", source="encrypted", hosts=["ssh.example.test"], value=value, actor="admin", entered_via="command-line", presence="workstation", purpose="ssh")
            self.assertNotIn("PRIVATE", str(caught.exception))
        self.assertEqual([], keys.store.all())

    def test_an_address_may_be_the_host_of_an_ssh_key_but_not_of_an_api_key(self) -> None:
        self.assertEqual(["127.0.0.1", "ssh.example.test"], checked_hosts(["127.0.0.1", "SSH.example.test"], "ssh"))
        with self.assertRaises(KeyInvalid):
            checked_hosts(["127.0.0.1"], "api")
        with self.assertRaises(KeyInvalid):
            checked_hosts(["127.0.0.1"])

    def test_the_two_purposes_never_cross(self) -> None:
        keys = self.service_for_keys()
        keys.add("provider-key", source="encrypted", hosts=["api.example.test"], value="sk-example-value-123", actor="admin", entered_via="command-line", presence="workstation")
        keys.add("machine-key", source="encrypted", hosts=["ssh.example.test"], value=(self.ssh_dir / "user_key").read_text(), actor="admin", entered_via="command-line", presence="workstation", purpose="ssh")
        store = keys.store
        self.assertEqual("api", store.get("provider-key").purpose)
        for name, host, wrong in (("provider-key", "api.example.test", "ssh"), ("machine-key", "ssh.example.test", "api")):
            with self.assertRaises(KeyUnavailable) as caught:
                store.resolve(name, host=host, purpose=wrong)
            self.assertEqual("KEY_PURPOSE", caught.exception.code)
            self.assertEqual("KEY_PURPOSE", store.refusal_for_use(name, host, wrong)[0])
        with self.assertRaises(KeyUnavailable):
            store.resolve("machine-key", host="ssh.example.test")           # (the default is the API use that every provider call makes)
        self.assertIsNone(store.refusal_for_use("machine-key", "ssh.example.test", "ssh"))
        self.assertIsNone(store.refusal_for_use("provider-key", "api.example.test"))
        with self.assertRaises(KeyInvalid):
            keys.add("odd-key", source="encrypted", hosts=["x.example.test"], value="x", actor="admin", entered_via="command-line", presence="workstation", purpose="mail")

    def test_the_purpose_is_shown_and_an_ssh_key_is_listed_with_the_machine_that_uses_it(self) -> None:
        self.add_machine()
        keys = self.service_for_keys()
        shown = keys.show(KEY_NAME)
        self.assertEqual("ssh", shown["purpose"])
        self.assertEqual([f"the SSH machine `{MACHINE}`"], shown["users"])
        overview = keys.overview()
        self.assertEqual(["ssh"], [item["purpose"] for item in overview["keys"]])
        from forgecommand.render import render
        text = render(("secrets", "list"), json.loads(json.dumps(overview, default=str)))
        self.assertIn("an SSH key (signs in to a machine; never an API key)", text)
        self.assertNotIn(private_key_body(self.ssh_dir / "user_key"), text)

    def test_a_key_a_machine_uses_cannot_be_removed(self) -> None:
        self.add_machine()
        with self.assertRaises(StoredKeyError) as caught:
            self.service_for_keys().remove(KEY_NAME, actor="admin")
        self.assertIn(f"the SSH machine `{MACHINE}`", str(caught.exception))
        self.assertIsNotNone(self.service_for_keys().store.get(KEY_NAME))


class RotationTests(SshWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_machine()
        self.new_public = generate_key(self.ssh_dir / "new_key", "new")

    def key_service(self) -> KeyService:
        return KeyService(self.controller.db, state_dir=Path(self.controller.settings.database).parent)

    def authorize_new_key(self) -> None:
        authorized = self.ssh_dir / "authorized_keys"
        authorized.write_text(authorized.read_text() + f'restrict,command="{self.sshd.forced_command}",from="127.0.0.1" {self.new_public}\n')

    def test_a_new_key_is_proved_by_one_connect_and_hello_per_machine_and_only_then_switched_in(self) -> None:
        self.authorize_new_key()
        keys = self.key_service()
        before = keys.store.get(KEY_NAME).current_version
        done = keys.rotate(KEY_NAME, value=(self.ssh_dir / "new_key").read_text(), actor="admin", entered_via="command-line", presence="workstation")
        self.assertEqual(("ROTATED", [f"SSH machine {MACHINE}"]), (done["status"], done["proved"]))
        after = keys.store.get(KEY_NAME)
        self.assertNotEqual(before, after.current_version)
        resolved = keys.store.resolve(KEY_NAME, host="127.0.0.1", purpose="ssh").value.reveal()
        self.assertEqual(private_key_body(self.ssh_dir / "new_key"), resolved)

    def test_a_new_key_the_machine_does_not_accept_changes_nothing_and_says_why(self) -> None:
        keys = self.key_service()                                    # (the new key is not in the machine's authorized_keys)
        before = keys.store.get(KEY_NAME).current_version
        with self.assertRaises(RotationFailed) as caught:
            keys.rotate(KEY_NAME, value=(self.ssh_dir / "new_key").read_text(), actor="admin", entered_via="command-line", presence="workstation")
        words = str(caught.exception)
        self.assertIn(f"the SSH machine `{MACHINE}`", words)
        self.assertIn("did not accept the key", words)
        self.assertIn("Nothing changed: the old key is still the one in use", words)
        self.assertEqual(before, keys.store.get(KEY_NAME).current_version)
        self.assertEqual(private_key_body(self.ssh_dir / "user_key"), keys.store.resolve(KEY_NAME, host="127.0.0.1", purpose="ssh").value.reveal())

    def test_the_hosts_of_a_key_cannot_move_away_from_a_machine_that_uses_it(self) -> None:
        with self.assertRaises(KeyInvalid) as caught:
            self.key_service().rotate(KEY_NAME, value=(self.ssh_dir / "new_key").read_text(), hosts=["elsewhere.example.test"], actor="admin", entered_via="command-line", presence="workstation")
        self.assertIn(f"The SSH machine `{MACHINE}` is reached at 127.0.0.1", str(caught.exception))

    def test_the_test_command_connects_with_the_current_key_for_each_machine(self) -> None:
        report = self.key_service().test(KEY_NAME, actor="admin")
        self.assertTrue(report["ok"], report)
        self.assertEqual([f"SSH machine {MACHINE}"], [item["connection"] for item in report["connections"]])
        self.assertIn("worker said hello", report["connections"][0]["words"])

    def test_a_proof_seam_can_stand_in_for_the_connection(self) -> None:
        asked: list[str] = []
        keys = KeyService(self.controller.db, state_dir=Path(self.controller.settings.database).parent, ssh_prover=lambda machine, secret: asked.append(machine))
        keys.rotate(KEY_NAME, value=(self.ssh_dir / "new_key").read_text(), actor="admin", entered_via="command-line", presence="workstation")
        self.assertEqual([MACHINE], asked)


if __name__ == "__main__":
    unittest.main()
