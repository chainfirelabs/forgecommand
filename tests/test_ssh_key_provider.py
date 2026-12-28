"""Stage 18c repair (B-T1): an SSH key signs in to a machine and is never sent to a model provider - not by a hosted connection that names it, not by `secrets test`, not by a rotation
proof, and not by the hosted client itself, whoever supplies the value - and a cloud-off controller sends nothing either way."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import hosted_api
from forgecommand.key_rules import ssh_key_body
from forgecommand.key_service import KeyService
from forgecommand.key_store import Secret
from forgecommand.settings_store import SettingsStore
from tests import job_world
from tests.keys_world import ALLOW
from tests.ssh_world import SSH_KEYGEN
from tests.test_key_cli import KeysCliWorld, setUpModule  # noqa: F401


class SshKeyNeverReachesAProviderTests(KeysCliWorld):
    def setUp(self) -> None:
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "id"
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True, capture_output=True)
        self.private = path.read_text()
        self.body = ssh_key_body(self.private)
        code, out, err = self.run_cli("secrets", "add", "machine-key", "--source", "encrypted", "--host", "localhost", "--purpose", "ssh", "--yes", value=self.private)
        self.assertEqual(0, code, out + err)

    def keys_service(self, provider) -> KeyService:
        return KeyService(self.db, state_dir=Path(self.db.path).parent, hosted_seams={"context": provider.client_context()})

    def stored_connection(self, provider) -> dict:
        """A connection that names the SSH key although the rules refuse it (an older record, or a change made outside the rules)."""
        connection = {"id": "hosted-a", "kind": "hosted-api", "label": "hosted-a", "api": provider.api, "base_url": provider.base_url, "model": "model-one", "key": "machine-key"}
        with patch.object(SettingsStore, "_host_binding_refusal", return_value=None):
            job_world.assign(self.db, [connection], {})
        return connection

    def test_a_hosted_connection_cannot_name_an_ssh_key(self) -> None:
        provider = self.provider()
        code, out, err = self.cli("models", "add", "hosted-a", "--kind", "hosted-api", "--api", provider.api, "--base-url", provider.base_url, "--model", "model-one", "--key", "machine-key", "--yes")
        self.assertNotEqual(0, code, out + err)
        self.assertIn("SSH key", out + err)
        self.assertIn("Nothing was changed", out + err)
        code, out, err = self.cli("models", "list", json_output=False)
        self.assertIn("No model connections exist yet", out)
        self.assertEqual([], provider.requests)

    def test_secrets_test_and_a_rotation_proof_send_nothing_for_an_ssh_key_even_with_cloud_on(self) -> None:
        provider = self.provider()
        self.cloud_on()
        self.stored_connection(provider)
        service = self.keys_service(provider)
        result = service.test("machine-key", actor="admin")
        self.assertFalse(result["ok"])
        self.assertIn("SSH key", str(result["connections"]))
        failures = service.prove_all("machine-key", Secret(self.body), "v-test", ["localhost"])
        self.assertTrue(failures and "SSH key" in failures[0], failures)
        self.assertEqual([], provider.requests, "nothing reached the provider")
        self.assertEqual([], [text for text in provider.sent_keys() if self.body[:40] in text])

    def test_a_cloud_off_controller_sends_nothing_for_an_ssh_key_either(self) -> None:
        provider = self.provider()
        self.stored_connection(provider)
        result = self.keys_service(provider).test("machine-key", actor="admin")
        self.assertFalse(result["ok"])
        self.assertEqual([], provider.requests)

    def test_the_hosted_client_itself_refuses_an_ssh_key_whoever_supplies_the_value(self) -> None:
        provider = self.provider()
        self.cloud_on()
        service = self.keys_service(provider)
        spec = hosted_api.HostedSpec.from_connection(self.stored_connection(provider))
        with self.assertRaises(Exception) as caught:
            hosted_api.prove(spec, service.store, Secret(self.body), "v-test", hosts=["localhost"], context=provider.client_context(), cloud_check=ALLOW)
        self.assertIn("SSH key", str(caught.exception))
        self.assertEqual([], provider.requests)


if __name__ == "__main__":
    unittest.main()
