"""Stage 17b.2 (D-040): a key read from a systemd credential is added, tested and rotated through the running controller.

Only the controller's service is given the credential, so the command line asks the running controller (through its control socket, which only the operating-system user that owns it can
use).  Without a running controller the command refuses in plain words; with one it behaves exactly as for the other sources: rotation guides the person to replace the credential and
restart the service, then proves the value the controller now sees before it switches.
"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.intents import IntentService
from forgecommand.service import BackgroundServer, build_control_socket_server, read_control_socket_record, write_control_socket_record
from tests import fast_fixtures
from tests.keys_world import SEEDED, SEEDED_NEW
from tests.test_key_cli import KeysCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ControlWorld(KeysCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.credentials = Path(tempfile.mkdtemp(prefix="fc-creds-"))
        self.addCleanup(shutil.rmtree, self.credentials, True)
        os.chmod(self.credentials, 0o700)
        patcher = patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(self.credentials)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def credential(self, value: str, name: str = "hosted-one") -> None:
        path = self.credentials / f"forgecommand-key-{name}"
        if path.exists():
            path.unlink()
        path.write_text(value + "\n")
        os.chmod(path, 0o400)

    def start_controller(self) -> None:
        socket_dir = Path(tempfile.mkdtemp(prefix="fc-sock-"))
        self.addCleanup(shutil.rmtree, socket_dir, True)
        os.chmod(socket_dir, 0o700)
        self.controller_service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock)
        server = build_control_socket_server(socket_dir / "c.sock", database_path=str(self.db.path), safe_settings={}, intents=self.controller_service, state_dir=Path(self.db.path).parent)
        self.addCleanup(BackgroundServer(server, "test-control-socket").start().stop)
        write_control_socket_record(Path(self.db.path).parent, str(socket_dir / "c.sock"))


class ThroughTheControllerTests(ControlWorld):
    def test_without_a_running_controller_the_command_refuses_and_changes_nothing(self) -> None:
        self.credential(SEEDED)
        code, out, err = self.cli("secrets", "add", "hosted-one", "--source", "systemd", "--host", "localhost", "--yes")
        self.assertEqual(1, code, out + err)
        self.assertIn("only the running controller is given those", out + err)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_add_test_and_rotate_a_systemd_key_through_the_controller(self) -> None:
        provider = self.provider()
        provider.accepted = [SEEDED_NEW]
        self.credential(SEEDED)
        self.start_controller()
        code, out, err = self.cli("secrets", "add", "hosted-one", "--source", "systemd", "--host", "localhost", "--yes")
        self.assertEqual(0, code, out + err)
        added = json.loads(out)["result"] if "result" in json.loads(out) else json.loads(out)
        self.assertEqual("ADDED", added["status"])
        self.assertTrue(added["version"].startswith("f"))
        self.assertNotIn(SEEDED, out + err)
        self.cloud_on()
        self.add_connection(provider)
        code, out, err = self.cli("secrets", "test", "hosted-one")
        self.assertEqual(0, code, out + err)
        report = json.loads(out)
        self.assertEqual((True, False), (report["ok"], report["unrecorded_change"]))
        self.assertEqual(SEEDED, provider.sent_keys()[-1])
        # the person replaced the credential but did not restart the service, or did not replace it at all: nothing new to prove
        code, out, err = self.cli("secrets", "rotate", "hosted-one", "--yes")
        self.assertEqual(1, code, out + err)
        self.assertIn("still sees the same value", out + err)
        # a new credential that the provider refuses: nothing changes, and the plain error names the connection
        self.credential("sk-refused-by-the-provider")
        code, out, err = self.cli("secrets", "rotate", "hosted-one", "--yes", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("the connection `hosted-a`: the provider refused the new key", out + err)
        self.assertEqual(added["version"], self.db.query("SELECT current_version FROM api_keys")[0][0])
        self.assertNotIn("sk-refused-by-the-provider", out + err)
        # the credential the provider accepts: proved, then switched
        self.credential(SEEDED_NEW)
        code, out, err = self.cli("secrets", "rotate", "hosted-one", "--yes")
        self.assertEqual(0, code, out + err)
        rotated = json.loads(out)
        self.assertEqual(("ROTATED", ["hosted-a"]), (rotated["status"], rotated["proved"]))
        self.assertNotEqual(added["version"], rotated["version"])
        self.assertEqual(rotated["version"], self.db.query("SELECT current_version FROM api_keys")[0][0])
        self.assertNotIn(SEEDED_NEW, out + err)

    def test_a_changed_credential_the_controller_has_not_recorded_is_said_in_words(self) -> None:
        provider = self.provider()
        self.credential(SEEDED)
        self.start_controller()
        self.assertEqual(0, self.cli("secrets", "add", "hosted-one", "--source", "systemd", "--host", "localhost", "--yes")[0])
        self.cloud_on()
        self.add_connection(provider)
        provider.accepted = [SEEDED_NEW]
        self.credential(SEEDED_NEW)
        code, out, err = self.cli("secrets", "test", "hosted-one", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("The credential changed since the last recorded version", out)
        self.assertIn("forgecommand secrets rotate hosted-one", out)

    def test_only_the_operating_system_user_may_use_the_socket_and_a_bad_body_is_refused(self) -> None:
        self.start_controller()
        path = read_control_socket_record(Path(self.db.path).parent)

        class Connection(http.client.HTTPConnection):
            def connect(self) -> None:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(path)
        for body, words in ((b'{"action": "launch"}', "not one this controller does"), (b"[]", "not one this controller does"), (b'{"action": "add", "name": "Bad Name", "source": "systemd", "hosts": ["localhost"]}', "not allowed")):
            connection = Connection("localhost")
            connection.request("POST", "/api/v1/keys/control", body=body, headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            answer = json.loads(response.read())
            connection.close()
            self.assertEqual(400, response.status, answer)
            self.assertIn(words, answer["message"])
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_the_login_credentials_of_a_key_store_that_are_systemd_keys_make_store_operations_go_through_the_controller(self) -> None:
        self.credential("role-id-0001", "store-role")
        self.credential("secret-id-0002", "store-secret")
        self.start_controller()
        for name in ("store-role", "store-secret"):
            self.assertEqual(0, self.cli("secrets", "add", name, "--source", "systemd", "--host", "localhost", "--yes")[0])
        code, out, err = self.cli("secrets", "store", "set", "--address", "https://localhost:9", "--role-id-key", "store-role", "--secret-id-key", "store-secret", "--yes")
        self.assertEqual(0, code, out + err)
        code, out, err = self.cli("secrets", "store", "test")
        self.assertEqual(1, code, out + err)             # (nothing listens on that port: the controller says the key store could not be used)
        self.assertIn("could not be used", out + err)


if __name__ == "__main__":
    unittest.main()
