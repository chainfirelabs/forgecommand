"""Stage 18c repair (S-T1..S-T4 and the transport nits): the memory key file is closed once the worker has said hello, a key proof steps the controller's own session aside instead of failing
"busy", an address with a scope is not a host, the hosts of an SSH key are judged by the key's own purpose, an RSA host key never signs with SHA-1, and a path the client expands is refused."""
from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from forgecommand import ssh_transport
from forgecommand.admin import AdminInvalid
from forgecommand.key_rules import KeyInvalid, checked_hosts, ssh_key_file_text
from forgecommand.key_service import KeyService
from forgecommand.ssh_sessions import ProofPause, SshConnector
from forgecommand.ssh_transport import HostKey, KeyFile, SshProblem, checked_host, sweep_key_files
from tests.ssh_e2e import KEY_NAME, MACHINE, SshWorld, setUpModule  # noqa: F401
from tests.ssh_world import NEEDS_SSH, generate_key, private_key_body
from tests.test_key_admin_entry import EntryWorld


class AddressAndPathRuleTests(unittest.TestCase):
    def test_a_scope_after_a_percent_sign_is_not_part_of_a_host_or_an_address(self) -> None:
        for text in ("fe80::1%eth0", "fe80::1%a b", "fe80::1%@evil", "fe80::1%x\nproxycommand", "ssh.example.test%x", "%d"):
            with self.assertRaises(SshProblem, msg=text):
                checked_host(text)
            with self.assertRaises(KeyInvalid, msg=text):
                checked_hosts([text], "ssh")

    def test_an_address_is_stored_in_one_form_so_the_machine_and_its_key_compare_equal(self) -> None:
        self.assertEqual("fe80::1", checked_host("[FE80:0:0:0:0:0:0:1]"))
        self.assertEqual(["fe80::1", "127.0.0.1"], sorted(checked_hosts(["FE80:0000:0000:0000:0000:0000:0000:0001", "127.0.0.1"], "ssh"), reverse=True))
        self.assertEqual(["::1"], checked_hosts(["0:0:0:0:0:0:0:1"], "ssh"))

    def test_an_rsa_host_key_never_signs_with_sha1(self) -> None:
        algorithms = HostKey("ssh-rsa", "AAAAB3NzaC1yc2E=").algorithms.split(",")
        self.assertEqual(["rsa-sha2-512", "rsa-sha2-256"], algorithms)
        self.assertNotIn("ssh-rsa", algorithms)

    def test_a_path_the_client_would_expand_is_refused(self) -> None:
        for text in ("/state/ssh/%d/known_hosts", "~/known_hosts", "/state/a%h"):
            with self.assertRaises(SshProblem, msg=text):
                ssh_transport._value(text)
        self.assertEqual("/state/ssh/known_hosts/example-machine", ssh_transport._value("/state/ssh/known_hosts/example-machine"))

    def test_the_client_is_looked_for_only_in_the_systems_own_folders(self) -> None:
        self.assertEqual(("/usr/bin", "/bin"), ssh_transport.CLIENT_DIRECTORIES)

    def test_the_text_of_a_remote_program_is_not_read_as_the_clients_own_failure(self) -> None:
        said = "Permission denied (publickey). Connection refused. REMOTE HOST IDENTIFICATION HAS CHANGED"
        code, _words = ssh_transport.explain_failure(said, host="ssh.example.test", port=22, user="forgecommand-worker", key_name="machine-key", exit_code=75, machine_id="example-machine")
        self.assertEqual("failed", code, "the worker's own exit status says it is not the client that failed")
        code, _words = ssh_transport.explain_failure("Permission denied (publickey).", host="ssh.example.test", port=22, user="forgecommand-worker", key_name="machine-key", exit_code=255,
                                                      machine_id="example-machine")
        self.assertEqual("key_refused", code)


@unittest.skipUnless(NEEDS_SSH, "OpenSSH is not installed")
class KeyFileRepairTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        generate_key(self.state / "k", "")
        self.text = ssh_key_file_text(private_key_body(self.state / "k"))

    def test_remove_closes_the_memory_file_so_its_proc_name_cannot_be_opened_any_more(self) -> None:
        key = KeyFile(self.text, self.state)
        self.assertTrue(key.in_memory)
        self.assertEqual(self.text, Path(key.path).read_text())
        key.remove()
        with self.assertRaises(OSError):
            Path(key.path).read_text()
        key.close()                  # (a second close is harmless)

    def test_the_sweep_leaves_a_file_a_connection_may_still_be_using_and_removes_an_old_one(self) -> None:
        key = KeyFile(self.text, self.state, use_memory=False)
        path = Path(key.path)
        self.assertEqual(0, sweep_key_files(self.state, older_than=60.0))
        self.assertTrue(path.exists())
        os.utime(path, (time.time() - 120, time.time() - 120))
        self.assertEqual(1, sweep_key_files(self.state, older_than=60.0))
        self.assertFalse(path.exists())
        key.close()


class OpenedKeyTests(SshWorld):
    def connector(self) -> SshConnector:
        return self.controller.ssh_connector()

    def test_the_key_is_gone_from_proc_as_soon_as_the_hello_has_proved_the_login(self) -> None:
        self.add_machine()
        opened = self.connector().open(MACHINE)
        try:
            self.assertTrue(opened.key_file.in_memory)
            with self.assertRaises(OSError):
                Path(opened.key_file.path).read_text()
        finally:
            opened.channel.close()
            opened.process.close()
            opened.key_file.close()

    def test_a_proof_value_is_used_only_for_a_host_the_key_is_bound_to(self) -> None:
        from forgecommand.key_store import Secret
        self.add_machine()
        value = Secret(private_key_body(self.ssh_dir / "user_key"))
        with self.assertRaises(SshProblem) as caught:
            self.connector().open(MACHINE, secret=value, hosts=["elsewhere.example.test"])
        self.assertIn("not among the hosts", str(caught.exception))
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM ssh_sessions")), "nothing was sent")


class ProofStepsAsideTests(SshWorld):
    def setUp(self) -> None:
        super().setUp()
        self.new_public = generate_key(self.ssh_dir / "new_key", "new")

    def keys_service(self) -> KeyService:
        return KeyService(self.controller.db, state_dir=Path(self.controller.settings.database).parent)

    def authorize_new_key(self) -> None:
        authorized = self.ssh_dir / "authorized_keys"
        authorized.write_text(authorized.read_text() + f'restrict,command="{self.sshd.forced_command}",from="127.0.0.1" {self.new_public}\n')

    def test_a_test_of_the_key_works_while_the_controllers_service_holds_the_session_and_the_session_comes_back(self) -> None:
        self.add_machine()
        self.start_sessions()
        self.wait_connected()
        first = self.session_row()["session_id"]
        report = self.keys_service().test(KEY_NAME, actor="admin")
        self.assertTrue(report["ok"], report)
        self.assertIn("worker said hello", report["connections"][0]["words"])
        self.assertFalse(ProofPause(Path(self.controller.settings.database).parent, MACHINE).path.exists(), "the pause is over")
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline and not (self.session_row()["state"] == "CONNECTED" and self.session_row()["session_id"] != first):
            time.sleep(0.3)
        self.assertEqual("CONNECTED", self.session_row()["state"])
        self.assertNotEqual(first, self.session_row()["session_id"], "a new session opened after the pause")

    def test_a_rotation_is_proved_while_the_session_is_live(self) -> None:
        self.add_machine()
        self.authorize_new_key()
        self.start_sessions()
        self.wait_connected()
        done = self.keys_service().rotate(KEY_NAME, value=(self.ssh_dir / "new_key").read_text(), actor="admin", entered_via="command-line", presence="workstation")
        self.assertEqual(("ROTATED", [f"SSH machine {MACHINE}"]), (done["status"], done["proved"]))

    def test_a_pause_that_nobody_cleared_stops_mattering_by_itself(self) -> None:
        state = Path(self.controller.settings.database).parent
        pause = ProofPause(state, MACHINE)
        pause.request(-1.0)
        self.assertFalse(pause.active())
        pause.request(30.0)
        self.assertTrue(pause.active())
        pause.clear()
        self.assertFalse(pause.active())


class AdminRotationHostsTests(EntryWorld):
    def test_the_hosts_of_a_rotated_key_are_judged_by_the_keys_own_purpose(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        generate_key(Path(directory.name) / "k", "")
        keys = self.service.admin.keys.store
        keys.add("machine-key", source="encrypted", hosts=["127.0.0.1"], value=private_key_body(Path(directory.name) / "k"), actor="w", entered_via="command-line", presence="workstation", purpose="ssh")
        keys.add("provider-key", source="encrypted", hosts=["api.example.test"], value="sk-example-value-123", actor="w", entered_via="command-line", presence="workstation")
        self.service.admin._v_key("machine-key", {"hosts": ["127.0.0.1", "10.0.0.5"]}, verb="rotate")           # an SSH key may be bound to addresses
        with self.assertRaises(AdminInvalid):
            self.service.admin._v_key("provider-key", {"hosts": ["10.0.0.5"]}, verb="rotate")                    # an API key may not
        with self.assertRaises(AdminInvalid):
            self.service.admin._v_key("machine-key", {"hosts": ["fe80::1%eth0"]}, verb="rotate")


if __name__ == "__main__":
    unittest.main()
