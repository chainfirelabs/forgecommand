"""Stage 18c: the SSH client command line, the host key pinned before the first connection, the private key's trip to ``ssh`` (memory, or a fallback file that is removed), and the plain refusals
- against a real OpenSSH server the test starts (forced command, restrict, from=), and with fakes only where a real old client or a real attacker cannot be had."""
from __future__ import annotations

import logging
import os
import stat
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import ssh_transport
from forgecommand.errors import ConductorError
from forgecommand.key_rules import KeyInvalid, ssh_key_file_text, ssh_public_key
from forgecommand.ssh_machines import SshMachineError
from forgecommand.ssh_sessions import SshConnector
from forgecommand.ssh_transport import HostKey, KeyFile, SshProblem, fingerprint_of, parse_host_key
from tests.ssh_e2e import KEY_NAME, SshWorld, setUpModule  # noqa: F401
from tests.ssh_world import NEEDS_SSH, SSH_KEYGEN, generate_key, private_key_body


class CommandLineTests(unittest.TestCase):
    """The fixed command line: every protection is on the line, and nothing from a machine's record can be read as an option."""

    def command(self, **changes) -> list[str]:
        options = {"host": "ssh.example.test", "port": 22, "user": "forgecommand-worker", "known_hosts": "/state/ssh/known_hosts/example-machine", "alias": "fc-example-machine",
                   "algorithms": "ssh-ed25519", "identity": "/proc/123/fd/7"}
        options.update(changes)
        return ssh_transport.ssh_command("/usr/bin/ssh", **options)

    def test_the_line_has_every_fixed_protection_and_ends_with_the_host_and_the_worker_command(self) -> None:
        command = self.command()
        self.assertEqual(["/usr/bin/ssh", "-F", "/dev/null", "-T", "-x", "-a", "-k", "-e", "none", "-p", "22", "-l", "forgecommand-worker"], command[:13])
        self.assertEqual(["--", "ssh.example.test", "stdio"], command[-3:])
        options = {item.split("=", 1)[0]: item.split("=", 1)[1] for index, item in enumerate(command) if index and command[index - 1] == "-o"}
        expected = {"BatchMode": "yes", "StrictHostKeyChecking": "yes", "UserKnownHostsFile": "/state/ssh/known_hosts/example-machine", "GlobalKnownHostsFile": "/dev/null",
                    "HostKeyAlias": "fc-example-machine", "HostKeyAlgorithms": "ssh-ed25519", "CheckHostIP": "no", "UpdateHostKeys": "no", "VerifyHostKeyDNS": "no", "IdentitiesOnly": "yes",
                    "IdentityFile": "/proc/123/fd/7", "IdentityAgent": "none", "PreferredAuthentications": "publickey", "PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no",
                    "GSSAPIAuthentication": "no", "HostbasedAuthentication": "no", "ForwardAgent": "no", "ForwardX11": "no", "ClearAllForwardings": "yes", "PermitLocalCommand": "no",
                    "ProxyCommand": "none", "ProxyJump": "none", "ControlMaster": "no", "ControlPath": "none", "ConnectTimeout": "10", "ConnectionAttempts": "1", "ServerAliveInterval": "15",
                    "ServerAliveCountMax": "4", "LogLevel": "ERROR"}
        for name, value in expected.items():
            self.assertEqual(value, options.get(name), name)
        self.assertNotIn("-i", command)

    def test_a_rsa_host_key_uses_the_modern_signature_algorithms(self) -> None:
        self.assertEqual("rsa-sha2-512,rsa-sha2-256", HostKey("ssh-rsa", "AAAAB3NzaC1yc2E=").algorithms)

    def test_checked_values_keep_options_out_of_the_line(self) -> None:
        for bad in ("-oProxyCommand=evil", "a b", "host;rm", "", "-x.example.test"):
            with self.assertRaises(SshProblem, msg=bad):
                ssh_transport.checked_host(bad)
        for bad in ("-root", "Root", "a b", "", "x" * 40):
            with self.assertRaises(SshProblem, msg=bad):
                ssh_transport.checked_user(bad)
        for bad in (0, 65536, "22x", True, None):
            with self.assertRaises(SshProblem, msg=str(bad)):
                ssh_transport.checked_port(bad)
        self.assertEqual("2001:db8::1", ssh_transport.checked_host("[2001:db8::1]"))
        self.assertEqual("ssh.example.test", ssh_transport.checked_host(" SSH.Example.Test "))

    def test_a_path_the_clients_settings_cannot_carry_is_refused(self) -> None:
        with self.assertRaises(SshProblem):
            self.command(known_hosts='/state/with"quote/x')
        quoted = self.command(known_hosts="/state with space/x")
        self.assertIn('UserKnownHostsFile="/state with space/x"', quoted)

    def test_an_old_client_is_refused_plainly(self) -> None:
        def old(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, b"", b"OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017\n")
        with self.assertRaises(SshProblem) as caught:
            ssh_transport.require_modern_client("/usr/bin/ssh", run=old)
        self.assertEqual("old_client", caught.exception.code)
        self.assertIn("OpenSSH 7.4", str(caught.exception))
        self.assertIn("8.2", str(caught.exception))
        self.assertIn("no connection was tried", str(caught.exception))

        def modern(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, b"", b"OpenSSH_9.6p1 Ubuntu-3ubuntu13.19, OpenSSL 3.0.13 30 Jan 2024\n")
        self.assertEqual((9, 6), ssh_transport.require_modern_client("/usr/bin/ssh", run=modern))

        def silent(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, b"", b"something else\n")
        with self.assertRaises(SshProblem):
            ssh_transport.require_modern_client("/usr/bin/ssh", run=silent)


class HostKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        if not NEEDS_SSH:
            self.skipTest("OpenSSH is not installed")
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.line = generate_key(Path(self.temp.name) / "host", "a comment")

    def test_a_whole_public_key_line_is_parsed_with_or_without_a_host_name_and_comment(self) -> None:
        key = parse_host_key(self.line)
        self.assertEqual("ssh-ed25519", key.key_type)
        self.assertEqual(key.line, parse_host_key("ssh.example.test " + self.line).line)
        self.assertEqual(key.line, parse_host_key(self.line.rsplit(" ", 1)[0]).line)

    def test_the_fingerprint_is_what_ssh_keygen_prints(self) -> None:
        shown = subprocess.run([SSH_KEYGEN, "-lf", str(Path(self.temp.name) / "host.pub")], capture_output=True, text=True, check=True).stdout.split()[1]
        self.assertEqual(shown, parse_host_key(self.line).fingerprint)
        self.assertEqual(shown, fingerprint_of(parse_host_key(self.line).blob_b64))

    def test_things_that_are_not_host_keys_are_refused(self) -> None:
        for bad in ("", "ssh-ed25519", "ssh-ed25519 not-base64!", "ssh-rsa " + self.line.split()[1], "ssh-dss AAAA", "hello world", None):
            with self.assertRaises(SshProblem, msg=str(bad)):
                parse_host_key(bad)

    def test_a_fingerprint_is_recognised_by_its_shape(self) -> None:
        good = parse_host_key(self.line).fingerprint
        self.assertEqual(good, ssh_transport.parse_fingerprint(good))
        for bad in ("SHA256:short", "MD5:aa:bb", "", None, good + "x"):
            self.assertIsNone(ssh_transport.parse_fingerprint(bad))

    def test_a_scan_is_untrusted_until_one_keys_fingerprint_matches_and_only_that_key_is_pinned(self) -> None:
        attacker = parse_host_key(generate_key(Path(self.temp.name) / "attacker", "attacker"))
        real = parse_host_key(self.line)

        def scan(command, **kwargs):
            text = f"[x]:22 {attacker.line}\n# comment\n[x]:22 {real.line}\n"
            return subprocess.CompletedProcess(command, 0, text.encode(), b"")
        pinned = ssh_transport.pin_by_fingerprint("x.example.test", 22, real.fingerprint, scanner="/usr/bin/ssh-keyscan", run=scan)
        self.assertEqual(real.line, pinned.line, "the key whose fingerprint matched is the one pinned, not the first one shown")

    def test_when_no_key_matches_nothing_is_pinned_and_the_words_say_what_was_seen(self) -> None:
        seen = parse_host_key(self.line)

        def scan(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, f"[x]:22 {seen.line}\n".encode(), b"")
        wrong = parse_host_key(generate_key(Path(self.temp.name) / "wrong", "w")).fingerprint
        with self.assertRaises(SshProblem) as caught:
            ssh_transport.pin_by_fingerprint("x.example.test", 22, wrong, scanner="/usr/bin/ssh-keyscan", run=scan)
        self.assertEqual("fingerprint_mismatch", caught.exception.code)
        self.assertIn(seen.fingerprint, str(caught.exception))
        self.assertIn("Nothing was pinned", str(caught.exception))
        with self.assertRaises(SshProblem) as nothing:
            ssh_transport.pin_by_fingerprint("x.example.test", 22, wrong, scanner="/usr/bin/ssh-keyscan", run=lambda command, **kw: subprocess.CompletedProcess(command, 0, b"", b""))
        self.assertEqual("no_key", nothing.exception.code)


class KeyFileTests(unittest.TestCase):
    def setUp(self) -> None:
        if not NEEDS_SSH:
            self.skipTest("OpenSSH is not installed")
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        generate_key(self.state / "k", "")
        self.body = private_key_body(self.state / "k")
        self.text = ssh_key_file_text(self.body)

    def files_with_the_key(self) -> list[Path]:
        return [path for path in self.state.rglob("*") if path.is_file() and self.body.encode() in path.read_bytes()]

    def test_in_memory_the_key_is_readable_by_this_user_through_proc_and_never_touches_disk(self) -> None:
        before = self.files_with_the_key()
        with KeyFile(self.text, self.state) as key:
            self.assertTrue(key.in_memory)
            self.assertTrue(key.path.startswith(f"/proc/{os.getpid()}/fd/"))
            self.assertEqual(stat.S_IMODE(os.stat(key.path).st_mode), 0o600)
            self.assertEqual(self.text, Path(key.path).read_text())
            self.assertEqual(before, self.files_with_the_key(), "no file holds the key")
            self.assertEqual([], [item for item in (self.state / "ssh" / "keys").glob("*")] if (self.state / "ssh" / "keys").exists() else [])
        self.assertFalse(Path(key.path).exists())

    def test_the_fallback_file_is_private_and_removed_as_soon_as_authentication_finished(self) -> None:
        key = KeyFile(self.text, self.state, use_memory=False)
        path = Path(key.path)
        self.assertFalse(key.in_memory)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(self.text, path.read_text())
        key.remove()
        self.assertFalse(path.exists())
        key.close()

    def test_the_start_up_sweep_removes_a_file_a_crash_left_behind(self) -> None:
        key = KeyFile(self.text, self.state, use_memory=False)
        left = Path(key.path)
        self.assertTrue(left.exists())
        self.assertEqual(1, ssh_transport.sweep_key_files(self.state))
        self.assertFalse(left.exists())
        self.assertEqual(0, ssh_transport.sweep_key_files(self.state))

    def test_memory_files_that_cannot_be_read_by_name_fall_back_to_the_private_file(self) -> None:
        with patch("os.memfd_create", side_effect=OSError("no memory files here")):
            key = KeyFile(self.text, self.state)
        self.assertFalse(key.in_memory)
        key.close()

    def test_the_rules_accept_only_an_unencrypted_ed25519_key_and_derive_its_public_key(self) -> None:
        public = ssh_public_key(self.body)
        self.assertEqual((self.state / "k.pub").read_text().split()[:2], public.split())
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "a passphrase", "-f", str(self.state / "locked")], check=True)
        with self.assertRaises(KeyInvalid) as locked:
            ssh_public_key(private_key_body(self.state / "locked"))
        self.assertIn("passphrase", str(locked.exception))
        subprocess.run([SSH_KEYGEN, "-q", "-t", "rsa", "-b", "2048", "-N", "", "-m", "PEM", "-f", str(self.state / "rsa")], check=True)
        for bad in ("not a key", "", "AAAA", private_key_body(self.state / "rsa")[:100], self.body[:-8], self.body + "AAAA"):
            with self.assertRaises(KeyInvalid, msg=bad[:20]):
                ssh_public_key(bad)
        subprocess.run([SSH_KEYGEN, "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(self.state / "rsa2")], check=True)
        with self.assertRaises(KeyInvalid):
            ssh_public_key(private_key_body(self.state / "rsa2"))


class ConnectionTests(SshWorld):
    """Against the test OpenSSH server: the plain refusals and what never reaches disk or a log."""

    def connector(self, **changes) -> SshConnector:
        options = {"use_memory_key": True, "hello_seconds": 20.0}
        options.update(changes)
        return SshConnector(self.controller.db, self.controller.ssh_machines, lambda: self.keys(), Path(self.controller.settings.database).parent, **options)

    def open_and_close(self, connector: SshConnector, **kwargs):
        opened = connector.open(MACHINE_ID, **kwargs)
        opened.channel.close()
        opened.process.close()
        opened.key_file.close()
        return opened

    def test_a_connection_works_with_the_pinned_host_key_and_the_stored_key(self) -> None:
        self.add_machine()
        opened = self.open_and_close(self.connector())
        self.assertEqual("worker", opened.hello["role"])
        self.assertTrue(opened.key_file.in_memory)

    def test_the_private_key_never_reaches_disk_settings_or_logs(self) -> None:
        self.add_machine()
        body = private_key_body(self.ssh_dir / "user_key")
        logger = logging.getLogger()
        with self.assertLogs(logger, level="DEBUG") as captured:
            logger.debug("capture marker")
            self.open_and_close(self.connector())
        for record in captured.records:
            self.assertNotIn(body, record.getMessage())
        for path in Path(self.temp.name).rglob("*"):
            if path.is_file() and path != self.ssh_dir / "user_key" and not path.name.endswith(".sqlite3-wal"):
                self.assertNotIn(body.encode(), path.read_bytes(), str(path))
        settings = self.controller.db.query("SELECT document_json FROM controller_settings_versions")
        self.assertTrue(all(body not in row[0] for row in settings))
        audits = self.controller.db.query("SELECT details_json FROM audit_events")
        self.assertTrue(all(body not in (row[0] or "") for row in audits))
        self.assertEqual([], list((Path(self.controller.settings.database).parent / "ssh" / "keys").glob("*")), "no key file is left")
        key = self.keys().get(KEY_NAME)
        self.assertNotIn(body, repr(key.view()))
        self.assertEqual("ssh", key.view()["purpose"])

    def test_with_the_fallback_file_the_key_is_removed_once_the_worker_has_said_hello(self) -> None:
        self.add_machine()
        folder = Path(self.controller.settings.database).parent / "ssh" / "keys"
        opened = self.connector(use_memory_key=False).open(MACHINE_ID)
        try:
            self.assertFalse(opened.key_file.in_memory)
            self.assertEqual([], list(folder.glob("*")), "removed as soon as the hello proved authentication finished")
        finally:
            opened.channel.close()
            opened.process.close()
            opened.key_file.close()

    def test_a_key_the_machine_does_not_know_is_refused_in_plain_words(self) -> None:
        self.keys().add("wrong-key", source="encrypted", hosts=["127.0.0.1"], value=private_key_body(self.ssh_dir / "other_key"), actor="admin", entered_via="command-line",
                        presence="workstation", purpose="ssh")
        self.add_machine(key_name="wrong-key")
        with self.assertRaises(SshProblem) as caught:
            self.open_and_close(self.connector())
        self.assertEqual("key_refused", caught.exception.code)
        words = str(caught.exception)
        self.assertIn("did not accept the key `wrong-key`", words)
        self.assertIn("forgecommand ssh-machine authorized-key --print", words)
        self.assertNotIn(private_key_body(self.ssh_dir / "other_key"), words)

    def test_a_worker_that_cannot_be_started_is_told_to_name_its_full_path(self) -> None:
        from forgecommand.ssh_transport import explain_failure
        kind, words = explain_failure("bash: forgecommand-worker: command not found", host="example.test", port=22, user="worker", key_name="k", exit_code=127)
        self.assertEqual("no_worker", kind)
        self.assertIn("full path", words)
        self.assertIn("--worker-program", words)
        kind, words = explain_failure("Connection closed by 192.0.2.1", host="example.test", port=22, user="worker", key_name="k", exit_code=255)
        self.assertEqual("closed", kind)
        self.assertIn("--worker-program", words)

    def test_a_server_that_would_ask_for_a_password_is_never_answered_and_never_waited_on(self) -> None:
        self.sshd.stop()
        from tests.ssh_world import TestSshd
        self.sshd = TestSshd(self.ssh_dir / "password", forced_command=self.forced_command(), password_login=True).start()
        self.addCleanup(self.sshd.stop)
        self.keys().add("wrong-key", source="encrypted", hosts=["127.0.0.1"], value=private_key_body(self.sshd.directory / "other_key"), actor="admin", entered_via="command-line",
                        presence="workstation", purpose="ssh")
        self.add_machine(key_name="wrong-key", host_key=self.sshd.host_public, port=self.sshd.port)
        started = time.monotonic()
        with self.assertRaises(SshProblem) as caught:
            self.open_and_close(self.connector())
        self.assertLess(time.monotonic() - started, 15, "BatchMode: no prompt, no waiting")
        self.assertEqual("key_refused", caught.exception.code)
        self.assertIn("never asks for a password", str(caught.exception))

    def test_a_changed_host_key_is_refused_and_nothing_is_sent(self) -> None:
        stranger = generate_key(self.ssh_dir / "stranger", "")
        self.add_machine(host_key=stranger)         # the host key pinned is not the one the server has
        with self.assertRaises(SshProblem) as caught:
            self.open_and_close(self.connector())
        self.assertEqual("host_key_changed", caught.exception.code)
        words = str(caught.exception)
        self.assertIn("different host key", words)
        self.assertIn("forgecommand ssh-machine change", words)

    def test_an_old_client_is_refused_before_any_connection(self) -> None:
        self.add_machine()
        fake = Path(self.temp.name) / "old-ssh"
        fake.write_text("#!/bin/sh\necho 'OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017' >&2\nexit 0\n")
        fake.chmod(0o755)
        with self.assertRaises(SshProblem) as caught:
            self.open_and_close(self.connector(client=str(fake)))
        self.assertEqual("old_client", caught.exception.code)

    def test_an_api_key_cannot_be_used_to_sign_in_and_an_ssh_key_cannot_be_used_as_an_api_key(self) -> None:
        self.keys().add("provider-key", source="encrypted", hosts=["api.example.test"], value="sk-example-value-123", actor="admin", entered_via="command-line", presence="workstation")
        with self.assertRaises(SshMachineError) as caught:
            self.add_machine(key_name="provider-key", host="ssh.example.test", host_key=self.sshd.host_public)
        self.assertIn("API key", str(caught.exception))
        self.assertEqual("ssh", self.keys().get(KEY_NAME).purpose, "the machine's own key was stored when the machine was first added")
        from forgecommand.key_store import KeyUnavailable
        with self.assertRaises(KeyUnavailable) as caught_use:
            self.keys().resolve(KEY_NAME, host="127.0.0.1")
        self.assertEqual("KEY_PURPOSE", caught_use.exception.code)
        self.assertEqual("KEY_PURPOSE", self.keys().refusal_for_use(KEY_NAME, "127.0.0.1")[0])
        self.assertIn("never used to sign in", self.keys().refusal_for_use("provider-key", "api.example.test", "ssh")[1])
        with self.assertRaises(KeyUnavailable):
            self.keys().resolve("provider-key", host="api.example.test", purpose="ssh")

    def test_a_key_is_used_only_for_the_hosts_it_is_bound_to(self) -> None:
        self.store_key("bound-elsewhere", hosts=("ssh.example.test",))
        with self.assertRaises(SshMachineError) as caught:
            self.add_machine(key_name="bound-elsewhere")
        self.assertIn("bound to ssh.example.test", str(caught.exception))

    def test_a_connection_from_the_wrong_address_is_refused_by_the_servers_from_restriction(self) -> None:
        self.sshd.stop()
        from tests.ssh_world import TestSshd
        self.sshd = TestSshd(self.ssh_dir / "from", forced_command=self.forced_command(), from_pattern="192.0.2.1").start()
        self.addCleanup(self.sshd.stop)
        self.keys().add("from-key", source="encrypted", hosts=["127.0.0.1"], value=private_key_body(self.sshd.directory / "user_key"), actor="admin", entered_via="command-line",
                        presence="workstation", purpose="ssh")
        self.add_machine(key_name="from-key", host_key=self.sshd.host_public, port=self.sshd.port)
        with self.assertRaises(SshProblem) as caught:
            self.open_and_close(self.connector())
        self.assertEqual("key_refused", caught.exception.code)

    def test_a_second_session_to_the_same_worker_root_is_refused_by_the_worker(self) -> None:
        self.add_machine()
        first = self.connector().open(MACHINE_ID)
        try:
            with self.assertRaises(SshProblem) as caught:
                self.open_and_close(self.connector())
            self.assertEqual("busy", caught.exception.code)
            self.assertIn("already has a session open", str(caught.exception))
        finally:
            first.channel.close()
            first.process.close()
            first.key_file.close()


MACHINE_ID = "example-machine"


if __name__ == "__main__":
    unittest.main()
