"""Stage 18c: the SSH and model-service commands at the workstation (`ssh-machine add|change|check|show|authorized-key --print`, `machine service declare|list|restart|cancel`,
`secrets add --purpose ssh`): plain English with the next exact command, the key never shown, SSH and restarts off until asked for, JSON additive and opt-in."""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import operator_commands as oc
from forgecommand.key_service import KeyService
from forgecommand.ssh_transport import HostKey, SshProblem, parse_host_key
from tests import fast_fixtures
from tests.ssh_world import NEEDS_SSH, generate_key, private_key_body
from tests.test_account_cli import CliWorld

REPORT = {"facts": {"os": "linux", "arch": "x86_64", "cpu_cores": 8, "memory_mib": 32768, "gpu_count": 0, "worker_version": "0.1.0", "hostname_label": "example-host"},
          "self_test": {name: {"ok": True, "detail": "ok"} for name in ("sandbox", "network", "read_only_root", "git", "model_runtime")},
          "endpoints": [{"name": "local-model", "model_identity": "example-provider/example-model", "served_model_id": "example-model", "healthy": True, "context_capacity": 65536}],
          "services": [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 4242, "since": None}]}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipUnless(NEEDS_SSH, "OpenSSH (ssh-keygen) is needed")
class SshCliWorld(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.keys_dir = Path(tempfile.mkdtemp(prefix="ssh-cli-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.keys_dir, True))
        self.host_line = generate_key(self.keys_dir / "host", "")
        generate_key(self.keys_dir / "user", "")
        self.user_key = self.keys_dir / "user"

    def run_cli(self, *args: str, stdin: str = "", **kwargs) -> tuple[int, str, str]:
        with patch("sys.stdin", io.StringIO(stdin)):
            return self.cli(*args, **kwargs)

    def add_key(self, name: str = "ssh-key-one") -> None:
        code, out, err = self.run_cli("secrets", "add", name, "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--key-file", str(self.user_key), "--yes")
        self.assertEqual(0, code, out + err)

    def add_machine(self, *extra: str, json_output: bool = True) -> tuple[int, str, str]:
        return self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host", "ssh.example.test", "--user", "forgecommand-worker", "--key", "ssh-key-one", "--host-key", self.host_line,
                        *extra, json_output=json_output)


class SecretsTests(SshCliWorld):
    def test_an_ssh_key_is_added_from_a_file_and_never_shown(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "ssh-key-one", "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--key-file", str(self.user_key), "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("The stored key `ssh-key-one` was added", out)
        self.assertIn("an SSH key (signs in to a machine; never an API key)", out)
        self.assertIn("forgecommand ssh-machine authorized-key --print", out)
        body = private_key_body(self.user_key)
        self.assertNotIn(body, out + err)
        self.assertEqual("ssh", self.db.query("SELECT purpose FROM api_keys WHERE name='ssh-key-one'")[0][0])
        listing = self.cli("secrets", "list", json_output=False)[1]
        self.assertIn("an SSH key (signs in to a machine; never an API key)", listing)
        self.assertNotIn(body, listing)

    def test_an_ssh_key_can_be_piped_in_but_not_typed_at_a_terminal(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "ssh-key-one", "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--yes", stdin=self.user_key.read_text(), json_output=False)
        self.assertEqual(0, code, out + err)
        with patch("sys.stdin") as terminal:
            terminal.isatty.return_value = True
            code, out, err = self.cli("secrets", "add", "ssh-key-two", "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("An SSH key has several lines, so it is not typed: name its file with --key-file PATH", out)
        self.assertEqual(["ssh-key-one"], [row[0] for row in self.db.query("SELECT name FROM api_keys")])

    def test_a_key_that_is_not_an_unencrypted_ed25519_key_is_refused_in_plain_words(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "ssh-key-one", "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--yes", stdin="not a key", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("must be an unencrypted Ed25519 key in the OpenSSH format", out)
        code, out, err = self.cli("secrets", "add", "ssh-key-one", "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--key-file", str(self.keys_dir / "missing"), "--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("could not be read", out)
        code, out, err = self.run_cli("secrets", "add", "key", "--source", "encrypted", "--host", "api.example.test", "--key-file", str(self.user_key), "--yes", stdin="sk-example-value", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("--key-file is for an SSH key", out)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def versions(self, name: str) -> int:
        return len(self.db.query("SELECT 1 FROM api_key_versions WHERE name=?", (name,)))

    def test_an_ssh_key_is_rotated_from_its_file_or_piped_in_but_never_both(self) -> None:
        self.add_key()
        new = self.keys_dir / "user-2"
        generate_key(new, "")
        before = self.versions("ssh-key-one")
        # the file and piped text together: refused at once, nothing changed
        code, out, err = self.run_cli("secrets", "rotate", "ssh-key-one", "--key-file", str(new), "--yes", stdin=new.read_text(), json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("Give the key one way: name its file with --key-file PATH, or pipe it in, not both. Nothing was changed.", out)
        self.assertEqual(before, self.versions("ssh-key-one"))
        # a file that cannot be read: the same words as adding
        code, out, err = self.cli("secrets", "rotate", "ssh-key-one", "--key-file", str(self.keys_dir / "missing"), "--yes", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("could not be read", out)
        self.assertEqual(before, self.versions("ssh-key-one"))
        # from the file: rotated, and the key is never shown
        code, out, err = self.run_cli("secrets", "rotate", "ssh-key-one", "--key-file", str(new), "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual("ROTATED", json.loads(out)["status"])
        self.assertNotIn(private_key_body(new), out + err)
        self.assertGreater(self.versions("ssh-key-one"), before)
        # piped in: still works
        piped = self.keys_dir / "user-3"
        generate_key(piped, "")
        code, out, err = self.run_cli("secrets", "rotate", "ssh-key-one", "--yes", stdin=piped.read_text())
        self.assertEqual(0, code, out + err)
        self.assertEqual("ROTATED", json.loads(out)["status"])
        # an API key is not rotated from a key file
        code, out, err = self.run_cli("secrets", "add", "key", "--source", "encrypted", "--host", "api.example.test", "--yes", stdin="sk-example-value")
        self.assertEqual(0, code, out + err)
        code, out, err = self.run_cli("secrets", "rotate", "key", "--key-file", str(new), "--yes", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("--key-file is for an SSH key", out)

    def test_adding_with_a_key_file_and_piped_text_is_refused(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "ssh-key-one", "--purpose", "ssh", "--source", "encrypted", "--host", "ssh.example.test", "--key-file", str(self.user_key), "--yes",
                                      stdin=self.user_key.read_text(), json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("Give the key one way", out)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_rotate_help_names_the_key_file(self) -> None:
        from contextlib import redirect_stdout
        from forgecommand import cli
        shown = io.StringIO()
        with redirect_stdout(shown):
            try:
                cli.main(["--root", str(self.root), "secrets", "rotate", "--help"])
            except SystemExit:
                pass
        self.assertIn("--key-file PATH", shown.getvalue())
        self.assertIn("for an ssh key: the OpenSSH private key file holding the new key", " ".join(shown.getvalue().split()))


class MachineCommandTests(SshCliWorld):
    def test_adding_a_machine_says_what_it_is_and_the_exact_commands_to_go_on(self) -> None:
        self.add_key()
        code, out, err = self.add_machine("--reason", "a new machine", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("SSH machine example-machine is added (configuration version 1)", out)
        self.assertIn(parse_host_key(self.host_line).fingerprint, out)
        self.assertIn("It is quarantined: it gets no work until it has passed its check and is approved.", out)
        self.assertIn("forgecommand ssh-machine authorized-key --print --machine-id example-machine --worker-program WORKER-PROGRAM --worker-root WORKER-ROOT --from CONTROLLER-ADDRESS", out)
        self.assertIn("forgecommand ssh-machine check --machine-id example-machine", out)
        row = self.db.query("SELECT kind,state FROM machine_identities WHERE machine_id='example-machine'")[0]
        self.assertEqual(("SSH", "QUARANTINED"), (row["kind"], row["state"]))
        audit = self.db.query("SELECT actor FROM audit_events WHERE event_type='SSH_MACHINE_ADDED'")[0]
        self.assertRegex(audit["actor"], r"^local:uid:\d+$", "the workstation's own identity")
        code, out, _err = self.cli("ssh-machine", "show")
        self.assertEqual(["example-machine"], [item["machine_id"] for item in json.loads(out)["machines"]])

    def test_a_fingerprint_is_looked_up_and_pinned_only_when_it_matches(self) -> None:
        self.add_key()
        pinned = parse_host_key(self.host_line)
        seen: list[tuple] = []

        def pin(host: str, port: int, fingerprint: str) -> HostKey:
            seen.append((host, port, fingerprint))
            if fingerprint != pinned.fingerprint:
                raise SshProblem("None of the host keys it showed has the fingerprint you gave. Nothing was pinned.", "fingerprint_mismatch")
            return pinned
        with patch("forgecommand.ssh_machines.pin_by_fingerprint", pin):
            code, out, err = self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host", "ssh.example.test", "--user", "forgecommand-worker", "--key", "ssh-key-one",
                                      "--host-key-fingerprint", "SHA256:" + "A" * 43, json_output=False)
            self.assertEqual(1, code)
            self.assertIn("Nothing was pinned", out)
            self.assertEqual([], self.db.query("SELECT * FROM machine_identities WHERE kind='SSH'"))
            code, out, err = self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host", "ssh.example.test", "--user", "forgecommand-worker", "--key", "ssh-key-one",
                                      "--host-key-fingerprint", pinned.fingerprint, json_output=False)
            self.assertEqual(0, code, out + err)
        self.assertEqual([("ssh.example.test", 22, "SHA256:" + "A" * 43), ("ssh.example.test", 22, pinned.fingerprint)], seen)

    def test_a_host_key_is_required_and_the_two_ways_cannot_be_mixed(self) -> None:
        self.add_key()
        with self.assertRaises(SystemExit) as neither:
            with patch("sys.stderr", io.StringIO()):
                self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host", "ssh.example.test", "--user", "forgecommand-worker", "--key", "ssh-key-one", json_output=False)
        self.assertEqual(2, neither.exception.code, "the command line itself needs one of them")
        with self.assertRaises(SystemExit) as both:
            with patch("sys.stderr", io.StringIO()):
                self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host", "ssh.example.test", "--user", "forgecommand-worker", "--key", "ssh-key-one", "--host-key", self.host_line,
                         "--host-key-fingerprint", "SHA256:" + "A" * 43, json_output=False)
        self.assertEqual(2, both.exception.code)
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities WHERE kind='SSH'"))

    def test_bad_values_are_refused_in_plain_words_and_nothing_is_added(self) -> None:
        self.add_key()
        for changes, words in ((["--host-key", "ssh-ed25519 notbase64!"], "not a public host key line"), ):
            code, out, _err = self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host", "ssh.example.test", "--user", "forgecommand-worker", "--key", "ssh-key-one", *changes, json_output=False)
            self.assertEqual(1, code)
            self.assertIn(words, out)
            self.assertIn("Nothing was changed", out)
        code, out, _err = self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host=-oProxyCommand=x", "--user", "forgecommand-worker", "--key", "ssh-key-one", "--host-key", self.host_line,
                                   json_output=False)
        self.assertEqual(1, code)
        self.assertIn("is not a host name or an address", out)
        code, out, _err = self.cli("ssh-machine", "add", "--machine-id", "example-machine", "--host", "ssh.example.test", "--user", "forgecommand-worker", "--key", "no-such-key", "--host-key", self.host_line,
                                   json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no stored key called `no-such-key`", out)
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities WHERE kind='SSH'"))

    def test_a_change_is_a_new_version_that_has_to_be_checked_again(self) -> None:
        self.add_key()
        self.assertEqual(0, self.add_machine()[0])
        new_line = generate_key(self.keys_dir / "moved", "")
        code, out, err = self.cli("ssh-machine", "change", "--machine-id", "example-machine", "--host-key", new_line, "--reason", "the machine was reinstalled", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("now has configuration version 2. Its pinned host key changed.", out)
        self.assertIn("takes no new steps until this version has been checked", out)
        self.assertIn("forgecommand ssh-machine check --machine-id example-machine", out)
        code, out, _err = self.cli("ssh-machine", "change", "--machine-id", "example-machine", "--host-key", new_line, json_output=False)
        self.assertIn("already has exactly this configuration (version 2); nothing was changed.", out)

    def test_show_says_there_is_no_ssh_machine_on_a_fresh_controller_and_how_to_add_one(self) -> None:
        code, out, err = self.cli("ssh-machine", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("No SSH machine has been added. SSH stays off until an administrator adds one.", out)
        self.assertIn("forgecommand secrets add machine-key --purpose ssh", out)
        code, out, err = self.cli("ssh-machine", "show", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("No SSH machine called 'example-machine' has been added", out)

    def test_the_authorized_keys_line_is_printed_with_its_restrictions_and_never_installed(self) -> None:
        self.add_key()
        self.add_machine()
        code, out, err = self.cli("ssh-machine", "authorized-key", "--print", "--machine-id", "example-machine", "--worker-program", "/home/worker/fc/venv/bin/forgecommand-worker",
                                "--worker-root", "/srv/example-worker", "--from", "192.0.2.10", json_output=False)
        self.assertEqual(0, code, out + err)
        line = next(item for item in out.splitlines() if item.startswith("restrict,"))
        self.assertTrue(line.startswith('restrict,command="/home/worker/fc/venv/bin/forgecommand-worker --root /srv/example-worker stdio",from="192.0.2.10" ssh-ed25519 '))
        self.assertNotIn("PRIVATE", out)
        with self.assertRaises(SystemExit) as caught:
            with patch("sys.stderr", io.StringIO()):
                self.cli("ssh-machine", "authorized-key", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(2, caught.exception.code, "--print is required: this command never changes a machine")

    def test_a_check_that_cannot_connect_says_why_and_what_to_do(self) -> None:
        self.add_key()
        self.add_machine("--port", "1")
        code, out, err = self.cli("ssh-machine", "check", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("did NOT pass", out)
        self.assertIn("FAILED: Connection", out)
        self.assertIn("could not be reached", out)
        self.assertEqual("FAILED", self.db.query("SELECT outcome FROM ssh_checks")[0][0])


class ServiceCommandTests(SshCliWorld):
    def machine_with_report(self) -> None:
        self.add_key()
        self.assertEqual(0, self.add_machine()[0])
        from forgecommand.worker_service import WorkerService
        service = WorkerService(self.db, self.controller.enrollment, self.controller.settings.runtime_dir)
        service.report(self.controller.enrollment.session_machine("example-machine"), REPORT)

    def test_with_the_switch_off_a_service_cannot_be_declared_and_the_words_name_the_workstation_command(self) -> None:
        self.machine_with_report()
        code, out, err = self.cli("machine", "service", "declare", "--machine-id", "example-machine", "--service", "model-a", "--endpoint", "local-model", "--actor", "admin", "--reason", "mine",
                                  json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Restarting model services is off on this controller", out)
        self.assertIn("forgecommand settings set remote.service_restarts on", out)
        self.assertEqual([], self.db.query("SELECT * FROM declared_services"))

    def test_list_on_a_fresh_controller_says_nothing_can_be_restarted(self) -> None:
        code, out, err = self.cli("machine", "service", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Restarting model services is OFF on this controller.", out)
        self.assertIn("No model service is declared restartable. Nothing can be restarted.", out)
        self.assertIn("forgecommand machine service declare --machine-id example-machine", out)

    def test_declare_list_and_the_switch_end_to_end_at_the_workstation(self) -> None:
        self.machine_with_report()
        self.assertEqual(0, self.cli("settings", "set", "remote.service_restarts", "on", "--yes")[0])
        code, out, err = self.cli("machine", "service", "declare", "--machine-id", "example-machine", "--service", "model-a", "--endpoint", "local-model", "--actor", "admin", "--reason", "mine",
                                  json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("model-a is declared restartable on example-machine (it serves the model endpoint local-model). Nothing restarts by itself", out)
        audit = self.db.query("SELECT actor FROM audit_events WHERE event_type='SERVICE_DECLARED'")[0]
        self.assertRegex(audit["actor"], r"^local:uid:\d+$")
        code, out, err = self.cli("machine", "service", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Restarting model services is on on this controller.", out)
        self.assertIn("example-machine / model-a: serves local-model; machine's own list allows it (model-a.service, system unit); unit active", out)
        code, out, _err = self.cli("machine", "service", "declare", "--machine-id", "example-machine", "--service", "model-a", "--endpoint", "local-model", "--actor", "admin", json_output=False)
        self.assertIn("already declared", out)
        code, out, _err = self.cli("machine", "service", "withdraw", "--machine-id", "example-machine", "--service", "model-a", "--actor", "admin", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("is no longer declared restartable", out)

    def test_the_switch_is_a_setting_only_the_workstation_changes(self) -> None:
        code, out, err = self.cli("settings", "set", "remote.service_restarts", "maybe", "--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("either on or off", out)
        self.assertFalse(self.controller.service_restarts_enabled())
        self.assertEqual(0, self.cli("settings", "set", "remote.service_restarts", "on", "--yes")[0])
        self.assertTrue(self.controller.service_restarts_enabled())
        from forgecommand.settings_store import SETTING_WORDS, REMOTE_RESTARTS
        self.assertIn(REMOTE_RESTARTS, SETTING_WORDS)

    def test_restart_shows_the_preview_asks_and_a_restart_is_recorded_under_the_workstation_identity(self) -> None:
        self.machine_with_report()
        self.assertEqual(0, self.cli("settings", "set", "remote.service_restarts", "on", "--yes")[0])
        self.cli("machine", "service", "declare", "--machine-id", "example-machine", "--service", "model-a", "--endpoint", "local-model", "--actor", "admin", "--reason", "mine")
        # (the machine is approved here without running its test job over a session)
        stored = self.controller.ssh_machines.current("example-machine")
        self.controller.ssh_machines.record_check("example-machine", stored, "CHECK", "PASSED", {}, actor="admin")
        approval = {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 1, "network_zone": "private-lan", "approved_by": "operator", "approved_at": "t",
                    "kind": "SSH", "config_version": 1, "config_digest": stored.digest}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id='example-machine'", (json.dumps(approval),))
        self.controller.complete_machine_approval("example-machine", {"passed": True, "job_id": None, "checks": []})
        code, out, err = self.cli("machine", "service", "restart", "--machine-id", "example-machine", "--service", "model-a", "--actor", "operator", "--reason", "hung", answers=["n"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual([], self.db.query("SELECT * FROM service_restarts"))
        self.assertIn("From now on no new work goes to the model endpoint local-model on example-machine.", err)
        self.assertIn("Restart the service? [y/N]", self.asked)
        code, out, err = self.cli("machine", "service", "restart", "--machine-id", "example-machine", "--service", "model-a", "--actor", "operator", "--reason", "hung", "--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("is waiting", out)
        row = self.db.query("SELECT requested_by,state FROM service_restarts")[0]
        self.assertRegex(row["requested_by"], r"^local:uid:\d+$")
        self.assertEqual("WAITING", row["state"])
        code, out, _err = self.cli("machine", "service", "restart", "--machine-id", "example-machine", "--service", "model-a", "--actor", "operator", "--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("already in progress", out)
        listing = self.cli("machine", "service", "list", json_output=False)[1]
        self.assertIn("endpoint held (no new work)", listing)
        self.assertIn("newest restart", listing)
        restart_id = self.db.query("SELECT restart_id FROM service_restarts")[0][0]
        code, out, _err = self.cli("machine", "service", "cancel", "--restart-id", restart_id, "--actor", "operator", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("was canceled before anything was sent to the machine; the endpoint is released", out)

    def test_every_command_the_output_suggests_parses(self) -> None:
        from forgecommand.cli import build_parser
        import shlex
        commands = []
        for output in (self.cli("ssh-machine", "show", json_output=False)[1], self.cli("machine", "service", "list", json_output=False)[1]):
            commands += [line.split(": ", 1)[1] for line in output.splitlines() if "forgecommand " in line and ": forgecommand" in line]
        for command in commands:
            if oc.placeholder_tokens(command):
                continue
            words = shlex.split(command)[1:]
            with patch("sys.stderr", io.StringIO()):
                build_parser().parse_args(words)


if __name__ == "__main__":
    unittest.main()
