"""Stage 18c: adding an SSH machine (the host key pinned before the first connection, never trust on first use), versioned configuration, the check, approval bound to the configuration,
revoking, the session that stays down on a changed host key, and the printed authorized_keys line."""
from __future__ import annotations

import json
import subprocess
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.enrollment import EnrollmentError, MachineRefused
from forgecommand.ssh_machines import SshMachineError, authorized_key_line
from forgecommand.ssh_transport import parse_host_key
from tests.ssh_e2e import KEY_NAME, MACHINE, SshWorld, setUpModule  # noqa: F401
from tests.ssh_world import SSH_KEYGEN, generate_key


class AddingTests(SshWorld):
    def test_the_whole_host_key_line_is_pinned_and_the_machine_starts_quarantined_with_no_certificate(self) -> None:
        added = self.add_machine()
        self.assertEqual(("example-machine", 1, "QUARANTINED"), (added["machine_id"], added["version"], added["state"]))
        identity = self.machine_row()
        self.assertEqual(("SSH", "QUARANTINED", "NONE", None), (identity["kind"], identity["state"], identity["qualification"], identity["token_id"]))
        stored = self.controller.ssh_machines.current(MACHINE)
        self.assertEqual(parse_host_key(self.sshd.host_public).fingerprint, stored.config.host_key.fingerprint)
        self.assertEqual(("127.0.0.1", self.sshd.port, self.sshd.user, KEY_NAME), (stored.config.host, stored.config.port, stored.config.user, stored.config.key_name))
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM machine_certificates")[0][0])
        audit = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='SSH_MACHINE_ADDED'")
        self.assertEqual(1, len(audit))
        self.assertNotIn("PRIVATE KEY", audit[0][0])

    def test_a_fingerprint_pins_the_one_key_the_server_shows_that_matches_it(self) -> None:
        fingerprint = parse_host_key(self.sshd.host_public).fingerprint
        self.add_machine(host_key=None, host_key_fingerprint=fingerprint)
        self.assertEqual(self.sshd.host_public.split()[1], self.controller.ssh_machines.current(MACHINE).config.host_key.blob_b64, "the key came from the real ssh-keyscan and matched the fingerprint")

    def test_a_fingerprint_that_matches_nothing_pins_nothing_and_adds_no_machine(self) -> None:
        wrong = parse_host_key(generate_key(self.ssh_dir / "elsewhere", "")).fingerprint
        with self.assertRaises(SshMachineError) as caught:
            self.add_machine(host_key=None, host_key_fingerprint=wrong)
        self.assertIn("Nothing was pinned", str(caught.exception))
        self.assertIn(parse_host_key(self.sshd.host_public).fingerprint, str(caught.exception))
        self.assertEqual([], self.controller.db.query("SELECT * FROM machine_identities WHERE kind='SSH'"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM ssh_machine_configs"))

    def test_a_host_key_is_required_before_the_first_connection_either_as_a_line_or_as_a_fingerprint(self) -> None:
        for changes in ({"host_key": None, "host_key_fingerprint": None}, {"host_key": self.sshd.host_public, "host_key_fingerprint": "SHA256:" + "A" * 43}):
            with self.assertRaises(SshMachineError) as caught:
                self.add_machine(**changes)
            self.assertIn("never trusts a key just because the machine showed it", str(caught.exception))
        with self.assertRaises(SshMachineError):
            self.add_machine(host_key="not a key line")
        with self.assertRaises(SshMachineError):
            self.add_machine(host_key=None, host_key_fingerprint="SHA256:short")
        self.assertEqual([], self.controller.db.query("SELECT * FROM machine_identities WHERE kind='SSH'"))

    def test_a_machine_id_that_exists_a_key_that_is_missing_and_a_bad_account_are_refused(self) -> None:
        self.add_machine()
        with self.assertRaises(SshMachineError) as caught:
            self.add_machine()
        self.assertIn("already exists", str(caught.exception))
        with self.assertRaises(SshMachineError) as missing:
            self.add_machine("example-machine-2", key_name="no-such-key")
        self.assertIn("There is no stored key called `no-such-key`", str(missing.exception))
        self.assertIn("--purpose ssh", str(missing.exception))
        with self.assertRaises(SshMachineError):
            self.add_machine("example-machine-3", user="Root User")
        with self.assertRaises(SshMachineError):
            self.add_machine("example-machine-4", host="-oProxyCommand=x")
        with self.assertRaises(SshMachineError):
            self.add_machine("local")
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM machine_identities WHERE kind='SSH'")[0][0])


class ConfigurationTests(SshWorld):
    def test_a_new_version_makes_the_machine_undispatchable_until_its_check_and_test_job_pass_again(self) -> None:
        self.make_ready_ssh_machine()
        self.assertTrue(self.controller.ssh_machines.standing(MACHINE)["ready"])
        self.controller._refresh_machine_capabilities(MACHINE, force=True)
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM worker_capabilities WHERE machine_id=? AND dispatchable=1", (MACHINE,))[0][0])
        changed = self.controller.ssh_change(MACHINE, host=None, port=None, user=None, key_name=None, host_key=None, host_key_fingerprint=None, actor="admin", reason="no change")
        self.assertFalse(changed["changed"], "the same configuration is not a new version")
        changed = self.controller.ssh_change(MACHINE, host=None, port=None, user=self.sshd.user, key_name=None, host_key=self.sshd.host_public, host_key_fingerprint=None, actor="admin", reason="same")
        self.assertFalse(changed["changed"])
        changed = self.controller.ssh_change(MACHINE, host=None, port=self.sshd.port + 1, user=None, key_name=None, host_key=None, host_key_fingerprint=None, actor="admin", reason="moved")
        self.assertEqual((True, 2), (changed["changed"], changed["version"]))
        self.assertIn("takes no new steps", changed["words"])
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM worker_capabilities WHERE machine_id=? AND dispatchable=1", (MACHINE,))[0][0])
        standing = self.controller.ssh_machines.standing(MACHINE)
        self.assertFalse(standing["ready"])
        self.assertTrue(any("has not passed its check" in item for item in standing["reasons"]), standing["reasons"])
        self.assertTrue(any("forgecommand ssh-machine check --machine-id example-machine" in item for item in standing["reasons"]))
        # the old versions stay as they were
        versions = self.controller.db.query("SELECT version,config_digest FROM ssh_machine_configs ORDER BY version")
        self.assertEqual([1, 2], [row[0] for row in versions])
        self.assertNotEqual(versions[0][1], versions[1][1])
        # put it right again (the port back): a new version, checked and tested again
        self.controller.ssh_change(MACHINE, host=None, port=self.sshd.port, user=None, key_name=None, host_key=None, host_key_fingerprint=None, actor="admin", reason="back")
        self.pump(lambda: (self.session_row() or {}).get("state") == "CONNECTED" and self.session_row()["config_version"] == 3, seconds=60, message="the session to reconnect with version 3")
        self.assertTrue(self.controller.ssh_check(MACHINE, actor="admin")["passed"])
        self.pump(lambda: self.controller.ssh_machines.standing(MACHINE)["ready"], seconds=90, message="the retest to pass")
        self.assertEqual("PASSED", self.controller.ssh_machines.latest(MACHINE, "TEST", 3)["outcome"])
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM worker_capabilities WHERE machine_id=? AND dispatchable=1", (MACHINE,))[0][0])

    def test_an_approval_is_bound_to_the_configuration_that_was_checked(self) -> None:
        self.add_machine()
        with self.assertRaises(EnrollmentError) as early:
            self.approve_ssh()
        self.assertIn("has not passed its check", str(early.exception))
        self.assertIn("forgecommand ssh-machine check", str(early.exception))
        self.assertTrue(self.controller.ssh_check(MACHINE, actor="admin")["passed"])
        self.approve_ssh()
        approval = json.loads(self.machine_row()["approval_json"])
        stored = self.controller.ssh_machines.current(MACHINE)
        self.assertEqual(("SSH", 1, stored.digest, stored.config.host_key.fingerprint), (approval["kind"], approval["config_version"], approval["config_digest"], approval["host_key_fingerprint"]))
        self.assertEqual("PENDING", self.machine_row()["qualification"])

    def test_a_failed_check_is_recorded_with_the_fix_and_cannot_be_approved(self) -> None:
        stranger = generate_key(self.ssh_dir / "other-host", "")
        self.add_machine(host_key=stranger)
        checked = self.controller.ssh_check(MACHINE, actor="admin")
        self.assertFalse(checked["passed"])
        failed = [item for item in checked["findings"] if not item["ok"]]
        self.assertEqual("Connection", failed[0]["name"])
        self.assertIn("different host key", failed[0]["words"])
        row = self.controller.ssh_machines.latest(MACHINE, "CHECK", 1)
        self.assertEqual("FAILED", row["outcome"])
        with self.assertRaises(EnrollmentError):
            self.approve_ssh()

    def test_the_authorized_keys_line_is_the_restricted_forced_command_for_the_controllers_address(self) -> None:
        self.add_machine()
        printed = self.controller.ssh_authorized_key(MACHINE, worker_root="/srv/example-worker", controller="192.0.2.10", worker_program="/opt/example/bin/forgecommand-worker")
        derived = subprocess.run([SSH_KEYGEN, "-y", "-f", str(self.ssh_dir / "user_key")], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(f'restrict,command="/opt/example/bin/forgecommand-worker --root /srv/example-worker stdio",from="192.0.2.10" {" ".join(derived.split()[:2])}', printed["line"])
        placeholders = self.controller.ssh_authorized_key(MACHINE, worker_root=None, controller=None)
        self.assertIn("<WORKER-ROOT>", placeholders["line"])
        self.assertIn("<CONTROLLER-ADDRESS>", placeholders["line"])
        self.assertTrue(any("Replace" in note for note in placeholders["notes"]))
        for bad in ({"worker_root": 'x" y', "controller": "192.0.2.10"}, {"worker_root": "relative", "controller": "192.0.2.10"}, {"worker_root": "/srv/x", "controller": 'a"b'}):
            with self.assertRaises(SshMachineError):
                self.controller.ssh_authorized_key(MACHINE, **bad)
        self.assertNotIn("PRIVATE", printed["line"])
        self.assertEqual("restrict", authorized_key_line("ssh-ed25519 AAAA", worker_root="/x", controller="y")["line"].split(",")[0])

    def test_the_authorized_keys_line_names_the_worker_program_by_its_full_path(self) -> None:
        program = "/home/worker/.local/share/forgecommand-worker/r1/venv/bin/forgecommand-worker"
        given = authorized_key_line("ssh-ed25519 AAAA", worker_root="/srv/example-worker", controller="192.0.2.10", worker_program=program)
        self.assertEqual(f'restrict,command="{program} --root /srv/example-worker stdio",from="192.0.2.10" ssh-ed25519 AAAA', given["line"])
        self.assertFalse(any("Replace" in note for note in given["notes"]))
        missing = authorized_key_line("ssh-ed25519 AAAA", worker_root="/srv/example-worker", controller="192.0.2.10")
        self.assertIn('command="<WORKER-PROGRAM> --root', missing["line"])
        note = next(item for item in missing["notes"] if "Replace" in item)
        self.assertIn("<WORKER-PROGRAM>", note)
        self.assertIn("--worker-program", note)
        for bad in ("forgecommand-worker", "bin/forgecommand-worker", "/opt/x/forgecommand-worker --root /y", '/opt/"x"/forgecommand-worker', "/opt/x/other-program", "/opt/x/forgecommand-worker/"):
            with self.assertRaises(SshMachineError) as caught:
                authorized_key_line("ssh-ed25519 AAAA", worker_root="/srv/x", controller="192.0.2.10", worker_program=bad)
            self.assertIn("Nothing was printed.", str(caught.exception))


class SessionRulesTests(SshWorld):
    def setUp(self) -> None:
        super().setUp()
        for target, value in (("forgecommand.ssh_sessions.SYNC_SECONDS", 0.3), ("forgecommand.ssh_sessions.MIN_BACKOFF_SECONDS", 1.0)):
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_session_authenticates_only_an_ssh_machine_and_judges_it_on_every_request(self) -> None:
        self.add_machine()
        machine = self.controller.enrollment.session_machine(MACHINE)
        self.assertEqual(("SSH", None, "QUARANTINED", False), (machine["kind"], machine["job_id"], machine["state"], machine["approval_pending"]))
        with self.assertRaises(MachineRefused):
            self.controller.enrollment.session_machine("example-machine-2")
        issued = self.controller.create_enrollment_code("example-worker", actor="admin")
        del issued
        # a machine that enrolled with a code is a worker, and no SSH session can speak for it
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at) VALUES('example-worker','WORKER','QUARANTINED','NONE',"
                               "(SELECT token_id FROM enrollment_codes WHERE machine_id='example-worker'),'t','t')")
        with self.assertRaises(MachineRefused):
            self.controller.enrollment.session_machine("example-worker")
        self.controller.revoke_machine(MACHINE, actor="admin", reason="test")
        with self.assertRaises(MachineRefused) as revoked:
            self.controller.enrollment.session_machine(MACHINE)
        self.assertEqual("revoked", revoked.exception.reason)

    def test_a_changed_host_key_keeps_the_session_down_until_an_administrator_pins_the_new_one(self) -> None:
        real = self.sshd.host_public
        stranger = generate_key(self.ssh_dir / "moved", "")
        self.add_machine(host_key=stranger)
        manager = self.start_sessions()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not (self.session_row() and self.session_row()["state"] == "FAILED"):
            time.sleep(0.2)
        row = self.session_row()
        self.assertEqual("FAILED", row["state"])
        self.assertTrue(row["end_reason"].startswith("host_key_changed:"), row["end_reason"])
        self.assertIn("different host key", row["end_reason"])
        attempts = len(self.controller.db.query("SELECT 1 FROM ssh_sessions WHERE machine_id=?", (MACHINE,)))
        time.sleep(3)
        manager.sync()
        self.assertEqual(attempts, len(self.controller.db.query("SELECT 1 FROM ssh_sessions WHERE machine_id=?", (MACHINE,))), "the session stays down: no further tries")
        self.assertFalse(self.controller.ssh_machines.standing(MACHINE)["ready"])
        self.assertTrue(any("different host key" in item for item in self.controller.ssh_machines.standing(MACHINE)["reasons"]))
        self.controller.ssh_change(MACHINE, host=None, port=None, user=None, key_name=None, host_key=real, host_key_fingerprint=None, actor="admin", reason="the machine was reinstalled")
        self.wait_connected(30)
        self.assertEqual("CONNECTED", self.session_row()["state"])

    def test_revoking_kills_the_session_and_it_never_reconnects_and_the_admin_is_told_about_authorized_keys(self) -> None:
        self.add_machine()
        self.start_sessions()
        self.wait_connected()
        revoked = self.controller.revoke_machine(MACHINE, actor="admin", reason="retired")
        self.assertEqual("closed", revoked["session"])
        self.assertIn("authorized_keys", revoked["authorized_keys"])
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and self.session_row()["state"] != "ENDED":
            time.sleep(0.2)
        self.assertNotIn(MACHINE, self.manager.threads, "its session thread is gone")
        self.assertEqual("ENDED", self.session_row()["state"])
        count = len(self.controller.db.query("SELECT 1 FROM ssh_sessions WHERE machine_id=?", (MACHINE,)))
        time.sleep(3)
        self.manager.sync()
        self.assertEqual(count, len(self.controller.db.query("SELECT 1 FROM ssh_sessions WHERE machine_id=?", (MACHINE,))), "a revoked machine is never reconnected")
        self.assertNotIn(MACHINE, self.manager.threads)

    def test_a_refused_machine_gets_no_session(self) -> None:
        self.add_machine()
        self.controller.refuse_machine(MACHINE, actor="admin", reason="no")
        manager = self.start_sessions()
        time.sleep(1)
        self.assertEqual({}, manager.threads)
        self.assertIsNone(self.session_row())

    def test_the_view_shows_the_pinned_key_the_session_and_the_last_contact(self) -> None:
        self.add_machine()
        self.start_sessions()
        self.wait_connected()
        deadline = time.monotonic() + 20      # FC-37.11 (D-113): the row says CONNECTED a moment before the session's own words do (ssh_sessions.py writes the row first), so wait for the words
        while time.monotonic() < deadline and self.controller.ssh_show(MACHINE)["session_words"] != "connected":
            time.sleep(0.05)
        shown = self.controller.ssh_show(MACHINE)
        self.assertEqual(parse_host_key(self.sshd.host_public).fingerprint, shown["host_key_fingerprint"])
        self.assertEqual("CONNECTED", shown["session"]["state"])
        self.assertIsNotNone(shown["last_contact_at"])
        self.assertEqual("connected", shown["session_words"])
        self.assertEqual([MACHINE], [item["machine_id"] for item in self.controller.ssh_show()["machines"]])

    def test_the_number_of_sessions_is_capped(self) -> None:
        for number in range(3):
            self.add_machine(f"example-machine-{number}", port=self.sshd.port + number)           # (one account at one address is one machine)
        service = self.service
        from forgecommand.ssh_sessions import SshSessionManager
        manager = SshSessionManager(self.controller.db, self.controller.enrollment, service, self.controller.ssh_machines, self.controller.ssh_connector(), max_sessions=2)
        try:
            self.assertEqual(2, len(manager.sync()))
        finally:
            manager.stop()


if __name__ == "__main__":
    unittest.main()
