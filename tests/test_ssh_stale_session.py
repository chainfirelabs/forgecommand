"""Stage 18c repair (B-L1 = B-T2 = B-S1): a session proves the configuration it was opened with and no other.  A new configuration version (a moved port, a new host key) ends the open session; its
check is never judged from the old session; its test job never runs over the old session; and it is proved over its own connection."""
from __future__ import annotations

import time
import unittest

from forgecommand.ssh_machines import SshMachineError
from tests.ssh_e2e import MACHINE, SshWorld, setUpModule  # noqa: F401
from tests.ssh_world import generate_key


class StaleSessionTests(SshWorld):
    def change(self, **changes) -> dict:
        options = {"host": None, "port": None, "user": None, "key_name": None, "host_key": None, "host_key_fingerprint": None, "actor": "admin", "reason": "a test change"}
        options.update(changes)
        return self.controller.ssh_change(MACHINE, **options)

    def wait_for(self, condition, seconds: float = 30.0, message: str = "") -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.2)
        self.fail(message or "timed out")

    def old_session_ended(self) -> bool:
        rows = self.controller.db.query("SELECT state,end_reason FROM ssh_sessions WHERE machine_id=? AND config_version=1 ORDER BY started_at, rowid", (MACHINE,))
        return bool(rows) and all(row["state"] == "ENDED" for row in rows)

    def test_a_moved_port_ends_the_old_session_and_the_old_session_never_passes_the_new_versions_check(self) -> None:
        self.make_ready_ssh_machine()
        self.wait_connected()
        tests_before = len(self.controller.db.query("SELECT 1 FROM worker_jobs WHERE machine_id=? AND kind='MACHINE_TEST'", (MACHINE,)))
        self.assertTrue(self.change(port=self.sshd.port + 1)["changed"])
        try:
            result = self.controller.ssh_check(MACHINE, actor="admin")
        except SshMachineError as exc:
            self.assertIn("version", str(exc))
            self.assertIn("Check again", str(exc))
        else:
            self.assertFalse(result["passed"], "nothing listens on the new port: the old session must not vouch for it")
        passed = [row for row in self.controller.db.query("SELECT outcome FROM ssh_checks WHERE machine_id=? AND config_version=2 AND kind='CHECK'", (MACHINE,)) if row["outcome"] == "PASSED"]
        self.assertEqual([], passed)
        self.wait_for(self.old_session_ended, message="the session opened with version 1 ends when version 2 exists")
        reasons = [row["end_reason"] for row in self.controller.db.query("SELECT end_reason FROM ssh_sessions WHERE machine_id=? AND config_version=1", (MACHINE,))]
        self.assertTrue(any("new configuration version" in str(reason) for reason in reasons), reasons)
        time.sleep(3)
        self.controller.reconcile_ssh_machines()
        self.assertEqual(tests_before, len(self.controller.db.query("SELECT 1 FROM worker_jobs WHERE machine_id=? AND kind='MACHINE_TEST'", (MACHINE,))), "no test job for version 2 ran over the old session")
        self.assertFalse(self.controller.ssh_machines.standing(MACHINE)["ready"])

    def test_a_new_host_key_is_not_vouched_for_by_a_session_that_trusted_the_old_one(self) -> None:
        self.make_ready_ssh_machine()
        self.wait_connected()
        stranger = generate_key(self.ssh_dir / "other-host", "")
        self.assertTrue(self.change(host_key=stranger)["changed"])
        try:
            result = self.controller.ssh_check(MACHINE, actor="admin")
        except SshMachineError:
            pass
        else:
            self.assertFalse(result["passed"], "the machine does not present the new host key")
        self.wait_for(self.old_session_ended)
        time.sleep(2)
        result = self.controller.ssh_check(MACHINE, actor="admin")
        self.assertFalse(result["passed"])
        self.assertTrue(any(not item["ok"] and item["name"] == "Connection" for item in result["findings"]), result["findings"])
        self.assertFalse(self.controller.ssh_machines.standing(MACHINE)["ready"])

    def test_the_session_reconnects_with_the_new_version_and_the_check_then_uses_that_session(self) -> None:
        self.make_ready_ssh_machine()
        self.wait_connected()
        same = self.change(port=self.sshd.port, reason="the same again")
        self.assertFalse(same["changed"])
        self.assertTrue(self.change(port=self.sshd.port + 1)["changed"])
        self.wait_for(self.old_session_ended)
        self.assertTrue(self.change(port=self.sshd.port)["changed"])
        self.wait_for(lambda: (self.session_row() or {}).get("state") == "CONNECTED" and self.session_row()["config_version"] == 3, message="a session opens with version 3")
        result = self.controller.ssh_check(MACHINE, actor="admin")
        self.assertTrue(result["passed"], result["findings"])
        self.assertTrue(result["findings"][0]["words"].startswith("A session to the machine is open now"))


if __name__ == "__main__":
    unittest.main()
